package mobile

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"pigcloud/internal/api"
	"pigcloud/internal/config"
	"pigcloud/internal/crypto"
)

const testOwner = "0123456789abcdef"

func wakeResponse(status int, body string) *api.Response {
	resp := &api.Response{StatusCode: status, Raw: json.RawMessage(body)}
	_ = json.Unmarshal([]byte(body), resp)
	return resp
}

func TestDecideWakeResponseClasses(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ident := "KEYID1"
	revoked := `{"success":false,"messageKey":"cliErrorUnauthorized","errorCode":"deviceTokenRevoked","identifier":"KEYID1"}`
	current := func(epoch int64) string {
		return fmt.Sprintf(`{"success":true,"username":"alice","account_owner":"%s","key_epoch":%d}`, testOwner, epoch)
	}
	stale := now.Add(-revocationConfirmDelay - time.Second).Unix()
	fresh := now.Add(-5 * time.Second).Unix()

	cases := []struct {
		name    string
		req     wakeRequest
		resp    *api.Response
		callErr error
		want    string
		reason  string
		strike  int64
	}{
		{"unreachable", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, nil, errors.New("request failed: dial tcp: connection refused"), WakePause, "unreachable", 0},
		{"timeout", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, nil, errors.New("request failed: context deadline exceeded"), WakePause, "unreachable", 0},
		{"tls", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, nil, errors.New("request failed: tls: failed to verify certificate"), WakePause, "unreachable", 0},
		{"malformed body", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, nil, errors.New("failed to parse response (status 200): invalid character '<'"), WakePause, "malformed", 0},
		{"captive portal 200", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, wakeResponse(200, `{"success":true,"key_epoch":9}`), nil, WakePause, "malformed", 0},
		{"5xx", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, wakeResponse(503, `{"success":false,"error":"maintenance"}`), nil, WakePause, "server_error", 0},
		{"429", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, wakeResponse(429, `{"success":false,"error":"rate_limited"}`), nil, WakePause, "rate_limited", 0},
		{"plain 401", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, wakeResponse(401, `{"success":false,"messageKey":"cliErrorUnauthorized"}`), nil, WakePause, "unauthorized", 0},
		{"403 without marker", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, wakeResponse(403, `{"success":false,"error":"invalid_csrf"}`), nil, WakePause, "unauthorized", 0},
		{"revocation for another key", wakeRequest{KeyEpoch: 3, KeyIdentifier: "OTHER1"}, wakeResponse(401, revoked), nil, WakePause, "unauthorized", 0},
		{"revocation 401 once", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, wakeResponse(401, revoked), nil, WakePause, "revocation_unconfirmed", now.Unix()},
		{"revocation 401 twice inside 30s", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident, RevocationStrikeAt: fresh}, wakeResponse(401, revoked), nil, WakePause, "revocation_unconfirmed", fresh},
		{"revocation 401 twice", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident, RevocationStrikeAt: stale}, wakeResponse(401, revoked), nil, WakeWipe, "revoked", 0},
		{"plain 401 after a strike", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident, RevocationStrikeAt: stale}, wakeResponse(401, `{"success":false}`), nil, WakePause, "unauthorized", 0},
		{"higher epoch", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, wakeResponse(200, current(4)), nil, WakeWipe, "key_rotated", 0},
		{"equal epoch", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, wakeResponse(200, current(3)), nil, WakeContinue, "current", 0},
		{"lower epoch", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, wakeResponse(200, current(2)), nil, WakePause, "epoch_behind", 0},
		{"epoch absent", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, wakeResponse(200, `{"success":true,"username":"alice","account_owner":"`+testOwner+`"}`), nil, WakeContinue, "epoch_unknown", 0},
		{"success false at 200", wakeRequest{KeyEpoch: 3, KeyIdentifier: ident}, wakeResponse(200, `{"success":false,"username":"alice","key_epoch":9}`), nil, WakePause, "malformed", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := decideWake(tc.req, testOwner, tc.resp, tc.callErr, false, now)
			if got.Outcome != tc.want || got.Reason != tc.reason {
				t.Fatalf("got %s/%s, want %s/%s", got.Outcome, got.Reason, tc.want, tc.reason)
			}
			if got.RevocationStrikeAt != tc.strike {
				t.Errorf("strike %d, want %d", got.RevocationStrikeAt, tc.strike)
			}
			if got.Outcome == WakePause && got.KeyEpoch != tc.req.KeyEpoch {
				t.Errorf("a pause must hand the stored epoch back unchanged, got %d", got.KeyEpoch)
			}
		})
	}
}

func TestDecideWakeRefusesToWipeWhileAnEnrolmentIsOpen(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	stale := now.Add(-2 * revocationConfirmDelay).Unix()
	req := wakeRequest{KeyEpoch: 3, KeyIdentifier: "KEYID1", RevocationStrikeAt: stale}

	revoked := wakeResponse(401, `{"success":false,"errorCode":"deviceTokenRevoked","identifier":"KEYID1"}`)
	if got := decideWake(req, testOwner, revoked, nil, true, now); got.Outcome != WakePause || got.RevocationStrikeAt != stale {
		t.Fatalf("a confirmed revocation wiped under an open enrolment: %+v", got)
	}
	rotated := wakeResponse(200, `{"success":true,"username":"alice","account_owner":"`+testOwner+`","key_epoch":4}`)
	if got := decideWake(req, testOwner, rotated, nil, true, now); got.Outcome != WakePause {
		t.Fatalf("a higher epoch wiped under an open enrolment: %+v", got)
	}
	if got := decideWake(req, testOwner, rotated, nil, false, now); got.Outcome != WakeWipe {
		t.Fatalf("the same answer must wipe once the enrolment is closed: %+v", got)
	}
}

func TestRevokeDeviceKeyClearsTheHostOnlyOnAConfirmedRevoke(t *testing.T) {
	answers := map[string]struct {
		status int
		body   string
	}{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := answers[r.URL.Query().Get("action")]
		if a.status == 0 {
			a = answers["cli"]
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(a.status)
		fmt.Fprint(w, a.body)
	}))
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)
	api.SetTransportWrapper(func(http.RoundTripper) http.RoundTripper {
		return roundTripFunc(func(r *http.Request) (*http.Response, error) {
			r.URL.Scheme, r.URL.Host = target.Scheme, target.Host
			return http.DefaultTransport.RoundTrip(r)
		})
	})
	t.Cleanup(func() { api.SetTransportWrapper(func(rt http.RoundTripper) http.RoundTripper { return rt }) })

	cfg := `{"endpoint":"https://pigcloud.test/cloud/actions.php"}`
	revoke := func(cfg, ident string) revokeResult {
		out, err := RevokeDeviceKey(cfg, "KEYID1.secret", ident)
		if err != nil {
			t.Fatalf("RevokeDeviceKey: %v", err)
		}
		var got revokeResult
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("parse %s: %v", out, err)
		}
		return got
	}
	type answer = struct {
		status int
		body   string
	}

	if got := revoke(cfg, "OTHER1"); got.OK || got.ErrorClass != "invalid" {
		t.Errorf("revoked a key the caller does not hold: %+v", got)
	}
	if got := revoke(`{"endpoint":"http://pigcloud.test/cloud/actions.php"}`, "KEYID1"); got.OK || got.ErrorClass != "invalid" {
		t.Errorf("sent the device key over cleartext: %+v", got)
	}
	answers["account-revoke-cli-device"] = answer{503, `{"success":false}`}
	answers["cli"] = answer{200, `{"success":true,"username":"alice"}`}
	if got := revoke(cfg, "KEYID1"); got.OK || got.ErrorClass != "still_valid" {
		t.Errorf("a key the server still accepts must not count toward the drop bound: %+v", got)
	}
	answers["cli"] = answer{404, `{"success":false}`}
	if got := revoke(cfg, "KEYID1"); got.OK || got.ErrorClass != "refused" {
		t.Errorf("an unconfirmed revoke cleared the host to delete its keys: %+v", got)
	}
	answers["cli"] = answer{503, `{"success":false}`}
	if got := revoke(cfg, "KEYID1"); got.OK || got.ErrorClass != "server_error" {
		t.Errorf("a server outage cleared the host to delete its keys: %+v", got)
	}
	answers["cli"] = answer{401, `{"success":false,"errorCode":"deviceTokenRevoked","identifier":"KEYID1"}`}
	if got := revoke(cfg, "KEYID1"); !got.OK {
		t.Errorf("an already revoked key must count as revoked: %+v", got)
	}
	answers["account-revoke-cli-device"] = answer{200, `{"success":true}`}
	if got := revoke(cfg, "KEYID1"); !got.OK {
		t.Errorf("a confirmed revoke: %+v", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestARotatedAccountWipesAndCanEnrolAgain(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	req := wakeRequest{KeyEpoch: 3, KeyIdentifier: "KEYID1"}
	const newOwner = "ffffffffffffffff"
	for name, tc := range map[string]struct {
		body   string
		reason string
		epoch  int64
	}{
		"rotated":   {`{"success":true,"username":"alice","account_owner":"` + newOwner + `","key_epoch":4}`, "key_rotated", 4},
		"recovered": {`{"success":true,"username":"alice","account_owner":"` + newOwner + `","key_epoch":3}`, "account_changed", 3},
	} {
		got := decideWake(req, testOwner, wakeResponse(200, tc.body), nil, false, now)
		if got.Outcome != WakeWipe || got.Reason != tc.reason || got.KeyEpoch != tc.epoch {
			t.Errorf("%s: got %+v, want a wipe so the user can enrol again", name, got)
		}
		if held := decideWake(req, testOwner, wakeResponse(200, tc.body), nil, true, now); held.Outcome != WakePause || held.Reason != "enrolment_open" {
			t.Errorf("%s: a live enrolment was wiped under it: %+v", name, held)
		}
		reenrolled := wakeRequest{KeyEpoch: tc.epoch, KeyIdentifier: "KEYID2"}
		if again := decideWake(reenrolled, newOwner, wakeResponse(200, tc.body), nil, false, now); again.Outcome != WakeContinue {
			t.Errorf("%s: the re-enrolled phone did not continue: %+v", name, again)
		}
	}
	for name, body := range map[string]string{
		"owner missing": `{"success":true,"username":"alice","key_epoch":3}`,
		"no local keys": `{"success":true,"username":"alice","account_owner":"` + newOwner + `","key_epoch":3}`,
	} {
		owner := testOwner
		if name == "no local keys" {
			owner = ""
		}
		if got := decideWake(req, owner, wakeResponse(200, body), nil, false, now); got.Outcome != WakePause || got.Reason != "account_mismatch" {
			t.Errorf("%s: got %+v, want a pause without proof", name, got)
		}
	}

	payload, err := base64.StdEncoding.DecodeString(backgroundMaterialB64(t))
	if err != nil {
		t.Fatalf("decode material: %v", err)
	}
	material, err := crypto.ParseBackgroundKeyTransfer(payload)
	if err != nil {
		t.Fatalf("parse material: %v", err)
	}
	sum := sha256.Sum256(material.Pub.X25519[:])
	if want := hex.EncodeToString(sum[:])[:16]; accountOwner(material.Pub) != want {
		t.Fatalf("owner %q, want the server's sha256(x25519)[:16] %q", accountOwner(material.Pub), want)
	}
}

func TestCheckKeysRefusesToWipeWhileAnEnrolmentIsLive(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		fmt.Fprint(w, `{"success":false,"messageKey":"cliErrorUnauthorized","errorCode":"deviceTokenRevoked","identifier":"KEYID1"}`)
	}))
	t.Cleanup(srv.Close)

	cfg, err := json.Marshal(sessionConfig{
		Endpoint:  srv.URL + "/cloud/actions.php",
		APIKey:    "KEYID1.secret",
		ConfigDir: filepath.Join(dir, "pigcloud"),
		CacheDir:  filepath.Join(dir, "cache"),
	})
	if err != nil {
		t.Fatalf("marshal session config: %v", err)
	}
	s, err := NewSession(string(cfg))
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() {
		s.Close()
		config.SetConfigFile("")
		config.SetSecretStore(nil)
	})

	stale := time.Now().Add(-2 * revocationConfirmDelay).Unix()
	request := fmt.Sprintf(`{"key_epoch":3,"key_identifier":"KEYID1","revocation_strike_at":%d}`, stale)

	enrolMu.Lock()
	enrolLive = &Enrolment{}
	enrolMu.Unlock()
	t.Cleanup(func() {
		enrolMu.Lock()
		enrolLive = nil
		enrolMu.Unlock()
	})

	out, err := s.CheckKeys(request)
	if err != nil {
		t.Fatalf("CheckKeys: %v", err)
	}
	var result wakeResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("parse result: %v", err)
	}
	if result.Outcome != WakePause || result.RevocationStrikeAt != stale {
		t.Fatalf("a wipe went through while an enrolment was live: %s", out)
	}

	enrolMu.Lock()
	enrolLive = nil
	enrolMu.Unlock()
	out, err = s.CheckKeys(request)
	if err != nil {
		t.Fatalf("CheckKeys after Close: %v", err)
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil || result.Outcome != WakeWipe {
		t.Fatalf("the confirmed revocation must wipe once no enrolment is live: %s", out)
	}
}

func TestCheckKeysPausesWhenTheServerIsUnreachable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)

	closed := httptest.NewServer(http.NotFoundHandler())
	endpoint := closed.URL + "/cloud/actions.php"
	closed.Close()

	cfg, err := json.Marshal(sessionConfig{
		Endpoint:  endpoint,
		APIKey:    "KEYID1.secret",
		ConfigDir: filepath.Join(dir, "pigcloud"),
		CacheDir:  filepath.Join(dir, "cache"),
	})
	if err != nil {
		t.Fatalf("marshal session config: %v", err)
	}
	s, err := NewSession(string(cfg))
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() {
		s.Close()
		config.SetConfigFile("")
		config.SetSecretStore(nil)
	})

	out, err := s.CheckKeys(`{"key_epoch":3,"key_identifier":"KEYID1"}`)
	if err != nil {
		t.Fatalf("CheckKeys: %v", err)
	}
	var result wakeResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("parse result: %v", err)
	}
	if result.Outcome != WakePause || result.Reason != "unreachable" || result.KeyEpoch != 3 {
		t.Fatalf("an unreachable server must pause with the keys intact: %s", out)
	}
}
