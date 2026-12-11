package e2ee

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"pigcloud/internal/crypto"
)

func mustPinnedPosture(t *testing.T) *teeAttestationPosture {
	t.Helper()
	p, err := pinnedTeeAttestationPosture()
	if err != nil {
		t.Fatalf("pin store unreadable: %v", err)
	}
	return p
}

func TestPinnedLabelNamesARetiredModePosture(t *testing.T) {
	withIsolatedPinStore(t)
	x := randKey(t, 32)
	stored := fmt.Sprintf(`{"v":%d,"owners":{%q:{"posture":{"mode":"epid","mrenclave":"aa11","sealing_pk":%q,"sealing_pk_kyber":%q}}}}`,
		teeSigningPinVersion, signingPinOwner(), b64(x), b64(make([]byte, crypto.KyberPublicKeySize)))
	if err := os.WriteFile(teeSigningPins.path(), []byte(stored), 0600); err != nil {
		t.Fatal(err)
	}
	if got := PinnedTeeAttestationLabel(); !strings.HasPrefix(got, "retired attestation mode epid, sealing key ") {
		t.Fatalf("pinned label = %q, want the retired mode named for the repin", got)
	}
}

func TestRecordingTheSigningPinKeepsThePosture(t *testing.T) {
	withIsolatedPinStore(t)
	stored := fmt.Sprintf(`{"v":%d,"owners":{%q:{"posture":{"mode":"epid","sealing_pk":"y"}}}}`, teeSigningPinVersion, signingPinOwner())
	if err := os.WriteFile(teeSigningPins.path(), []byte(stored), 0600); err != nil {
		t.Fatal(err)
	}
	recordTeeSigningPk(b64([]byte("ed")), b64([]byte("ml")))
	if p := mustPinnedPosture(t); p == nil || p.Mode != "epid" || p.SealingPk != "y" {
		t.Fatalf("recording the signing pin dropped the posture: %+v", p)
	}
	if pin, ok := pinnedTeeSigningPk(); !ok || pin.Ed != b64([]byte("ed")) {
		t.Fatalf("the signing pin was not recorded: %+v ok=%v", pin, ok)
	}
}

func TestAnUnusablePinStoreFailsClosedAndIsNeverRewritten(t *testing.T) {
	x := randKey(t, 32)
	cases := []struct {
		name      string
		wholeFile bool
		store     func(owner string) string
	}{
		{"not JSON", true, func(string) string { return `{"v":1,"owners":` }},
		{"another format version", true, func(owner string) string {
			return fmt.Sprintf(`{"v":99,"owners":{%q:{"posture":{"mode":"none","sealing_pk":%q}}}}`, owner, b64(x))
		}},
		{"posture with no mode", false, func(owner string) string {
			return fmt.Sprintf(`{"v":%d,"owners":{%q:{"posture":{"sealing_pk":%q}}}}`, teeSigningPinVersion, owner, b64(x))
		}},
		{"posture with an unknown mode", false, func(owner string) string {
			return fmt.Sprintf(`{"v":%d,"owners":{%q:{"posture":{"mode":"dcap"}}}}`, teeSigningPinVersion, owner)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withIsolatedPinStore(t)
			path := teeSigningPins.path()
			original := []byte(tc.store(signingPinOwner()))
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}

			if _, err := pinnedTeeAttestationPosture(); err == nil || !strings.Contains(err.Error(), "tee_pin_store_unreadable") || !strings.Contains(err.Error(), "pc te repin") {
				t.Fatalf("posture read = %v, want tee_pin_store_unreadable naming pc te repin", err)
			}
			if got := PinnedTeeAttestationLabel(); got != "" {
				t.Fatalf("an unusable store produced a pinned label %q", got)
			}
			if tc.wholeFile {
				if _, err := checkTeeSigningPks(b64(randKey(t, 32)), b64(randKey(t, 32))); err == nil || !strings.Contains(err.Error(), "tee_pin_store_unreadable") {
					t.Fatalf("the download pin check read an unusable store as unpinned: %v", err)
				}
				recordTeeSigningPk(b64([]byte("ed")), b64([]byte("ml")))
			}
			if got, _ := os.ReadFile(path); !bytes.Equal(got, original) {
				t.Fatalf("the unusable store was rewritten:\n%s", got)
			}
		})
	}
}

func TestRepinSetsAnUnusablePinStoreAsideInsteadOfOverwritingIt(t *testing.T) {
	withIsolatedPinStore(t)
	path := teeSigningPins.path()
	original := []byte(`{"v":1,"owners":`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	x := randKey(t, 32)
	posture, err := postureFor(servedAttestation{SealingPk: b64(x), SealingPkKyber: b64(make([]byte, crypto.KyberPublicKeySize))})
	if err != nil {
		t.Fatal(err)
	}
	offer := &TeeAttestationOffer{Ed25519: b64(randKey(t, crypto.Ed25519PKSize)), Mldsa: b64(randKey(t, crypto.Mldsa44PKSize)), posture: posture}
	if err := RepinTeeSigningPk(offer); err != nil {
		t.Fatalf("repin over an unusable store failed: %v", err)
	}
	if kept, err := os.ReadFile(path + ".unreadable"); err != nil || !bytes.Equal(kept, original) {
		t.Fatalf("the unusable store was not kept beside the new one: %q, %v", kept, err)
	}
	if p := mustPinnedPosture(t); p == nil || p.SealingPk != b64(x) {
		t.Fatalf("repin did not write the offered posture: %+v", p)
	}
}
