package e2ee

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	"pigcloud/internal/crypto"
)

const accountKeysVectorPassword = "pigcloud account keys v2 | pörk"

type accountWrapRow struct {
	Field string `json:"field"`
	Nonce string `json:"nonce"`
	Plain string `json:"plain"`
	Key   string `json:"key"`
	AD    string `json:"ad,omitempty"`
}

var accountWraps = []accountWrapRow{
	{"encrypted_private_key", "private_key_nonce", "x25519_sk", "pdk", ""},
	{"encrypted_private_key_kyber", "private_key_kyber_nonce", "mlkem_seed", "pdk", ""},
	{"recovery_view_key", "recovery_view_nonce", "recovery_key", "pdk", crypto.RecoveryViewAD},
	{"recovery_private_key_encrypted", "recovery_private_key_nonce", "x25519_sk", "recovery_key", ""},
	{"recovery_private_key_kyber_encrypted", "recovery_private_key_kyber_nonce", "mlkem_seed", "recovery_key", ""},
	{"encrypted_signing_private_key_ed25519", "signing_private_key_ed25519_nonce", "ed25519_sk", "pdk", ""},
	{"encrypted_signing_private_key_mldsa", "signing_private_key_mldsa_nonce", "mldsa_sk", "pdk", ""},
	{"recovery_signing_private_key_ed25519_encrypted", "recovery_signing_private_key_ed25519_nonce", "ed25519_sk", "recovery_key", ""},
	{"recovery_signing_private_key_mldsa_encrypted", "recovery_signing_private_key_mldsa_nonce", "mldsa_sk", "recovery_key", ""},
}

type accountKeysVector struct {
	VectorKind     string            `json:"vector_kind"`
	SpecVersion    int               `json:"spec_version"`
	Description    string            `json:"description"`
	Generator      map[string]string `json:"generator"`
	Password       string            `json:"password"`
	RecoveryKeyB64 string            `json:"recovery_key_b64"`
	Wraps          []accountWrapRow  `json:"wraps"`
	Fields         map[string]string `json:"fields"`
}

type recoveryViewMigrationVector struct {
	VectorKind  string            `json:"vector_kind"`
	SpecVersion int               `json:"spec_version"`
	Description string            `json:"description"`
	Generator   map[string]string `json:"generator"`
	Source      string            `json:"source"`
	AD          string            `json:"ad"`
	Fields      map[string]string `json:"fields"`
}

func vectorPath(name string) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "tests", "vectors", name)
}

func readVector(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile(vectorPath(name))
	if err != nil {
		t.Fatalf("read vector %s: %v\nrun PIGCLOUD_GEN_VECTORS=1 go test -run 'TestGenerate' ./internal/e2ee/ to create it", name, err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("parse vector %s: %v", name, err)
	}
}

func loadAccountKeysVectorFile(t *testing.T, name, kind string) accountKeysVector {
	t.Helper()
	var v accountKeysVector
	readVector(t, name, &v)
	if v.VectorKind != kind || len(v.Wraps) == 0 {
		t.Fatalf("unexpected vector %q with %d wraps", v.VectorKind, len(v.Wraps))
	}
	return v
}

func loadAccountKeysVector(t *testing.T) accountKeysVector {
	return loadAccountKeysVectorFile(t, "account_keys_v2.json", "account_keys_v2")
}

func vectorField(t *testing.T, fields map[string]string, name string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(fields[name])
	if err != nil || len(b) == 0 {
		t.Fatalf("field %s missing or not base64", name)
	}
	return b
}

func vectorPDK(t *testing.T, fields map[string]string, password string) []byte {
	t.Helper()
	ops, errOps := strconv.ParseUint(fields["kdf_ops_limit"], 10, 32)
	mem, errMem := strconv.ParseUint(fields["kdf_mem_limit"], 10, 32)
	if errOps != nil || errMem != nil {
		t.Fatalf("kdf limits not integers: %q %q", fields["kdf_ops_limit"], fields["kdf_mem_limit"])
	}
	return crypto.DeriveKey([]byte(password), vectorField(t, fields, "kdf_salt"), uint32(ops), uint32(mem))
}

func adBytes(ad string) []byte {
	if ad == "" {
		return nil
	}
	return []byte(ad)
}

func checkAccountKeys(t *testing.T, fields map[string]string, password string, wraps []accountWrapRow, recoveryKey []byte) {
	t.Helper()
	field := func(name string) []byte { return vectorField(t, fields, name) }
	secrets := map[string][]byte{"pdk": vectorPDK(t, fields, password)}
	opened := make([]bool, len(wraps))
	for progress := true; progress; {
		progress = false
		for i, w := range wraps {
			key, ok := secrets[w.Key]
			if opened[i] || !ok {
				continue
			}
			plain, err := crypto.DecryptWithKeyAD(field(w.Field), field(w.Nonce), key, adBytes(w.AD))
			if err != nil {
				t.Fatalf("%s does not open under %s: %v", w.Field, w.Key, err)
			}
			if prev, seen := secrets[w.Plain]; seen && !bytes.Equal(prev, plain) {
				t.Fatalf("%s holds a different %s than an earlier wrap", w.Field, w.Plain)
			}
			secrets[w.Plain] = plain
			opened[i], progress = true, true
		}
	}
	for i, w := range wraps {
		if !opened[i] {
			t.Fatalf("%s: nothing opened its key %s", w.Field, w.Key)
		}
	}
	if !bytes.Equal(secrets["recovery_key"], recoveryKey) {
		t.Fatal("the recovery key shown to the user is not the one the account stores")
	}
	for _, w := range wraps {
		for _, ad := range [][]byte{nil, adBytes(w.AD)} {
			if _, err := crypto.DecryptWithKeyAD(field(w.Field), field(w.Nonce), secrets["x25519_sk"], ad); err == nil {
				t.Fatalf("%s opens under the X25519 private key alone", w.Field)
			}
		}
	}

	var x [32]byte
	copy(x[:], secrets["x25519_sk"])
	pub, err := crypto.DeriveHybridPublic(&crypto.PrivateKeySet{X25519: x, Kyber: secrets["mlkem_seed"]})
	if err != nil {
		t.Fatalf("derive hybrid public: %v", err)
	}
	signPub, err := crypto.DeriveSigningPublic(&crypto.SigningPrivateKeySet{Ed25519: secrets["ed25519_sk"], Mldsa: secrets["mldsa_sk"]})
	if err != nil {
		t.Fatalf("derive signing public: %v", err)
	}
	for name, want := range map[string][]byte{
		"public_key":                 pub.X25519[:],
		"public_key_kyber":           pub.Kyber,
		"signing_public_key_ed25519": signPub.Ed25519[:],
		"signing_public_key_mldsa":   signPub.Mldsa,
	} {
		if !bytes.Equal(field(name), want) {
			t.Fatalf("%s does not match the key derived from its private half", name)
		}
	}
	var blob struct {
		V     int    `json:"v"`
		SigEd string `json:"sig_ed"`
		SigMl string `json:"sig_ml"`
	}
	if err := json.Unmarshal(field("key_bundle_sig"), &blob); err != nil || blob.V != 1 {
		t.Fatalf("key_bundle_sig is not a v1 blob: %v", err)
	}
	sigEd, errEd := base64.StdEncoding.DecodeString(blob.SigEd)
	sigMl, errMl := base64.StdEncoding.DecodeString(blob.SigMl)
	bundle := &crypto.KeyBundle{X25519: pub.X25519[:], Kyber: pub.Kyber, Ed25519: signPub.Ed25519[:], Mldsa: signPub.Mldsa}
	if errEd != nil || errMl != nil || !crypto.VerifyKeyBundle(bundle, sigEd, sigMl) {
		t.Fatal("key_bundle_sig does not verify over the published keys")
	}
}

func TestAccountKeysVectorOpensInGo(t *testing.T) {
	v := loadAccountKeysVector(t)
	recoveryKey, err := base64.StdEncoding.DecodeString(v.RecoveryKeyB64)
	if err != nil {
		t.Fatalf("recovery key: %v", err)
	}
	checkAccountKeys(t, v.Fields, v.Password, v.Wraps, recoveryKey)
}

func TestNewAccountKeysEmitsTheVectorFieldMap(t *testing.T) {
	v := loadAccountKeysVector(t)
	keys, err := NewAccountKeys([]byte(v.Password))
	if err != nil {
		t.Fatalf("NewAccountKeys: %v", err)
	}
	if got, want := slices.Sorted(maps.Keys(keys.Params)), slices.Sorted(maps.Keys(v.Fields)); !slices.Equal(got, want) {
		t.Fatalf("e2ee_setup fields drifted from the vector:\n got %v\nwant %v", got, want)
	}
	checkAccountKeys(t, keys.Params, v.Password, v.Wraps, keys.RecoveryKey)
}

func TestRecoveryViewMigrationVectorMovesTheCopyOffX25519(t *testing.T) {
	var m recoveryViewMigrationVector
	readVector(t, "recovery_view_migration_v1.json", &m)
	if m.VectorKind != "recovery_view_migration_v1" || m.AD != crypto.RecoveryViewAD {
		t.Fatalf("unexpected migration vector %q with ad %q", m.VectorKind, m.AD)
	}
	old := loadAccountKeysVectorFile(t, m.Source, "account_keys_v1")
	recoveryKey, err := base64.StdEncoding.DecodeString(old.RecoveryKeyB64)
	if err != nil {
		t.Fatalf("recovery key: %v", err)
	}
	pdk := vectorPDK(t, old.Fields, old.Password)
	x25519, err := crypto.DecryptWithKey(vectorField(t, old.Fields, "encrypted_private_key"), vectorField(t, old.Fields, "private_key_nonce"), pdk)
	if err != nil {
		t.Fatalf("open x25519: %v", err)
	}
	legacy, err := crypto.DecryptWithKey(vectorField(t, old.Fields, "recovery_encrypted_key"), vectorField(t, old.Fields, "recovery_key_nonce"), x25519)
	if err != nil || !bytes.Equal(legacy, recoveryKey) {
		t.Fatalf("the v1 row no longer reproduces the X25519-keyed copy it was cut from: %v", err)
	}
	view, nonce := vectorField(t, m.Fields, "recovery_view_key"), vectorField(t, m.Fields, "recovery_view_nonce")
	got, err := crypto.DecryptWithKeyAD(view, nonce, pdk, []byte(m.AD))
	if err != nil || !bytes.Equal(got, recoveryKey) {
		t.Fatalf("migrated copy does not open to the same recovery key under pdk: %v", err)
	}
	if _, err := crypto.DecryptWithKeyAD(view, nonce, pdk, nil); err == nil {
		t.Fatal("migrated copy opens without its associated data")
	}
	for _, ad := range [][]byte{nil, []byte(m.AD)} {
		if _, err := crypto.DecryptWithKeyAD(view, nonce, x25519, ad); err == nil {
			t.Fatal("migrated copy opens under the X25519 private key alone")
		}
	}
	priv, err := crypto.DecryptWithKey(vectorField(t, old.Fields, "recovery_private_key_encrypted"), vectorField(t, old.Fields, "recovery_private_key_nonce"), got)
	if err != nil || !bytes.Equal(priv, x25519) {
		t.Fatalf("migrated recovery key no longer opens the recovery wrap: %v", err)
	}
}

func TestGenerateAccountKeysVector(t *testing.T) {
	if os.Getenv("PIGCLOUD_GEN_VECTORS") != "1" {
		t.Skip("vector generation; set PIGCLOUD_GEN_VECTORS=1 to regenerate the fixture")
	}
	keys, err := NewAccountKeys([]byte(accountKeysVectorPassword))
	if err != nil {
		t.Fatalf("NewAccountKeys: %v", err)
	}
	v := accountKeysVector{
		VectorKind:  "account_keys_v2",
		SpecVersion: 2,
		Description: "The user_encryption_keys column map a client sends at first key setup. Each wraps row is XChaCha20-Poly1305 of secret `plain` under secret `key`, with the row's `ad` as associated data when present and none otherwise; pdk is Argon2id(password, kdf_salt, kdf_ops_limit, kdf_mem_limit). A conforming client opens every row, reads one value per secret, derives the four published keys from the opened privates and verifies key_bundle_sig; no row opens under x25519_sk alone. Clients check their own fresh setup output against the same rows and field set.",
		Generator: map[string]string{
			"impl":         "go",
			"package":      "pigcloud/internal/e2ee",
			"function":     "NewAccountKeys",
			"tool":         "cli/internal/e2ee/account_keys_conformance_test.go (PIGCLOUD_GEN_VECTORS=1 go test -run TestGenerateAccountKeysVector)",
			"generated_at": time.Now().UTC().Format(time.RFC3339),
		},
		Password:       accountKeysVectorPassword,
		RecoveryKeyB64: base64.StdEncoding.EncodeToString(keys.RecoveryKey),
		Wraps:          accountWraps,
		Fields:         keys.Params,
	}
	writeVector(t, "account_keys_v2.json", v)
}

func TestGenerateRecoveryViewMigrationVector(t *testing.T) {
	if os.Getenv("PIGCLOUD_GEN_VECTORS") != "1" {
		t.Skip("vector generation; set PIGCLOUD_GEN_VECTORS=1 to regenerate the fixture")
	}
	old := loadAccountKeysVectorFile(t, "account_keys_v1.json", "account_keys_v1")
	recoveryKey, err := base64.StdEncoding.DecodeString(old.RecoveryKeyB64)
	if err != nil {
		t.Fatalf("recovery key: %v", err)
	}
	view, nonce, err := crypto.EncryptWithKeyAD(recoveryKey, vectorPDK(t, old.Fields, old.Password), []byte(crypto.RecoveryViewAD))
	if err != nil {
		t.Fatalf("wrap view copy: %v", err)
	}
	writeVector(t, "recovery_view_migration_v1.json", recoveryViewMigrationVector{
		VectorKind:  "recovery_view_migration_v1",
		SpecVersion: 1,
		Description: "The unlock-time migration of an account_keys_v1 row: the recovery key held in recovery_encrypted_key (XChaCha20-Poly1305 under x25519_sk) moves to recovery_view_key, XChaCha20-Poly1305 under the source row's pdk with `ad` as associated data, and the v1 pair is cleared. The migrated copy opens to the source recovery_key_b64 and never under x25519_sk.",
		Generator: map[string]string{
			"impl":         "go",
			"package":      "pigcloud/internal/e2ee",
			"tool":         "cli/internal/e2ee/account_keys_conformance_test.go (PIGCLOUD_GEN_VECTORS=1 go test -run TestGenerateRecoveryViewMigrationVector)",
			"generated_at": time.Now().UTC().Format(time.RFC3339),
		},
		Source: "account_keys_v1.json",
		AD:     crypto.RecoveryViewAD,
		Fields: map[string]string{
			"recovery_view_key":   base64.StdEncoding.EncodeToString(view),
			"recovery_view_nonce": base64.StdEncoding.EncodeToString(nonce),
		},
	})
}

func writeVector(t *testing.T, name string, v any) {
	t.Helper()
	body, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(vectorPath(name), append(body, '\n'), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
}
