package e2ee

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"pigcloud/internal/api"
	"pigcloud/internal/crypto"
)

func TestSealUploadRoundTripsThroughTheDownloadChecks(t *testing.T) {
	isolateKeyEnv(t)
	f := unlockFixture(t)
	workDir := t.TempDir()

	plaintext := randKey(t, 5*1024+3)
	localPath := filepath.Join(workDir, "pack.bin")
	if err := os.WriteFile(localPath, plaintext, 0600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	sealed, err := SealUpload(localPath, "/Backups/laptop/data/ab/abcdef", NodeRef{}, workDir)
	if err != nil {
		t.Fatalf("SealUpload: %v", err)
	}
	opts := sealed.Options

	ciphertext, err := os.ReadFile(sealed.EncryptedPath)
	if err != nil {
		t.Fatalf("read ciphertext: %v", err)
	}
	dl := &api.DownloadResult{
		E2EE:             true,
		SealedKey:        opts["sealed_key"],
		EncryptionMeta:   opts["encryption_meta"],
		SignatureEd25519: opts["signature_ed25519"],
		SignatureMldsa:   opts["signature_mldsa"],
		SigningPkEd25519: opts["signing_pk_ed25519"],
		SigningPkMldsa:   opts["signing_pk_mldsa"],
	}
	if err := RequireEncryptedDownload(dl); err != nil {
		t.Fatalf("download guard: %v", err)
	}
	if err := VerifyDownloadIntegrityWithSigningKey(bytes.NewReader(ciphertext), dl, f.signPriv); err != nil {
		t.Fatalf("sealed upload fails the download signature check: %v", err)
	}

	sealedKey, err := base64.StdEncoding.DecodeString(dl.SealedKey)
	if err != nil {
		t.Fatalf("sealed key: %v", err)
	}
	dataKey, err := crypto.UnsealDataKey(sealedKey, f.priv)
	if err != nil {
		t.Fatalf("owner cannot unseal the data key: %v", err)
	}
	metaJSON, err := base64.StdEncoding.DecodeString(dl.EncryptionMeta)
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	var meta crypto.EncryptionMetadata
	if err := json.Unmarshal(metaJSON, &meta); err != nil {
		t.Fatalf("metadata is not JSON: %v", err)
	}
	outPath := filepath.Join(workDir, "roundtrip.bin")
	if err := crypto.DecryptFile(sealed.EncryptedPath, outPath, dataKey, &meta); err != nil {
		t.Fatalf("sealed upload does not decrypt: %v", err)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read round trip: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("round trip changed the file contents")
	}
	if name := OpenDisplayName(opts["e2ee_display_name"], f.priv); name != "abcdef" {
		t.Fatalf("sealed display name opens as %q, want abcdef", name)
	}
}
