package mobile

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pigcloud/internal/crypto"
)

const contentTagVectorPath = "../../tests/vectors/content_tag_v1.json"

type contentTagCase struct {
	Label              string `json:"label"`
	PlaintextB64       string `json:"plaintext_b64"`
	PlaintextSHA256Hex string `json:"plaintext_sha256_hex"`
	TagHex             string `json:"tag_hex"`
}

type contentTagVector struct {
	VectorKind  string            `json:"vector_kind"`
	SpecVersion int               `json:"spec_version"`
	Description string            `json:"description"`
	Generator   map[string]string `json:"generator"`
	NameKeyHex  string            `json:"name_key_hex"`
	Cases       []contentTagCase  `json:"cases"`
}

func TestGenerateContentTagVector(t *testing.T) {
	if os.Getenv("PIGCLOUD_GEN_VECTORS") != "1" {
		t.Skip("set PIGCLOUD_GEN_VECTORS=1 to regenerate tests/vectors/content_tag_v1.json")
	}
	nameKey := sha256.Sum256([]byte("pigcloud content_tag_v1 name key"))
	vector := contentTagVector{
		VectorKind:  "content_tag",
		SpecVersion: 1,
		Description: "plaintext_hmac, the per-account dedup tag: lowercase hex HMAC-SHA256(name_key, raw SHA-256 of the plaintext). Every conforming impl must turn plaintext_sha256_hex into tag_hex under name_key_hex; the camera roll compares it with the server's stored tag to adopt a file already in the cloud.",
		Generator: map[string]string{
			"impl":         "go",
			"package":      "pigcloud/mobile",
			"function":     "Session.ContentTag",
			"tool":         "cli/mobile/content_tag_test.go (PIGCLOUD_GEN_VECTORS=1 go test -run TestGenerateContentTagVector pigcloud/mobile)",
			"generated_at": time.Now().UTC().Format(time.RFC3339),
		},
		NameKeyHex: hex.EncodeToString(nameKey[:]),
	}
	for _, c := range []struct{ label, plaintext string }{
		{"empty file", ""},
		{"one byte", "a"},
		{"jpeg header", "\xff\xd8\xff\xe0\x00\x10JFIF\x00"},
	} {
		digest := sha256.Sum256([]byte(c.plaintext))
		tag, err := crypto.ComputePlaintextHmac(hex.EncodeToString(digest[:]), nameKey[:])
		if err != nil {
			t.Fatalf("tag %s: %v", c.label, err)
		}
		vector.Cases = append(vector.Cases, contentTagCase{c.label, base64.StdEncoding.EncodeToString([]byte(c.plaintext)), hex.EncodeToString(digest[:]), tag})
	}
	out, err := json.MarshalIndent(vector, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Clean(contentTagVectorPath), append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestContentTagFromABackgroundSessionMatchesTheSharedVector(t *testing.T) {
	raw, err := os.ReadFile(contentTagVectorPath)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var vector contentTagVector
	if err := json.Unmarshal(raw, &vector); err != nil || vector.VectorKind != "content_tag" || len(vector.Cases) == 0 {
		t.Fatalf("unusable vector: %v", err)
	}
	nameKey, err := hex.DecodeString(vector.NameKeyHex)
	if err != nil || len(nameKey) != crypto.NameKeySize {
		t.Fatalf("name key: %v", err)
	}

	payload, _ := base64.StdEncoding.DecodeString(backgroundMaterialB64(t))
	copy(payload[1:1+crypto.NameKeySize], nameKey)
	s, _ := newTestSession(t)
	if _, err := s.ContentTag(vector.Cases[0].PlaintextSHA256Hex); err == nil {
		t.Fatal("a session holding no keys produced a tag")
	}
	if err := s.UnlockBackground(base64.StdEncoding.EncodeToString(payload)); err != nil {
		t.Fatalf("UnlockBackground: %v", err)
	}

	for _, c := range vector.Cases {
		plaintext, _ := base64.StdEncoding.DecodeString(c.PlaintextB64)
		digest := sha256.Sum256(plaintext)
		if hex.EncodeToString(digest[:]) != c.PlaintextSHA256Hex {
			t.Fatalf("%s: the vector's digest does not match its plaintext", c.Label)
		}
		got, err := s.ContentTag(c.PlaintextSHA256Hex)
		if err != nil {
			t.Fatalf("%s: ContentTag: %v", c.Label, err)
		}
		if got != c.TagHex {
			t.Errorf("%s: tag %s, the web and the server hold %s", c.Label, got, c.TagHex)
		}
	}
	if _, err := s.ContentTag("ABC"); err == nil {
		t.Error("a malformed digest produced a tag")
	}
}
