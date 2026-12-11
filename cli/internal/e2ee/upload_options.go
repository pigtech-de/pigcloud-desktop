package e2ee

import (
	"encoding/base64"
	"os"
	"path"
	"strings"

	"pigcloud/internal/crypto"
)

type SealedUpload struct {
	EncryptedPath string
	Options       map[string]string
}

func SealUpload(localPath, remoteFilePath string, ref NodeRef, stagingDir string) (*SealedUpload, error) {
	return defaultSession.SealUpload(localPath, remoteFilePath, ref, stagingDir)
}

func (s *Session) SealUpload(localPath, remoteFilePath string, ref NodeRef, stagingDir string) (*SealedUpload, error) {
	pub, err := s.PublicKey()
	if err != nil {
		return nil, err
	}
	nameKey, err := s.NameKey()
	if err != nil {
		return nil, err
	}
	if stagingDir == "" {
		stagingDir = s.StagingDir()
	}

	dataKey, err := crypto.GenerateDataKey()
	if err != nil {
		return nil, fault("Failed to generate data key", err)
	}
	defer clear(dataKey)

	tempFile, err := os.CreateTemp(stagingDir, "pigcloud-e2ee-*")
	if err != nil {
		return nil, fault("Failed to create temp file", err)
	}
	tempPath := tempFile.Name()
	tempFile.Close()

	sealed, err := s.sealUploadTo(localPath, tempPath, remoteFilePath, ref, dataKey, pub, nameKey)
	if err != nil {
		os.Remove(tempPath)
		return nil, err
	}
	return sealed, nil
}

func (s *Session) sealUploadTo(localPath, tempPath, remoteFilePath string, ref NodeRef, dataKey []byte, pub *crypto.PublicKeySet, nameKey []byte) (*SealedUpload, error) {
	meta, err := crypto.EncryptFile(localPath, tempPath, dataKey)
	if err != nil {
		return nil, fault("Failed to encrypt file", err)
	}
	sealedKey, err := crypto.SealDataKey(dataKey, pub)
	if err != nil {
		return nil, fault("Failed to seal data key", err)
	}
	metaJSON, err := meta.WireJSON()
	if err != nil {
		return nil, fault("Failed to encode encryption metadata", err)
	}
	sigs, err := s.SignEncryptedFile(tempPath)
	if err != nil {
		return nil, err
	}

	fullPath := strings.Trim(remoteFilePath, "/")
	name := path.Base(fullPath)
	options := map[string]string{
		"sealed_key":         base64.StdEncoding.EncodeToString(sealedKey),
		"encryption_meta":    base64.StdEncoding.EncodeToString(metaJSON),
		"_original_name":     name,
		"signature_ed25519":  sigs.SignatureEd25519B64,
		"signature_mldsa":    sigs.SignatureMldsaB64,
		"signing_pk_ed25519": sigs.SigningPkEd25519B64,
		"signing_pk_mldsa":   sigs.SigningPkMldsaB64,
	}
	if nameKey != nil {
		if hmac, err := crypto.ComputePlaintextHmac(meta.PlaintextSHA256, nameKey); err == nil {
			options["plaintext_hmac"] = hmac
		}
	}
	if err := s.AddE2eeNameFields(options, name, fullPath); err != nil {
		return nil, err
	}
	if ref.ID != "" {
		AddNodeRef(options, ref)
	}
	if dir := path.Dir(fullPath); dir != "." && dir != "" {
		if err := s.AddPathTokensFor(options, dir, SelfAndAncestors); err != nil {
			return nil, err
		}
	}
	return &SealedUpload{EncryptedPath: tempPath, Options: options}, nil
}
