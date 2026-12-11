package mobile

import (
	"errors"
	"regexp"

	"pigcloud/internal/crypto"
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Session) ContentTag(plaintextSHA256Hex string) (out string, err error) {
	defer recovered("ContentTag", &err)

	if !sha256Hex.MatchString(plaintextSHA256Hex) {
		return "", errors.New("the plaintext digest is not 64 lowercase hex characters")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.keys.IsBackground() && !s.keys.EnsureKeysFromAgent() {
		return "", errors.New("no key set is unlocked")
	}
	nameKey, err := s.keys.NameKey()
	if err != nil {
		return "", err
	}
	if len(nameKey) == 0 {
		return "", errors.New("the unlocked key set holds no name key")
	}
	return crypto.ComputePlaintextHmac(plaintextSHA256Hex, nameKey)
}
