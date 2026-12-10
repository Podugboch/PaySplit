// Package dataprotection provides versioned, record-bound field
// encryption for sensitive application data (Security 2.0 Phase 12).
//
// Design (ADR-006): AES-256-GCM with a fresh crypto/rand nonce per
// message; associated data binds purpose + record identity + field
// identity + format version, so ciphertexts cannot be substituted
// between records, fields, or purposes. Keys are identified (kid) and
// versioned: encryption uses the current key, decryption accepts any
// configured key, and ReEncrypt performs resumable rotation rewrites.
// The interface is deliberately small so a managed KMS can replace key
// custody later without changing callers.
package dataprotection

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const formatPrefix = "v1"

// ErrUnknownKey is returned when a ciphertext references an unconfigured kid.
var ErrUnknownKey = errors.New("dataprotection: unknown key id")

// ErrUnsupportedVersion is returned for malformed/unknown envelopes.
var ErrUnsupportedVersion = errors.New("dataprotection: unsupported ciphertext version")

// Cipher encrypts fields under a keyring. Safe for concurrent use.
type Cipher struct {
	current string
	keys    map[string][]byte
}

// ParseKeys parses "kid1:<base64-key>,kid2:<base64-key>" where each key
// base64-decodes (standard or raw URL encoding) to >= 32 bytes.
// currentKID must be one of the kids.
func ParseKeys(spec, currentKID string) (*Cipher, error) {
	c := &Cipher{keys: map[string][]byte{}}
	for _, entry := range strings.Split(spec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		kid, material, ok := strings.Cut(entry, ":")
		kid = strings.TrimSpace(kid)
		if !ok || kid == "" {
			return nil, fmt.Errorf("dataprotection: key entry must be 'kid:<base64-key>'")
		}
		if _, dup := c.keys[kid]; dup {
			return nil, fmt.Errorf("dataprotection: duplicate key id %q", kid)
		}
		key, err := decodeKey(material)
		if err != nil {
			return nil, fmt.Errorf("dataprotection: key %q: %w", kid, err)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("dataprotection: key %q must decode to exactly 32 bytes (AES-256)", kid)
		}
		c.keys[kid] = key
	}
	if len(c.keys) == 0 {
		return nil, fmt.Errorf("dataprotection: no keys configured")
	}
	if _, ok := c.keys[currentKID]; !ok {
		return nil, fmt.Errorf("dataprotection: current key id %q is not configured", currentKID)
	}
	c.current = currentKID
	return c, nil
}

func decodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding, base64.URLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 key material")
}

// AAD builds the canonical associated data: format, kid, purpose, record, field.
// Including the kid authenticates the envelope's key selection metadata:
// substituting a different configured kid fails authentication.
func AAD(kid, purpose, recordID, field string) []byte {
	return []byte(strings.Join([]string{
		"paysplit-field-encryption-v1", kid, purpose, recordID, field,
	}, "\x00"))
}

func validateBinding(purpose, recordID, field string) error {
	for _, part := range []string{purpose, recordID, field} {
		if part == "" || strings.ContainsRune(part, '\x00') {
			return fmt.Errorf("dataprotection: purpose/record/field must be non-empty and NUL-free")
		}
	}
	return nil
}

// Encrypt encrypts plaintext under the current key for (purpose, record, field).
func (c *Cipher) Encrypt(purpose, recordID, field, plaintext string) (string, error) {
	if err := validateBinding(purpose, recordID, field); err != nil {
		return "", err
	}
	key := c.keys[c.current]
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("dataprotection: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("dataprotection: gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("dataprotection: nonce: %w", err)
	}
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), AAD(c.current, purpose, recordID, field))
	return formatPrefix + "." + c.current + "." + base64.RawURLEncoding.EncodeToString(ct), nil
}

// Decrypt verifies and decrypts any configured-key ciphertext. Unknown
// kids/versions and authentication failures fail closed.
func (c *Cipher) Decrypt(purpose, recordID, field, ciphertext string) (string, error) {
	if err := validateBinding(purpose, recordID, field); err != nil {
		return "", err
	}
	parts := strings.SplitN(ciphertext, ".", 3)
	if len(parts) != 3 || parts[0] != formatPrefix {
		return "", ErrUnsupportedVersion
	}
	key, ok := c.keys[parts[1]]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrUnknownKey, parts[1])
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", fmt.Errorf("dataprotection: decode: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("dataprotection: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("dataprotection: gcm: %w", err)
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("dataprotection: ciphertext too short")
	}
	pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], AAD(parts[1], purpose, recordID, field))
	if err != nil {
		return "", fmt.Errorf("dataprotection: authentication failed: %w", err)
	}
	return string(pt), nil
}

// CurrentKID returns the active encryption key id.
func (c *Cipher) CurrentKID() string { return c.current }

// KeyIDOf extracts the kid from an envelope without decrypting.
func KeyIDOf(ciphertext string) (string, bool) {
	parts := strings.SplitN(ciphertext, ".", 3)
	if len(parts) != 3 || parts[0] != formatPrefix {
		return "", false
	}
	return parts[1], true
}

// ReEncrypt decrypts and re-encrypts under the current key (rotation
// rewrite). Already-current ciphertexts are returned unchanged.
func (c *Cipher) ReEncrypt(purpose, recordID, field, ciphertext string) (string, error) {
	if kid, ok := KeyIDOf(ciphertext); ok && kid == c.current {
		return ciphertext, nil
	}
	pt, err := c.Decrypt(purpose, recordID, field, ciphertext)
	if err != nil {
		return "", err
	}
	return c.Encrypt(purpose, recordID, field, pt)
}

// GenerateKeyMaterial returns a fresh 32-byte key, base64-encoded, for
// operator use in DATA_ENCRYPTION_KEYS configuration. Never log keys.
func GenerateKeyMaterial() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("dataprotection: generate key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
