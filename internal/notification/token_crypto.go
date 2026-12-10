package notification

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

// tokenPlaceholder stands in for the one-time token in the persisted
// email body. The derived body sent to the provider substitutes the
// decrypted token in memory only.
const tokenPlaceholder = "__ONE_TIME_TOKEN__" // #nosec G101 -- placeholder marker substituted in-memory, not a credential

// tokenCipherPrefix versions the ciphertext envelope. Decryption accepts
// only known prefixes; unknown versions fail closed.
//   - v1 (Phase 11): AAD = type|recipient|subject (metadata-bound).
//   - v2 (Phase 12): AAD additionally binds the immutable notification
//     record id and the field name, so ciphertexts cannot be substituted
//     between records (including identical-metadata records), fields, or
//     purposes.
const tokenCipherPrefix = "v1."
const tokenCipherPrefixV2 = "v2."

func tokenKey(pepper string) []byte {
	h := hmac.New(sha256.New, []byte(pepper))
	h.Write([]byte("paysplit-notification-token-v1"))
	return h.Sum(nil)
}

// TokenAAD binds a ciphertext to its notification record's identity
// fields, so a ciphertext copied to another row (different type,
// recipient, or subject) fails authentication on delivery. Legacy v1.
func TokenAAD(typ, recipient, subject string) []byte {
	return []byte(strings.Join([]string{"paysplit-notification-token-v1", typ, recipient, subject}, "\x00"))
}

// TokenAADV2 binds a ciphertext to the immutable record id, field name,
// security purpose, type/recipient/subject, and format version.
func TokenAADV2(recordID, typ, recipient, subject, field string) []byte {
	return []byte(strings.Join([]string{
		"paysplit-notification-token-v2", recordID, typ, recipient, subject, field,
	}, "\x00"))
}

// EncryptTokenForRecord encrypts under the v2 record-bound envelope.
func EncryptTokenForRecord(pepper, recordID, typ, recipient, subject, field, token string) (string, error) {
	ct, err := encryptWithAAD(pepper, TokenAADV2(recordID, typ, recipient, subject, field), token)
	if err != nil {
		return "", err
	}
	return tokenCipherPrefixV2 + ct, nil
}

func encryptWithAAD(pepper string, aad []byte, token string) (string, error) {
	block, err := aes.NewCipher(tokenKey(pepper))
	if err != nil {
		return "", fmt.Errorf("notification token cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("notification token gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("notification token nonce: %w", err)
	}
	ct := gcm.Seal(nonce, nonce, []byte(token), aad)
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

// EncryptToken encrypts a one-time token for outbox persistence
// (AES-256-GCM, random 96-bit nonce per message, key derived from the
// server pepper by HMAC domain separation — the pepper itself is never
// used directly as a cipher key, and no JWT/HMAC fingerprint secret is
// reused here). Legacy v1 envelope; new writes use EncryptTokenForRecord.
func EncryptToken(pepper string, aad []byte, token string) (string, error) {
	ct, err := encryptWithAAD(pepper, aad, token)
	if err != nil {
		return "", err
	}
	return tokenCipherPrefix + ct, nil
}

// DecryptToken reverses EncryptToken (legacy v1 envelope).
func DecryptToken(pepper string, aad []byte, ciphertext string) (string, error) {
	if !strings.HasPrefix(ciphertext, tokenCipherPrefix) {
		return "", fmt.Errorf("notification token ciphertext: unsupported version")
	}
	return decryptWithAAD(pepper, aad, strings.TrimPrefix(ciphertext, tokenCipherPrefix))
}

// DecryptTokenAny decrypts v2 (record-bound) or legacy v1 ciphertexts.
// All other versions, tampering, and substitutions fail closed.
func DecryptTokenAny(pepper, recordID, typ, recipient, subject, field, ciphertext string) (string, error) {
	switch {
	case strings.HasPrefix(ciphertext, tokenCipherPrefixV2):
		return decryptWithAAD(pepper, TokenAADV2(recordID, typ, recipient, subject, field), strings.TrimPrefix(ciphertext, tokenCipherPrefixV2))
	case strings.HasPrefix(ciphertext, tokenCipherPrefix):
		return decryptWithAAD(pepper, TokenAAD(typ, recipient, subject), strings.TrimPrefix(ciphertext, tokenCipherPrefix))
	default:
		return "", fmt.Errorf("notification token ciphertext: unsupported version")
	}
}

func decryptWithAAD(pepper string, aad []byte, encoded string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("notification token decode: %w", err)
	}
	block, err := aes.NewCipher(tokenKey(pepper))
	if err != nil {
		return "", fmt.Errorf("notification token cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("notification token gcm: %w", err)
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("notification token ciphertext too short")
	}
	pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], aad)
	if err != nil {
		return "", fmt.Errorf("notification token decrypt: %w", err)
	}
	return string(pt), nil
}
