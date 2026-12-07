package kyc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// IdentityKeys holds the versioned HMAC keys used to fingerprint BVN/NIN
// values for identity binding and duplicate detection. Fingerprints are
// NEVER unkeyed hashes: an unkeyed hash of an 11-digit identifier is
// trivially enumerable. The current version signs new fingerprints;
// previous versions are retained so duplicate detection keeps working
// across key rotation (historical fingerprints under old keys are matched
// by computing the same identifier under every configured key).
type IdentityKeys struct {
	CurrentVersion string
	Keys           map[string][]byte
}

// ParseIdentityKeys builds the keyring from configuration. Current key
// material may be hex (recommended, e.g. `openssl rand -hex 32`) or raw.
// PreviousKeys format: "v0:<hex-or-raw>,v00:<...>". Entries whose material
// decodes to fewer than 16 bytes are ignored (treated as unconfigured).
func ParseIdentityKeys(version, current, previous string) IdentityKeys {
	keys := IdentityKeys{CurrentVersion: strings.TrimSpace(version), Keys: map[string][]byte{}}
	if keys.CurrentVersion == "" {
		keys.CurrentVersion = "v1"
	}
	if b := decodeKeyMaterial(current); b != nil {
		keys.Keys[keys.CurrentVersion] = b
	}
	for _, entry := range strings.Split(previous, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		ver, material, ok := strings.Cut(entry, ":")
		if !ok {
			continue
		}
		ver = strings.TrimSpace(ver)
		if ver == "" {
			continue
		}
		if b := decodeKeyMaterial(material); b != nil {
			keys.Keys[ver] = b
		}
	}
	return keys
}

func decodeKeyMaterial(s string) []byte {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if len(s) >= 32 && len(s)%2 == 0 {
		if b, err := hex.DecodeString(s); err == nil {
			return b
		}
	}
	if len(s) < 16 {
		return nil
	}
	return []byte(s)
}

// Configured reports whether at least one usable key exists.
func (k IdentityKeys) Configured() bool { return len(k.Keys) > 0 }

// Fingerprints computes the versioned HMAC fingerprint of a normalized
// identity number under EVERY configured key, in deterministic version
// order. The first entry (current version where present) is the primary
// fingerprint stored on new verification attempts.
func (k IdentityKeys) Fingerprints(idType, rawNumber string) []string {
	if len(k.Keys) == 0 {
		return nil
	}
	digits := normalizeDigits(rawNumber)
	if digits == "" {
		return nil
	}
	versions := make([]string, 0, len(k.Keys))
	for v := range k.Keys {
		versions = append(versions, v)
	}
	sort.Strings(versions)
	// Current version first so callers can treat element 0 as primary.
	sort.SliceStable(versions, func(i, j int) bool { return versions[i] == k.CurrentVersion })
	out := make([]string, 0, len(versions))
	for _, v := range versions {
		mac := hmac.New(sha256.New, k.Keys[v])
		mac.Write([]byte("paysplit-kyc-identity-v1:" + idType + ":" + digits))
		out = append(out, v+":"+hex.EncodeToString(mac.Sum(nil)))
	}
	return out
}

// PrimaryFingerprint returns the current-version fingerprint, or "".
func (k IdentityKeys) PrimaryFingerprint(idType, rawNumber string) string {
	fps := k.Fingerprints(idType, rawNumber)
	if len(fps) == 0 {
		return ""
	}
	return fps[0]
}
