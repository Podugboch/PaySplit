package salaryid

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// SenderKeys carries the versioned HMAC key set for sender-account
// fingerprints (Phase 10C.5, decision D5 refinement): current key is
// identified by version; previous keys keep verification of fingerprints
// minted before a rotation. Stored fingerprints are written as
// "<version>:<hex>", except legacy bare-hex values (pre-versioning),
// which Matches also accepts against every known key.
type SenderKeys struct {
	CurrentVersion string
	CurrentKey     string
	Previous       map[string]string // version -> key material
}

// ParseSenderKeys builds the key set from config values. previous uses
// the KYC-style format "v0:<material>,v1:<material>".
func ParseSenderKeys(version, current, previous string) SenderKeys {
	k := SenderKeys{CurrentVersion: strings.TrimSpace(version), CurrentKey: current, Previous: map[string]string{}}
	if k.CurrentVersion == "" {
		k.CurrentVersion = "v1"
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
		k.Previous[ver] = material
	}
	return k
}

func fingerprintBare(key, provider, bank, accountNumber string) string {
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, accountNumber)
	if digits == "" || key == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(strings.ToLower(provider) + "|" + bank + "|" + digits))
	return hex.EncodeToString(mac.Sum(nil))
}

// FingerprintCurrent mints a fingerprint under the current key in
// versioned storage format "<version>:<hex>".
func (k SenderKeys) FingerprintCurrent(provider, bank, accountNumber string) string {
	bare := fingerprintBare(k.CurrentKey, provider, bank, accountNumber)
	if bare == "" {
		return ""
	}
	ver := k.CurrentVersion
	if ver == "" {
		ver = "v1"
	}
	return ver + ":" + bare
}

// AllFingerprints returns every stored form of one sender account under
// the full key ring: the versioned and bare forms for the current key,
// then for each previous key (versions ascending). This is the candidate
// set Matches checks, exposed so payroll-source creation can persist the
// whole set (migration 00016) and enforce cross-version transactional
// uniqueness (B17). Returns nil when no key/digits are available.
func (k SenderKeys) AllFingerprints(provider, bank, accountNumber string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	vers := make([]string, 0, len(k.Previous))
	for ver := range k.Previous {
		vers = append(vers, ver)
	}
	// Deterministic order: current first, previous versions ascending.
	for i := 1; i < len(vers); i++ {
		for j := i; j > 0 && vers[j] < vers[j-1]; j-- {
			vers[j], vers[j-1] = vers[j-1], vers[j]
		}
	}
	type kv struct{ ver, key string }
	ring := []kv{{k.CurrentVersion, k.CurrentKey}}
	for _, ver := range vers {
		ring = append(ring, kv{ver, k.Previous[ver]})
	}
	for _, e := range ring {
		bare := fingerprintBare(e.key, provider, bank, accountNumber)
		if bare == "" {
			continue
		}
		ver := e.ver
		if ver == "" {
			ver = "v1"
		}
		add(ver + ":" + bare)
		add(bare)
	}
	return out
}

// FingerprintForms derives the forms knowable from a stored fingerprint
// alone (itself plus its bare hex part). Used for deposit-sourced payroll
// sources created before/without a stored form set.
func FingerprintForms(stored string) []string {
	stored = strings.TrimSpace(stored)
	if stored == "" {
		return nil
	}
	out := []string{stored}
	if i := strings.Index(stored, ":"); i >= 0 && i+1 < len(stored) {
		out = append(out, stored[i+1:])
	}
	return out
}

// Matches reports whether a stored fingerprint corresponds to the given
// sender account under the current or any previous key (including
// legacy bare-hex stored values).
func (k SenderKeys) Matches(stored, provider, bank, accountNumber string) bool {
	stored = strings.TrimSpace(stored)
	if stored == "" {
		return false
	}
	candidates := []string{}
	if cur := k.FingerprintCurrent(provider, bank, accountNumber); cur != "" {
		candidates = append(candidates, cur)
		if i := strings.Index(cur, ":"); i >= 0 {
			candidates = append(candidates, cur[i+1:]) // bare form
		}
	}
	for ver, key := range k.Previous {
		bare := fingerprintBare(key, provider, bank, accountNumber)
		if bare == "" {
			continue
		}
		candidates = append(candidates, ver+":"+bare, bare)
	}
	for _, c := range candidates {
		if hmac.Equal([]byte(c), []byte(stored)) {
			return true
		}
	}
	return false
}
