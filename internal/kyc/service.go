package kyc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/user"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Notifier sends KYC status emails.
type Notifier interface {
	SendKYCStatus(ctx context.Context, u *user.User, status string, tier int) error
}

// NopNotifier discards KYC notifications.
type NopNotifier struct{}

// SendKYCStatus implements Notifier.
func (NopNotifier) SendKYCStatus(context.Context, *user.User, string, int) error { return nil }

// webhookTolerance is Bytid's documented replay window: signatures older than
// five minutes are rejected.
const webhookTolerance = 5 * time.Minute

// Service implements identity verification and KYC state transitions.
type Service struct {
	db                    *database.DB
	repo                  *Repository
	users                 *user.Repository
	provider              Provider
	notifier              Notifier
	log                   *slog.Logger
	limits                Limits
	webhookSecret         string
	webhookSecretPrevious string
	identityKeys          IdentityKeys
	now                   func() time.Time
}

// NewService wires the KYC service.
// SetPreviousWebhookSecret configures the previous Bytid signing
// secret accepted only inside the operator-managed rotation window.
func (s *Service) SetPreviousWebhookSecret(secret string) { s.webhookSecretPrevious = secret }

func NewService(db *database.DB, repo *Repository, users *user.Repository, provider Provider,
	notifier Notifier, log *slog.Logger, limits Limits, webhookSecret string, identityKeys IdentityKeys) *Service {
	if notifier == nil {
		notifier = NopNotifier{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &Service{db: db, repo: repo, users: users, provider: provider, notifier: notifier,
		log: log, limits: limits, webhookSecret: webhookSecret, identityKeys: identityKeys, now: time.Now}
}

// Limits returns the configured tier policy.
func (s *Service) Limits() Limits { return s.limits }

// BackfillDemographicsEncryption encrypts legacy plaintext demographics
// in bounded batches (Phase 12). Resumable and idempotent; intended for
// the worker maintenance loop.
func (s *Service) BackfillDemographicsEncryption(ctx context.Context, limit int) (int, error) {
	return s.repo.BackfillDemographicsEncryption(ctx, s.db.Pool, limit)
}

// StatusResponse is the KYC summary returned to a user.
type StatusResponse struct {
	KYCStatus     string         `json:"kyc_status"`
	KYCTier       int            `json:"kyc_tier"`
	Verifications []Verification `json:"verifications"`
}

// Status returns the user's KYC state and latest attempts.
func (s *Service) Status(ctx context.Context, userID uuid.UUID) (*StatusResponse, error) {
	u, err := s.users.GetByID(ctx, s.db.Pool, userID)
	if err != nil {
		return nil, err
	}
	vs, err := s.repo.LatestByUser(ctx, s.db.Pool, userID)
	if err != nil {
		return nil, err
	}
	return &StatusResponse{KYCStatus: u.KYCStatus, KYCTier: u.KYCTier, Verifications: vs}, nil
}

// NINInput carries a NIN and the optional demographic fields Bytid can compare
// against the record.
type NINInput struct {
	NIN               string `json:"nin"`
	FirstName         string `json:"first_name,omitempty"`
	LastName          string `json:"last_name,omitempty"`
	DOB               string `json:"dob,omitempty"` // YYYY-MM-DD
	SelfieImage       string `json:"selfie_image,omitempty"`
	LivenessSessionID string `json:"liveness_session_id,omitempty"`
}

// SubmitNIN verifies a NIN. The raw number is validated, sent to the provider
// and discarded; only a masked form is stored.
func (s *Service) SubmitNIN(ctx context.Context, userID uuid.UUID, nin string) (*Verification, *user.User, error) {
	return s.SubmitNINInput(ctx, userID, NINInput{NIN: nin})
}

// SubmitNINInput verifies a NIN, optionally with face matching.
func (s *Service) SubmitNINInput(ctx context.Context, userID uuid.UUID, in NINInput) (*Verification, *user.User, error) {
	in.NIN = strings.TrimSpace(in.NIN)
	return s.submitIdentity(ctx, userID, identitySubmit{
		idType:              IDTypeNIN,
		identifier:          in.NIN,
		firstName:           strings.TrimSpace(in.FirstName),
		lastName:            strings.TrimSpace(in.LastName),
		dob:                 strings.TrimSpace(in.DOB),
		selfieImage:         in.SelfieImage,
		livenessSessionID:   strings.TrimSpace(in.LivenessSessionID),
		requireDemographics: false,
	})
}

// BVNInput carries the demographic fields needed for BVN matching, plus the
// optional face-match inputs.
type BVNInput struct {
	BVN               string `json:"bvn"`
	FirstName         string `json:"first_name"`
	LastName          string `json:"last_name"`
	DOB               string `json:"dob"` // YYYY-MM-DD
	SelfieImage       string `json:"selfie_image,omitempty"`
	LivenessSessionID string `json:"liveness_session_id,omitempty"`
}

// SubmitBVN verifies a BVN.
func (s *Service) SubmitBVN(ctx context.Context, userID uuid.UUID, in BVNInput) (*Verification, *user.User, error) {
	in.BVN = strings.TrimSpace(in.BVN)
	return s.submitIdentity(ctx, userID, identitySubmit{
		idType:              IDTypeBVN,
		identifier:          in.BVN,
		firstName:           strings.TrimSpace(in.FirstName),
		lastName:            strings.TrimSpace(in.LastName),
		dob:                 strings.TrimSpace(in.DOB),
		selfieImage:         in.SelfieImage,
		livenessSessionID:   strings.TrimSpace(in.LivenessSessionID),
		requireDemographics: true,
	})
}

type identitySubmit struct {
	idType              string
	identifier          string
	firstName           string
	lastName            string
	dob                 string
	selfieImage         string
	livenessSessionID   string
	requireDemographics bool
	// requireFace forces a face-match check (used by the explicit
	// /face-match routes, where a plain lookup must not silently succeed).
	requireFace bool
}

func (in identitySubmit) faceRequested() bool {
	return in.selfieImage != "" || in.livenessSessionID != ""
}

func (s *Service) submitIdentity(ctx context.Context, userID uuid.UUID, in identitySubmit) (*Verification, *user.User, error) {
	if !isElevenDigits(in.identifier) {
		return nil, nil, ErrInvalidIdentifier
	}
	if in.requireDemographics && (in.firstName == "" || in.lastName == "") {
		return nil, nil, ErrInvalidIdentifier
	}
	if in.selfieImage != "" && in.livenessSessionID != "" {
		return nil, nil, ErrInvalidIdentifier
	}
	// Bytid accepts up to 8MB of image; base64 inflates by ~4/3. Reject
	// anything far beyond that before it reaches the provider. The selfie is
	// forwarded in memory only — never stored or logged.
	if len(in.selfieImage) > 12<<20 {
		return nil, nil, ErrInvalidIdentifier
	}
	if in.requireFace && !in.faceRequested() {
		return nil, nil, ErrInvalidIdentifier
	}
	if s.provider == nil || !s.provider.Enabled() {
		return nil, nil, ErrNotConfigured
	}
	// Identity fingerprinting is mandatory for tier-awarding checks: without
	// a configured HMAC key we cannot bind the identifier to this account
	// or enforce cross-account uniqueness, so fail closed BEFORE charging
	// the provider.
	fingerprints := s.identityKeys.Fingerprints(in.idType, in.identifier)
	if len(fingerprints) == 0 {
		return nil, nil, ErrNotConfigured
	}
	u, err := s.users.GetByID(ctx, s.db.Pool, userID)
	if err != nil {
		return nil, nil, err
	}
	metadata := map[string]any{}
	if in.faceRequested() {
		metadata["face_match"] = true
		metadata["liveness_session_used"] = in.livenessSessionID != ""
	}
	if in.livenessSessionID != "" {
		// Atomic single-use claim BEFORE the provider call: concurrent
		// replays race here and exactly one wins; the session is burned
		// even if the provider check then fails (provider sessions are
		// single-use too — create a fresh session to retry).
		claimed, lerr := s.repo.ClaimLivenessSession(ctx, s.db.Pool, userID, in.livenessSessionID)
		if lerr != nil {
			return nil, nil, lerr
		}
		if !claimed {
			return nil, nil, ErrInvalidLiveness
		}
	}
	v := &Verification{UserID: userID, Provider: ProviderBytid, IDType: in.idType,
		IdentifierMasked: MaskIdentifier(in.identifier), IdentifierFingerprint: fingerprints[0],
		Status: StatusPending, Metadata: metadata}
	if err := s.repo.Create(ctx, s.db.Pool, v); err != nil {
		return nil, nil, err
	}
	// The provider reference is derived from our own verification id, so a
	// Bytid webhook (which echoes `reference` and never carries user ids) can
	// be matched back to this attempt, and retries reuse the same reference.
	reference := "paysplit-" + v.ID.String()
	if err := s.repo.SetProviderReference(ctx, s.db.Pool, v.ID, reference); err != nil {
		return nil, nil, err
	}
	v.ProviderReference = &reference

	// Duplicate-identity pre-check (before any paid provider call): the
	// same BVN/NIN already verifiably bound to ANOTHER account. The outward
	// error is the generic rejection, indistinguishable from a demographic
	// mismatch, so it leaks nothing about the other account.
	if owner, found, derr := s.repo.FindVerifiedIdentityOwner(ctx, s.db.Pool, ProviderBytid, in.idType, fingerprints); derr == nil && found && owner != userID {
		if ferr := s.finalizeFailure(ctx, u, v, StatusRejected, "The identity details could not be verified."); ferr == nil {
			return nil, nil, ErrVerificationRejected
		}
	}

	req := VerificationRequest{
		IDNumber:          in.identifier,
		FirstName:         in.firstName,
		LastName:          in.lastName,
		DOB:               in.dob,
		Reference:         reference,
		SelfieImage:       in.selfieImage,
		LivenessSessionID: in.livenessSessionID,
	}
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	identity, err := s.callProvider(callCtx, in, req)
	if err != nil {
		if _, _, ferr := s.recordFailure(ctx, u, v, err); ferr != nil {
			if errors.Is(ferr, database.ErrConflict) {
				return s.reloadOutcome(ctx, userID, v.ID)
			}
			return nil, nil, ferr
		}
		return nil, nil, err
	}
	outV, outU, err := s.applyIdentity(ctx, u, v, identity, in.faceRequested() || in.requireFace,
		demoDemographics{first: in.firstName, last: in.lastName, dob: in.dob}, in.livenessSessionID)
	if errors.Is(err, database.ErrConflict) {
		// A webhook for this same attempt finalized it concurrently.
		return s.reloadOutcome(ctx, userID, v.ID)
	}
	return outV, outU, err
}

// SubmitNINFaceMatch verifies a NIN with a required face match.
func (s *Service) SubmitNINFaceMatch(ctx context.Context, userID uuid.UUID, in NINInput) (*Verification, *user.User, error) {
	in.NIN = strings.TrimSpace(in.NIN)
	return s.submitIdentity(ctx, userID, identitySubmit{
		idType:            IDTypeNIN,
		identifier:        in.NIN,
		firstName:         strings.TrimSpace(in.FirstName),
		lastName:          strings.TrimSpace(in.LastName),
		dob:               strings.TrimSpace(in.DOB),
		selfieImage:       in.SelfieImage,
		livenessSessionID: strings.TrimSpace(in.LivenessSessionID),
		requireFace:       true,
	})
}

// SubmitBVNFaceMatch verifies a BVN with a required face match.
func (s *Service) SubmitBVNFaceMatch(ctx context.Context, userID uuid.UUID, in BVNInput) (*Verification, *user.User, error) {
	in.BVN = strings.TrimSpace(in.BVN)
	return s.submitIdentity(ctx, userID, identitySubmit{
		idType:              IDTypeBVN,
		identifier:          in.BVN,
		firstName:           strings.TrimSpace(in.FirstName),
		lastName:            strings.TrimSpace(in.LastName),
		dob:                 strings.TrimSpace(in.DOB),
		selfieImage:         in.SelfieImage,
		livenessSessionID:   strings.TrimSpace(in.LivenessSessionID),
		requireDemographics: true,
		requireFace:         true,
	})
}

func (s *Service) callProvider(ctx context.Context, in identitySubmit, req VerificationRequest) (*Identity, error) {
	switch {
	case in.faceRequested() && in.idType == IDTypeNIN:
		return s.provider.VerifyNINFaceMatch(ctx, req)
	case in.faceRequested() && in.idType == IDTypeBVN:
		return s.provider.VerifyBVNFaceMatch(ctx, req)
	case in.idType == IDTypeNIN:
		return s.provider.VerifyNIN(ctx, req)
	default:
		return s.provider.VerifyBVN(ctx, req)
	}
}

// outcome is the mapped PaySplit decision for a provider result.
type outcome int

const (
	outcomePending outcome = iota
	outcomeSuccess
	outcomeRejected
	outcomeFailed
)

// mapOutcome translates a Bytid verification object into a PaySplit decision.
// It is fail-closed: anything that is not an explicit verified record with
// matching fields (and, when required, a matched face) never succeeds.
//
//   - status verified + no explicit field mismatch (+ matched face when
//     required) → success
//   - face not_matched, duplicate_check flagged, any field_matches == false,
//     or status not_found → rejected (the identity could not be verified)
//   - status failed, face unavailable, a liveness session that was required
//     but not reported passed, or an unknown/empty status → failed
//     (provider could not confirm; the user may retry)
//
// livenessPassed reports whether this result proves a live person (only a
// face match driven by a passed liveness session does; a bare selfie is
// reported by Bytid as liveness "not_checked" and proves no liveness).
func mapOutcome(id *Identity, requireFace bool) (outcome, bool) {
	if id == nil {
		return outcomeFailed, false
	}
	livenessPassed := id.FaceMatch != nil && id.FaceMatch.Liveness == "passed" && id.FaceMatch.Status == "matched"
	for _, match := range id.FieldMatches {
		if match != nil && !*match {
			return outcomeRejected, false
		}
	}
	if id.DuplicateCheck != nil && id.DuplicateCheck.Status != "" && id.DuplicateCheck.Status != "clear" {
		// flagged / returning / other_id (and any unknown status): the face
		// is already bound elsewhere or matched a different identity —
		// never award ownership-dependent privileges on it.
		return outcomeRejected, false
	}
	switch id.Status {
	case "verified":
		// continue below
	case "not_found":
		return outcomeRejected, false
	case "failed":
		return outcomeFailed, false
	default:
		return outcomeFailed, false
	}
	if requireFace {
		if id.FaceMatch == nil {
			return outcomeFailed, false
		}
		switch id.FaceMatch.Status {
		case "matched":
			return outcomeSuccess, livenessPassed
		case "not_matched":
			return outcomeRejected, false
		default: // unavailable or unknown
			return outcomeFailed, false
		}
	}
	return outcomeSuccess, livenessPassed
}

// demoDemographics carries the demographics supplied with this submission
// (sync path only; empty on the webhook path).
type demoDemographics struct {
	first, last, dob string
}

// authoritativeDemographics extracts the provider's authoritative name/DOB
// from an Identity, deriving first/last from full_name when needed.
func authoritativeDemographics(id *Identity) (first, last, dob string) {
	if id == nil {
		return "", "", ""
	}
	first = strings.TrimSpace(id.FirstName)
	last = strings.TrimSpace(id.LastName)
	dob = strings.TrimSpace(id.DOB)
	if (first == "" || last == "") && strings.TrimSpace(id.FullName) != "" {
		toks := strings.Fields(id.FullName)
		if len(toks) == 1 {
			if first == "" {
				first = toks[0]
			}
		} else if len(toks) > 1 {
			if first == "" {
				first = toks[0]
			}
			if last == "" {
				last = toks[len(toks)-1]
			}
		}
	}
	return first, last, dob
}

// normalizeNameForCompare lowercases, strips punctuation and collapses
// whitespace. Documented limitation: diminutives/abbreviations ("Ada" for
// "Adaeze") do NOT match — affected users correct their profile name to the
// authoritative record name (pre-verification renames are unrestricted) and
// re-apply. Matching is deliberately strict rather than fuzzy.
func normalizeNameForCompare(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '\t':
			b.WriteByte(' ')
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

var identityDOBLayouts = []string{
	"2006-01-02",
	"02-Jan-2006",
	"2-Jan-2006",
	"2006/01/02",
	"02/01/2006",
	"02.01.2006",
}

func parseIdentityDOB(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range identityDOBLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// authoritativeMismatch returns "" when the authoritative record matches
// the registered profile (and any submitted demographics), else a stable
// reason code (never PII). Fail-closed on missing authoritative evidence.
func authoritativeMismatch(u *user.User, id *Identity, submitted demoDemographics) string {
	first, last, dob := authoritativeDemographics(id)
	if first == "" || last == "" {
		return "missing_authoritative_name"
	}
	if normalizeNameForCompare(first) != normalizeNameForCompare(u.FirstName) {
		return "first_name_mismatch"
	}
	if normalizeNameForCompare(last) != normalizeNameForCompare(u.LastName) {
		return "last_name_mismatch"
	}
	if strings.TrimSpace(submitted.first) != "" && normalizeNameForCompare(submitted.first) != normalizeNameForCompare(first) {
		return "submitted_first_name_mismatch"
	}
	if strings.TrimSpace(submitted.last) != "" && normalizeNameForCompare(submitted.last) != normalizeNameForCompare(last) {
		return "submitted_last_name_mismatch"
	}
	if dob != "" {
		authDate, ok := parseIdentityDOB(dob)
		if !ok {
			return "unparseable_authoritative_dob"
		}
		if strings.TrimSpace(submitted.dob) != "" {
			subDate, sok := parseIdentityDOB(submitted.dob)
			if !sok || !subDate.Equal(authDate) {
				return "dob_mismatch"
			}
		}
	} else if strings.TrimSpace(submitted.dob) != "" {
		return "missing_authoritative_dob"
	}
	return ""
}

// applyIdentity records a provider result for a pending attempt. Ownership
// rule (remediation): a tier is awarded only when the AUTHORITATIVE record
// returned by the provider matches the account holder's CURRENT registered
// profile (re-read here, so a profile change during the provider call is
// honoured), the identity is not already bound verified to another
// account, and mandatory authoritative evidence is present. Mismatches are
// rejected terminally for this attempt; the user may correct their profile
// name to the authoritative record and re-apply.
func (s *Service) applyIdentity(ctx context.Context, u *user.User, v *Verification, identity *Identity, requireFace bool, submitted demoDemographics, livenessSessionID string) (*Verification, *user.User, error) {
	if identity.ProviderID != "" || identity.FaceMatch != nil {
		var pid, faceStatus, liveStatus *string
		if identity.ProviderID != "" {
			pid = &identity.ProviderID
		}
		if identity.FaceMatch != nil {
			f := identity.FaceMatch.Status
			faceStatus = &f
			if identity.FaceMatch.Liveness != "" {
				l := identity.FaceMatch.Liveness
				liveStatus = &l
			}
		}
		if err := s.repo.SetProviderOutcome(ctx, s.db.Pool, v.ID, pid, faceStatus, liveStatus); err != nil {
			return nil, nil, err
		}
		v.ProviderVerificationID, v.FaceMatchStatus, v.LivenessStatus = pid, faceStatus, liveStatus
	}

	decision, livenessPassed := mapOutcome(identity, requireFace)
	switch decision {
	case outcomeSuccess:
		// Re-read the profile at decision time: a rename after submission
		// (stale response) must be evaluated against CURRENT details.
		if fresh, ferr := s.users.GetByID(ctx, s.db.Pool, u.ID); ferr == nil {
			u = fresh
		}
		if reason := authoritativeMismatch(u, identity, submitted); reason != "" {
			s.log.Warn("kyc authoritative identity mismatch", "user_id", u.ID, "verification_id", v.ID, "reason", reason)
			return s.recordRejection(ctx, u, v, "The identity details could not be verified.")
		}
		if v.IdentifierFingerprint != "" {
			owner, found, derr := s.repo.FindVerifiedIdentityOwner(ctx, s.db.Pool, ProviderBytid, v.IDType, []string{v.IdentifierFingerprint})
			if derr == nil && found && owner != u.ID {
				return s.recordRejection(ctx, u, v, "The identity details could not be verified.")
			}
			if derr == nil && found && owner == u.ID {
				// Legitimate same-user re-verification: an earlier verified
				// row already owns this fingerprint (unique index). Clear it
				// on THIS attempt so finalizing it cannot conflict.
				_ = s.repo.ClearIdentifierFingerprint(ctx, s.db.Pool, v.ID)
				v.IdentifierFingerprint = ""
			}
		}
		first, last, dob := authoritativeDemographics(identity)
		if err := s.repo.SetVerifiedDemographics(ctx, s.db.Pool, v.ID, first, last, dob); err != nil {
			return nil, nil, err
		}
		tier := tierForOutcome(v.IDType, u.KYCTier, livenessPassed)
		outV, outU, err := s.recordSuccessTier(ctx, u, v, tier)
		if err != nil && errors.Is(err, database.ErrConflict) {
			// Lost a concurrent finalize race, or the verified-identity
			// unique index rejected a duplicate claim finalized first.
			if v.IdentifierFingerprint != "" {
				if owner, found, derr := s.repo.FindVerifiedIdentityOwner(ctx, s.db.Pool, ProviderBytid, v.IDType, []string{v.IdentifierFingerprint}); derr == nil && found && owner != u.ID {
					return s.recordRejection(ctx, u, v, "The identity details could not be verified.")
				}
			}
			return s.reloadOutcome(ctx, u.ID, v.ID)
		}
		if err == nil && livenessSessionID != "" {
			// Single-use: consume the liveness session on success so it
			// cannot be replayed for another submission.
			_ = s.repo.ConsumeLivenessSession(ctx, s.db.Pool, u.ID, livenessSessionID)
		}
		return outV, outU, err
	case outcomeRejected:
		return s.recordRejection(ctx, u, v, "The identity details could not be verified.")
	default:
		if err := s.finalizeFailure(ctx, u, v, StatusFailed, "The verification provider could not confirm the identity."); err != nil {
			return nil, nil, err
		}
		s.log.Warn("kyc provider verification inconclusive", "user_id", u.ID, "provider_status", StatusFailed)
		return nil, nil, ErrVerificationFailed
	}
}

// Fingerprints returns every configured-key fingerprint for an identifier
// (current version first). Used by application-level identity binding
// (e.g. Monnify provisioning) without exposing key material.
func (s *Service) Fingerprints(idType, rawNumber string) []string {
	return s.identityKeys.Fingerprints(idType, rawNumber)
}

// BoundIdentityOwner returns the user an identity is verifiably bound to
// (verified fingerprint under any configured key), if any. Historical
// masked-only records have no fingerprint and never match.
func (s *Service) BoundIdentityOwner(ctx context.Context, idType, rawNumber string) (uuid.UUID, bool, error) {
	fps := s.identityKeys.Fingerprints(idType, rawNumber)
	if len(fps) == 0 {
		return uuid.Nil, false, ErrNotConfigured
	}
	return s.repo.FindVerifiedIdentityOwner(ctx, s.db.Pool, ProviderBytid, idType, fps)
}

// reloadOutcome returns the terminal state of an attempt that a concurrent
// webhook finalized while the synchronous provider call was in flight.
func (s *Service) reloadOutcome(ctx context.Context, userID, verificationID uuid.UUID) (*Verification, *user.User, error) {
	v, err := s.repo.GetByID(ctx, s.db.Pool, userID, verificationID)
	if err != nil {
		return nil, nil, err
	}
	u, err := s.users.GetByID(ctx, s.db.Pool, userID)
	if err != nil {
		return nil, nil, err
	}
	switch v.Status {
	case StatusVerified:
		return v, u, nil
	case StatusRejected:
		return nil, nil, ErrVerificationRejected
	default:
		return nil, nil, ErrVerificationFailed
	}
}

func (s *Service) recordSuccess(ctx context.Context, u *user.User, v *Verification) (*Verification, *user.User, error) {
	return s.recordSuccessTier(ctx, u, v, tierFor(v.IDType, u.KYCTier))
}

func (s *Service) recordSuccessTier(ctx context.Context, u *user.User, v *Verification, tier int) (*Verification, *user.User, error) {
	status := StatusVerified
	var updated *user.User
	err := s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.repo.Finalize(ctx, tx, v.ID, status, &tier, nil); err != nil {
			return err
		}
		if err := s.users.UpdateKYC(ctx, tx, u.ID, "verified", tier); err != nil {
			return err
		}
		var err error
		updated, err = s.users.GetByID(ctx, tx, u.ID)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	v.Status, v.TierAwarded = status, &tier
	if err := s.notifier.SendKYCStatus(ctx, updated, status, tier); err != nil {
		s.log.Error("send kyc notification failed", "user_id", u.ID, "error", err)
	}
	return v, updated, nil
}

func (s *Service) recordRejection(ctx context.Context, u *user.User, v *Verification, reason string) (*Verification, *user.User, error) {
	if err := s.finalizeFailure(ctx, u, v, StatusRejected, reason); err != nil {
		return nil, nil, err
	}
	return nil, nil, ErrVerificationRejected
}

// recordFailure maps a provider transport/API error to a terminal outcome.
// Rejection is reserved for errors that say the submitted identity itself is
// invalid/unusable; configuration, billing, rate-limit and outage errors are
// failures (retryable) and never prove anything about the user.
func (s *Service) recordFailure(ctx context.Context, u *user.User, v *Verification, providerErr error) (*Verification, *user.User, error) {
	status := StatusFailed
	reason := "The verification provider could not be reached."
	var be *BytidError
	if errors.As(providerErr, &be) {
		switch be.Code {
		case "validation_error", "liveness_not_usable":
			status = StatusRejected
			reason = "The identity details could not be verified."
		}
	}
	// Provider messages are deliberately not surfaced or logged: they can echo
	// identity data back to the caller.
	if err := s.finalizeFailure(ctx, u, v, status, reason); err != nil {
		return nil, nil, err
	}
	s.log.Warn("kyc provider verification failed", "user_id", u.ID, "provider_status", status)
	if status == StatusRejected {
		return nil, nil, ErrVerificationRejected
	}
	return nil, nil, ErrVerificationFailed
}

func (s *Service) finalizeFailure(ctx context.Context, u *user.User, v *Verification, status, reason string) error {
	var tier *int
	return s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.repo.Finalize(ctx, tx, v.ID, status, tier, &reason); err != nil {
			return err
		}
		if u.KYCTier == 0 {
			return s.users.UpdateKYC(ctx, tx, u.ID, "rejected", 0)
		}
		return nil
	})
}

func tierFor(idType string, existing int) int {
	switch idType {
	case IDTypeNIN, IDTypeBVN:
		// Remediation: a demographic-matched identity RECORD alone (no
		// face/liveness ownership evidence) ceilings at tier 1 for both
		// BVN and NIN. Tier 2+ requires provider face matching (see
		// tierForOutcome).
		return max(existing, 1)
	case IDTypeLiveness:
		if existing >= 2 {
			return 3
		}
		return existing
	default:
		return existing
	}
}

// tierForOutcome applies the identity tier, then the liveness upgrade, so a
// BVN check driven by a passed liveness session lands directly on tier 3
// while a NIN (or a selfie-only face match with liveness not_checked) does
// not.
func tierForOutcome(idType string, existing int, livenessPassed bool) int {
	tier := tierFor(idType, existing)
	if livenessPassed {
		// Face matched AND liveness passed in this check: ownership
		// evidence. BVN reaches tier 2, and the liveness upgrade then
		// applies (tier 3). NIN reaches tier 2 (no tier-3 upgrade from a
		// NIN check). Selfie-only face matches (liveness not_checked)
		// never reach this branch and stay at the tier-1 ceiling.
		if idType == IDTypeBVN {
			tier = max(tier, 2)
			tier = tierFor(IDTypeLiveness, tier)
		} else if idType == IDTypeNIN {
			tier = max(tier, 2)
		}
	}
	return tier
}

func isElevenDigits(v string) bool {
	if len(v) != 11 {
		return false
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func normalizeDigits(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// --- Liveness sessions -------------------------------------------------------

// LivenessSessionResponse is returned when a liveness session is created or
// reconciled.
type LivenessSessionResponse struct {
	Verification      *Verification `json:"verification"`
	LivenessSessionID string        `json:"liveness_session_id,omitempty"`
	URL               string        `json:"url,omitempty"`
	Status            string        `json:"status"`
	ExpiresAt         string        `json:"expires_at,omitempty"`
	ProviderReference string        `json:"provider_reference,omitempty"`
}

// CreateLivenessSession creates a Bytid hosted liveness session for the user
// and records a pending liveness verification linked by reference. The user
// completes the camera check at the returned URL; the result arrives by
// webhook, by polling GetLivenessSession, or via SimulateLivenessSession in
// the sandbox. A passed session only upgrades users already at tier 2+ to
// tier 3 (see tierFor).
func (s *Service) CreateLivenessSession(ctx context.Context, userID uuid.UUID, redirectURL string) (*LivenessSessionResponse, error) {
	redirectURL = strings.TrimSpace(redirectURL)
	if redirectURL != "" && !isSafeRedirectURL(redirectURL) {
		return nil, ErrInvalidLiveness
	}
	if s.provider == nil || !s.provider.Enabled() {
		return nil, ErrNotConfigured
	}
	u, err := s.users.GetByID(ctx, s.db.Pool, userID)
	if err != nil {
		return nil, err
	}
	_ = u
	v := &Verification{UserID: userID, Provider: ProviderBytid, IDType: IDTypeLiveness,
		IdentifierMasked: "liveness", Status: StatusPending,
		Metadata: map[string]any{"source": "liveness_session"}}
	if err := s.repo.Create(ctx, s.db.Pool, v); err != nil {
		return nil, err
	}
	reference := "paysplit-" + v.ID.String()
	if err := s.repo.SetProviderReference(ctx, s.db.Pool, v.ID, reference); err != nil {
		return nil, err
	}
	v.ProviderReference = &reference

	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	session, err := s.provider.CreateLivenessSession(callCtx, CreateLivenessRequest{Reference: reference, RedirectURL: redirectURL})
	if err != nil {
		_, _, ferr := s.recordFailure(ctx, u, v, err)
		if ferr != nil {
			return nil, ferr
		}
		return nil, err
	}
	if err := s.storeLivenessOutcome(ctx, v, session); err != nil {
		return nil, err
	}
	return &LivenessSessionResponse{Verification: v, LivenessSessionID: session.ID, URL: session.URL,
		Status: session.Status, ExpiresAt: session.ExpiresAt, ProviderReference: reference}, nil
}

// GetLivenessSession reconciles one of the user's liveness sessions with
// Bytid and returns the current state. Terminal local outcomes are returned
// as-is without re-notifying.
func (s *Service) GetLivenessSession(ctx context.Context, userID, verificationID uuid.UUID) (*LivenessSessionResponse, error) {
	v, u, err := s.loadLiveness(ctx, userID, verificationID)
	if err != nil {
		return nil, err
	}
	if v.Status != StatusPending {
		return &LivenessSessionResponse{Verification: v, Status: livenessStatusOf(v), ProviderReference: deref(v.ProviderReference)}, nil
	}
	if s.provider == nil || !s.provider.Enabled() {
		return nil, ErrNotConfigured
	}
	sessionID := deref(v.ProviderVerificationID)
	if sessionID == "" {
		return nil, ErrInvalidLiveness
	}
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	session, err := s.provider.GetLivenessSession(callCtx, sessionID)
	if err != nil {
		return nil, err
	}
	if err := s.storeLivenessOutcome(ctx, v, session); err != nil {
		return nil, err
	}
	if err := s.applyLivenessResult(ctx, u, v, session.Status); err != nil {
		if errors.Is(err, database.ErrConflict) {
			reloaded, rerr := s.repo.GetByID(ctx, s.db.Pool, userID, verificationID)
			if rerr == nil {
				return &LivenessSessionResponse{Verification: reloaded, Status: livenessStatusOf(reloaded), ProviderReference: deref(reloaded.ProviderReference)}, nil
			}
		}
		return nil, err
	}
	return &LivenessSessionResponse{Verification: v, LivenessSessionID: session.ID, URL: session.URL,
		Status: session.Status, ExpiresAt: session.ExpiresAt, ProviderReference: deref(v.ProviderReference)}, nil
}

// SimulateLivenessSession finishes a sandbox liveness session (Bytid's
// documented test hook) and reconciles it exactly like a real completion. It
// refuses to run unless the provider confirms a sandbox key.
func (s *Service) SimulateLivenessSession(ctx context.Context, userID, verificationID uuid.UUID, outcome string) (*LivenessSessionResponse, error) {
	switch outcome {
	case "passed", "failed", "expired":
	default:
		return nil, ErrInvalidLiveness
	}
	v, u, err := s.loadLiveness(ctx, userID, verificationID)
	if err != nil {
		return nil, err
	}
	if v.Status != StatusPending {
		return &LivenessSessionResponse{Verification: v, Status: livenessStatusOf(v), ProviderReference: deref(v.ProviderReference)}, nil
	}
	if s.provider == nil || !s.provider.Enabled() {
		return nil, ErrNotConfigured
	}
	sessionID := deref(v.ProviderVerificationID)
	if sessionID == "" {
		return nil, ErrInvalidLiveness
	}
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	session, err := s.provider.SimulateLivenessSession(callCtx, sessionID, outcome, "")
	if err != nil {
		if errors.Is(err, ErrSandboxOnly) {
			return nil, ErrNotConfigured
		}
		return nil, err
	}
	if err := s.storeLivenessOutcome(ctx, v, session); err != nil {
		return nil, err
	}
	if err := s.applyLivenessResult(ctx, u, v, session.Status); err != nil {
		if errors.Is(err, database.ErrConflict) {
			reloaded, rerr := s.repo.GetByID(ctx, s.db.Pool, userID, verificationID)
			if rerr == nil {
				return &LivenessSessionResponse{Verification: reloaded, Status: livenessStatusOf(reloaded), ProviderReference: deref(reloaded.ProviderReference)}, nil
			}
		}
		return nil, err
	}
	return &LivenessSessionResponse{Verification: v, LivenessSessionID: session.ID, Status: session.Status,
		ExpiresAt: session.ExpiresAt, ProviderReference: deref(v.ProviderReference)}, nil
}

func (s *Service) loadLiveness(ctx context.Context, userID, verificationID uuid.UUID) (*Verification, *user.User, error) {
	v, err := s.repo.GetByID(ctx, s.db.Pool, userID, verificationID)
	if err != nil {
		return nil, nil, err
	}
	if v.IDType != IDTypeLiveness {
		return nil, nil, ErrInvalidLiveness
	}
	u, err := s.users.GetByID(ctx, s.db.Pool, userID)
	if err != nil {
		return nil, nil, err
	}
	return v, u, nil
}

func (s *Service) storeLivenessOutcome(ctx context.Context, v *Verification, session *LivenessSession) error {
	var pid, live *string
	if session.ID != "" {
		pid = &session.ID
	}
	if session.Status != "" {
		st := session.Status
		live = &st
	}
	if err := s.repo.SetProviderOutcome(ctx, s.db.Pool, v.ID, pid, nil, live); err != nil {
		return err
	}
	v.ProviderVerificationID, v.LivenessStatus = pid, live
	return nil
}

// applyLivenessResult finalizes a pending liveness verification from a Bytid
// session status (passed|failed|expired|pending).
func (s *Service) applyLivenessResult(ctx context.Context, u *user.User, v *Verification, sessionStatus string) error {
	switch strings.ToLower(sessionStatus) {
	case "passed":
		_, _, err := s.recordSuccess(ctx, u, v)
		return err
	case "failed":
		return s.finalizeFailure(ctx, u, v, StatusRejected, "The liveness check was not passed.")
	case "expired":
		return s.finalizeFailure(ctx, u, v, StatusFailed, "The liveness session expired before completion.")
	default: // pending or unknown: leave pending, never guess
		return nil
	}
}

func livenessStatusOf(v *Verification) string {
	if v.LivenessStatus != nil && *v.LivenessStatus != "" {
		return *v.LivenessStatus
	}
	switch v.Status {
	case StatusVerified:
		return "passed"
	case StatusRejected:
		return "failed"
	case StatusFailed:
		return "expired"
	default:
		return "pending"
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func isSafeRedirectURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	// Allow plain http only for local development hosts.
	host := u.Hostname()
	return u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1")
}

// --- Bytid webhooks ----------------------------------------------------------

// bytidWebhook is Bytid's event envelope. `data` is the verification or
// liveness object without the identity record; it is enough to map the
// outcome (status, field_matches, face_match, duplicate_check).
type bytidWebhook struct {
	ID          string          `json:"id"`
	Type        string          `json:"type"`
	CreatedAt   string          `json:"created_at"`
	Environment string          `json:"environment"`
	Data        json.RawMessage `json:"data"`
}

type bytidWebhookVerification struct {
	ID             string           `json:"id"`
	Reference      string           `json:"reference"`
	Type           string           `json:"type"`
	Service        string           `json:"service"`
	Status         string           `json:"status"`
	FieldMatches   map[string]*bool `json:"field_matches"`
	FaceMatch      *FaceMatch       `json:"face_match"`
	DuplicateCheck *DuplicateCheck  `json:"duplicate_check"`
	// Data optionally carries the authoritative identity record
	// (same nested shape as synchronous responses). When absent, the
	// handler independently fetches the verification by reference.
	Data map[string]any `json:"data"`
}

type bytidWebhookLiveness struct {
	ID        string `json:"id"`
	Reference string `json:"reference"`
	Status    string `json:"status"`
}

// HandleWebhook verifies and applies a Bytid webhook. signatureHeader is the
// full `Bytid-Signature` header value: t=<unix seconds>,v1=<hex HMAC-SHA256
// of "<t>.<raw body>" with the endpoint signing secret>. Signatures older
// than five minutes are rejected, comparison is constant-time, and events are
// deduplicated on their Bytid event id in webhook_events.
func (s *Service) HandleWebhook(ctx context.Context, body []byte, signatureHeader string) error {
	if s.webhookSecret == "" {
		return ErrNotConfigured
	}
	// DB-authoritative time for the replay tolerance window.
	var dbNow time.Time
	if err := s.db.Pool.QueryRow(ctx, `SELECT now()`).Scan(&dbNow); err != nil {
		return ErrInvalidWebhook
	}
	secrets := []string{s.webhookSecret}
	if s.webhookSecretPrevious != "" && s.webhookSecretPrevious != s.webhookSecret {
		secrets = append(secrets, s.webhookSecretPrevious)
	}
	verified := false
	for _, secret := range secrets {
		if verifyBytidSignature(body, signatureHeader, secret, dbNow) {
			verified = true
			break
		}
	}
	if !verified {
		return ErrInvalidWebhook
	}
	var env bytidWebhook
	if err := json.Unmarshal(body, &env); err != nil || env.ID == "" || len(env.Data) == 0 {
		return ErrInvalidWebhook
	}

	sum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(sum[:])
	eventID, inserted, conflict, existingHash, err := s.repo.RecordWebhookEvent(ctx, s.db.Pool, env.ID, env.Type, payloadHash)
	if err != nil {
		return err
	}
	if conflict {
		// Same event ID, different payload: preserve original evidence,
		// record a discrepancy, never process the conflicting payload.
		detail := "existing_sha256=" + existingHash + " conflicting_sha256=" + payloadHash
		_ = s.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, ierr := tx.Exec(ctx, `INSERT INTO financial_discrepancies (kind, entity, entity_id, reference, severity, detail)
				VALUES ('webhook_payload_mismatch','webhook_event',$1,$1,'high',$2)
				ON CONFLICT (kind, entity, entity_id) DO NOTHING`, env.ID, detail); ierr != nil {
				return ierr
			}
			return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
				ActorType: "system", Action: "webhook.conflict_detected",
				TargetType: "webhook_event", TargetID: eventID.String(),
				Outcome: rbac.AuditSuccess, ReasonCode: "payload_mismatch",
				Metadata: map[string]any{"provider": "bytid", "event_id": env.ID, "conflict_category": "same_id_different_payload"},
			})
		})
		return nil
	}
	if !inserted {
		existingID, status, err := s.repo.WebhookEventStatus(ctx, s.db.Pool, env.ID)
		if err != nil {
			return err
		}
		if status == "processed" {
			return nil // duplicate delivery
		}
		eventID = existingID
	}

	if err := s.processWebhook(ctx, &env); err != nil {
		_ = s.repo.MarkWebhookEvent(context.Background(), s.db.Pool, eventID, "failed", err.Error())
		return err
	}
	return s.repo.MarkWebhookEvent(ctx, s.db.Pool, eventID, "processed", "")
}

func (s *Service) processWebhook(ctx context.Context, env *bytidWebhook) error {
	switch env.Type {
	case "verification.completed":
		err := s.handleVerificationCompleted(ctx, env)
		if errors.Is(err, database.ErrConflict) {
			return nil // a concurrent delivery already finalized this attempt
		}
		return err
	case "liveness.completed":
		err := s.handleLivenessCompleted(ctx, env)
		if errors.Is(err, database.ErrConflict) {
			return nil
		}
		return err
	default:
		// webhook.test, kyc.completed, document.completed, aml.match_found,
		// address.completed: PaySplit does not consume these flows, so they
		// are acknowledged (and recorded above) without effect. Bytid retries
		// only non-2xx deliveries, and an unhandled event must not loop.
		s.log.Info("ignored bytid webhook event", "event_type", env.Type)
		return nil
	}
}

func (s *Service) handleVerificationCompleted(ctx context.Context, env *bytidWebhook) error {
	var data bytidWebhookVerification
	if err := json.Unmarshal(env.Data, &data); err != nil || data.Reference == "" {
		return ErrInvalidWebhook
	}
	existing, err := s.repo.GetByProviderReference(ctx, s.db.Pool, ProviderBytid, data.Reference)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			// Not one of ours (Bytid events carry no user id, so there is no
			// safe attribution). Acknowledge so Bytid does not retry forever.
			s.log.Warn("bytid verification webhook for unknown reference", "event_type", env.Type)
			return nil
		}
		return err
	}
	if existing.Status != StatusPending {
		return nil // already finalized synchronously; duplicate-safe
	}
	u, err := s.users.GetByID(ctx, s.db.Pool, existing.UserID)
	if err != nil {
		return err
	}
	identity := (&identityWire{
		ID: data.ID, Reference: data.Reference, Type: data.Type, Service: data.Service,
		Status: strings.ToLower(data.Status), FieldMatches: data.FieldMatches,
		FaceMatch: data.FaceMatch, DuplicateCheck: data.DuplicateCheck, Data: data.Data,
	}).toIdentity()
	if identity.FirstName == "" && identity.LastName == "" {
		// Webhook evidence is insufficient to prove ownership: independently
		// retrieve the authoritative verification result by reference and
		// prefer it when it is for the same reference and carries names.
		if fetched, ferr := s.provider.GetVerificationByReference(ctx, data.Reference); ferr == nil && fetched != nil && fetched.Reference == data.Reference && (fetched.FirstName != "" || fetched.LastName != "") {
			identity = fetched
		}
	}
	requireFace := existing.Metadata["face_match"] == true
	// Face-match services in the event name also imply a face was required,
	// even for rows created before metadata was recorded.
	if strings.HasSuffix(data.Service, "_face_match") {
		requireFace = true
	}
	_, _, err = s.applyIdentity(ctx, u, existing, identity, requireFace, demoDemographics{}, "")
	if errors.Is(err, ErrVerificationRejected) || errors.Is(err, ErrVerificationFailed) {
		// The outcome is recorded terminally; acknowledge the event.
		return nil
	}
	return err
}

func (s *Service) handleLivenessCompleted(ctx context.Context, env *bytidWebhook) error {
	var data bytidWebhookLiveness
	if err := json.Unmarshal(env.Data, &data); err != nil || data.Reference == "" {
		return ErrInvalidWebhook
	}
	existing, err := s.repo.GetByProviderReference(ctx, s.db.Pool, ProviderBytid, data.Reference)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			s.log.Warn("bytid liveness webhook for unknown reference", "event_type", env.Type)
			return nil
		}
		return err
	}
	if existing.Status != StatusPending {
		return nil
	}
	// Persist the outcome markers for audit.
	live := strings.ToLower(data.Status)
	var pid *string
	if data.ID != "" {
		pid = &data.ID
	}
	if err := s.repo.SetProviderOutcome(ctx, s.db.Pool, existing.ID, pid, nil, &live); err != nil {
		return err
	}
	existing.ProviderVerificationID, existing.LivenessStatus = pid, &live
	u, err := s.users.GetByID(ctx, s.db.Pool, existing.UserID)
	if err != nil {
		return err
	}
	return s.applyLivenessResult(ctx, u, existing, data.Status)
}

// verifyBytidSignature validates a Bytid-Signature header value against the
// raw body: `t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>`, rejecting
// timestamps outside the five-minute tolerance.
func verifyBytidSignature(body []byte, header, secret string, now time.Time) bool {
	if header == "" || secret == "" {
		return false
	}
	var tsStr, sigHex string
	for _, part := range strings.Split(header, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			return false
		}
		switch kv[0] {
		case "t":
			tsStr = kv[1]
		case "v1":
			sigHex = kv[1]
		}
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || sigHex == "" {
		return false
	}
	if diff := now.Sub(time.Unix(ts, 0)); diff > webhookTolerance || diff < -webhookTolerance {
		return false
	}
	got, err := hex.DecodeString(strings.ToLower(sigHex))
	if err != nil || len(got) == 0 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr + "."))
	mac.Write(body)
	return subtle.ConstantTimeCompare(mac.Sum(nil), got) == 1
}

// SignBytidWebhook produces a Bytid-Signature header value for a body at time
// t (used by tests and webhook simulators).
func SignBytidWebhook(body []byte, secret string, t time.Time) string {
	ts := strconv.FormatInt(t.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	return fmt.Sprintf("t=%s,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

// Ensure Provider is satisfied at compile time by the Bytid client.
var _ Provider = (*BytidClient)(nil)
