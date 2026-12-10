package mfa

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrCloneDetection fires when a nonzero authenticator counter
// regresses (possible cloned authenticator): the factor is suspended.
var ErrCloneDetection = errors.New("mfa: authenticator counter regression")

var ErrWebAuthnDisabled = errors.New("mfa: webauthn not configured")

// WebAuthnUser adapts a PaySplit user + stored credentials to the
// go-webauthn User interface. The WebAuthnID (user handle) is derived
// deterministically as SHA-256(userID) — never displayed, never used
// for authorization (user_id is).
type WebAuthnUser struct {
	userID      uuid.UUID
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u *WebAuthnUser) WebAuthnID() []byte {
	h := sha256.Sum256([]byte(u.userID.String()))
	return h[:]
}
func (u *WebAuthnUser) WebAuthnName() string        { return u.name }
func (u *WebAuthnUser) WebAuthnDisplayName() string { return u.displayName }
func (u *WebAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

// ceremonyState wraps library SessionData with our linkage fields and
// is persisted (JSON) in preauth_challenges.webauthn_session so
// ceremonies are durable across instances/restarts.
type ceremonyState struct {
	Session         webauthn.SessionData `json:"session"`
	PreauthHash     string               `json:"preauth_hash,omitempty"`
	StepupHash      string               `json:"stepup_hash,omitempty"`
	OperationDigest string               `json:"operation_digest,omitempty"`
	IntentHash      string               `json:"intent_hash,omitempty"`
}

// WebAuthnService wraps go-webauthn ceremonies. User verification is
// required (config + per-login option); attestation preference is
// none (passkeys at this scale; recorded policy, see report).
type WebAuthnService struct {
	wa  *webauthn.WebAuthn
	svc *Service
}

// NewWebAuthnService builds the service over the MFA service.
// rpID/rpOrigins come from config — production requires an explicit
// RP ID matching the serving origin (validated by the library);
// development may use localhost. Empty rpID in non-dev is an error.
func NewWebAuthnService(svc *Service, rpID, rpDisplayName string, rpOrigins []string) (*WebAuthnService, error) {
	if rpID == "" {
		return nil, ErrWebAuthnDisabled
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  rpID,
		RPDisplayName:         rpDisplayName,
		RPOrigins:             rpOrigins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			RequireResidentKey: ptrBool(true),
			UserVerification:   protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: 120 * time.Second},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: 120 * time.Second},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("mfa: webauthn config: %w", err)
	}
	return &WebAuthnService{wa: wa, svc: svc}, nil
}

func ptrBool(b bool) *bool { return &b }

// Enabled reports whether WebAuthn ceremonies are available.
func (s *WebAuthnService) Enabled() bool { return s != nil && s.wa != nil }

func (s *WebAuthnService) loadUser(ctx context.Context, userID uuid.UUID) (*WebAuthnUser, error) {
	var email string
	if err := s.svc.repo.db.Pool.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&email); err != nil {
		return nil, database.MapError(err)
	}
	rows, err := s.svc.repo.db.Pool.Query(ctx, `SELECT credential_id, public_key, sign_count FROM user_mfa_factors
		WHERE user_id = $1 AND kind = 'webauthn' AND status = 'active'`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	var creds []webauthn.Credential
	for rows.Next() {
		var cid string
		var pk []byte
		var sc int64
		if err := rows.Scan(&cid, &pk, &sc); err != nil {
			return nil, database.MapError(err)
		}
		idBytes, derr := base64.RawURLEncoding.DecodeString(cid)
		if derr != nil {
			continue
		}
		if sc < 0 || sc > 4294967295 {
			continue // sign count outside uint32 range: credential unusable, fail closed by omission
		}
		creds = append(creds, webauthn.Credential{ID: idBytes, PublicKey: pk, Authenticator: webauthn.Authenticator{SignCount: uint32(sc)}}) // #nosec G115 -- range-checked immediately above
	}
	name := email
	if name == "" {
		name = userID.String()
	}
	return &WebAuthnUser{userID: userID, name: name, displayName: name, credentials: creds}, rows.Err()
}

func (s *WebAuthnService) storeCeremony(ctx context.Context, tx pgx.Tx, userID uuid.UUID, sessionID *uuid.UUID, purpose string, st ceremonyState) (string, error) {
	raw, hash, err := randomToken()
	if err != nil {
		return "", err
	}
	blob, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	exp := s.svc.now().Add(PreauthTTL)
	if _, err := tx.Exec(ctx, `INSERT INTO preauth_challenges (user_id, purpose, session_id, challenge_hash, webauthn_session, expires_at, policy_version)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, userID, purpose, sessionID, hash, string(blob), exp, PolicyVersion); err != nil {
		return "", database.MapError(err)
	}
	return raw, nil
}

func loadCeremony(ctx context.Context, tx pgx.Tx, raw, purpose string, now time.Time) (uuid.UUID, *uuid.UUID, ceremonyState, time.Time, error) {
	var userID uuid.UUID
	var sessionID *uuid.UUID
	var blob string
	var consumed *time.Time
	var expires time.Time
	var created time.Time
	var storedPurpose string
	err := tx.QueryRow(ctx, `SELECT user_id, session_id, webauthn_session, consumed_at, expires_at, created_at, purpose
		FROM preauth_challenges WHERE challenge_hash=$1 FOR UPDATE`, hashRaw(raw)).
		Scan(&userID, &sessionID, &blob, &consumed, &expires, &created, &storedPurpose)
	if err != nil {
		return uuid.Nil, nil, ceremonyState{}, time.Time{}, database.MapError(err)
	}
	if purpose != "" && storedPurpose != purpose {
		return uuid.Nil, nil, ceremonyState{}, time.Time{}, ErrChallenge
	}
	if consumed != nil || now.After(expires) {
		return uuid.Nil, nil, ceremonyState{}, time.Time{}, ErrChallenge
	}
	var st ceremonyState
	if err := json.Unmarshal([]byte(blob), &st); err != nil {
		return uuid.Nil, nil, ceremonyState{}, time.Time{}, ErrChallenge
	}
	return userID, sessionID, st, created, nil
}

// BeginRegistration starts a passkey enrollment ceremony for an
// authenticated user and returns (options JSON, ceremony token).
func (s *WebAuthnService) BeginRegistration(ctx context.Context, userID uuid.UUID, sessionID *uuid.UUID) ([]byte, string, error) {
	if !s.Enabled() {
		return nil, "", ErrWebAuthnDisabled
	}
	u, err := s.loadUser(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	creation, sd, err := s.wa.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			RequireResidentKey: ptrBool(true),
			UserVerification:   protocol.VerificationRequired,
		}))
	if err != nil {
		return nil, "", err
	}
	blob, err := json.Marshal(creation)
	if err != nil {
		return nil, "", err
	}
	var raw string
	err = s.svc.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var e error
		raw, e = s.storeCeremony(ctx, tx, userID, sessionID, "webauthn_register", ceremonyState{Session: *sd})
		return e
	})
	if err != nil {
		return nil, "", err
	}
	return blob, raw, nil
}

// FinishRegistration completes enrollment: verifies the ceremony with
// the library (challenge, RP ID, origin, UV, attestation) and stores
// the credential as an ACTIVE factor in the same transaction that
// consumes the ceremony token.
func (s *WebAuthnService) FinishRegistration(ctx context.Context, userID uuid.UUID, ceremonyRaw string, req *http.Request, label string) (uuid.UUID, error) {
	if !s.Enabled() {
		return uuid.Nil, ErrWebAuthnDisabled
	}
	u, err := s.loadUser(ctx, userID)
	if err != nil {
		return uuid.Nil, err
	}
	var factorID uuid.UUID
	err = s.svc.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		ceremonyUser, _, st, _, err := loadCeremony(ctx, tx, ceremonyRaw, "webauthn_register", s.svc.now())
		if err != nil {
			return err
		}
		if ceremonyUser != userID {
			return ErrChallenge
		}
		cred, err := s.wa.FinishRegistration(u, st.Session, req)
		if err != nil {
			return ErrInvalidCode
		}
		cid := base64.RawURLEncoding.EncodeToString(cred.ID)
		factorID = uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO user_mfa_factors (id, user_id, kind, label, status, credential_id, public_key, sign_count, verified_at)
			VALUES ($1,$2,'webauthn',$3,'active',$4,$5,$6,now())`,
			factorID, userID, label, cid, cred.PublicKey, int64(cred.Authenticator.SignCount)); err != nil {
			return database.MapError(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE preauth_challenges SET consumed_at=now() WHERE challenge_hash=$1`, hashRaw(ceremonyRaw)); err != nil {
			return database.MapError(err)
		}
		if err := s.svc.auditTx(ctx, tx, &userID, nil, "mfa.factor_activated", rbac.AuditSuccess, "",
			map[string]any{"factor_kind": "webauthn"}); err != nil {
			return err
		}
		s.svc.notifyTx(ctx, tx, userID, "mfa_factor_activated", "New passkey activated",
			"A new passkey was activated on your account. If this was not you, revoke your sessions immediately.",
			"mfa-activated:"+factorID.String())
		return nil
	})
	return factorID, err
}

// BeginLogin starts an assertion ceremony. mode is "auth" (known user
// + authenticated session, purpose webauthn_auth), "preauth" (user
// from a login pre-auth challenge), or "stepup" (linked to a step-up
// challenge identified by stepupRaw for digest binding).
func (s *WebAuthnService) BeginLogin(ctx context.Context, userID uuid.UUID, sessionID *uuid.UUID, mode, preauthRaw, stepupRaw string) ([]byte, string, error) {
	if !s.Enabled() {
		return nil, "", ErrWebAuthnDisabled
	}
	u, err := s.loadUser(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	if len(u.credentials) == 0 {
		return nil, "", ErrNoFactor
	}
	assertion, sd, err := s.wa.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	blob, err := json.Marshal(assertion)
	if err != nil {
		return nil, "", err
	}
	st := ceremonyState{Session: *sd}
	purpose := "webauthn_auth"
	switch mode {
	case "preauth":
		st.PreauthHash = hashRaw(preauthRaw)
	case "stepup":
		st.StepupHash = hashRaw(stepupRaw)
		purpose = "webauthn_stepup"
	}
	var raw string
	err = s.svc.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var e error
		raw, e = s.storeCeremony(ctx, tx, userID, sessionID, purpose, st)
		return e
	})
	if err != nil {
		return nil, "", err
	}
	return blob, raw, nil
}

// applySignCount handles counter semantics AFTER the library has
// cryptographically verified the assertion (signature, challenge,
// RP ID, origin, UP/UV — ValidateLogin runs UpdateCounter only after
// Verify). A clone warning therefore can only arise from an
// authenticated assertion; unauthenticated forgeries never reach here.
// Synchronized/zero-counter authenticators never warn. On clone
// warning the factor is suspended (status='suspended', distinct from
// user revocation) and bound sessions downgraded; the caller commits
// that state and then reports ErrCloneDetection.
func (s *WebAuthnService) applySignCount(ctx context.Context, tx pgx.Tx, userID uuid.UUID, cred webauthn.Credential) (uuid.UUID, bool, error) {
	cid := base64.RawURLEncoding.EncodeToString(cred.ID)
	var factorID uuid.UUID
	var stored int64
	var status string
	err := tx.QueryRow(ctx, `SELECT id, sign_count, status FROM user_mfa_factors
		WHERE credential_id=$1 AND user_id=$2 AND kind='webauthn' FOR UPDATE`, cid, userID).
		Scan(&factorID, &stored, &status)
	if err != nil {
		return uuid.Nil, false, database.MapError(err)
	}
	if status != "active" {
		return uuid.Nil, false, ErrFactorRevoked
	}
	if cred.Authenticator.CloneWarning {
		if _, err := tx.Exec(ctx, `UPDATE user_mfa_factors SET status='suspended' WHERE id=$1`, factorID); err != nil {
			return uuid.Nil, false, database.MapError(err)
		}
		_, _ = tx.Exec(ctx, `UPDATE auth_sessions SET aal=1, amr='pwd', strong_auth_time=NULL, strong_method='', strong_factor_id=NULL, updated_at=now()
			WHERE strong_factor_id=$1 AND revoked_at IS NULL`, factorID)
		_ = s.svc.auditTx(ctx, tx, &userID, nil, "mfa.factor_suspended_clone", rbac.AuditFailure, "counter_regression",
			map[string]any{"factor_kind": "webauthn"})
		s.svc.notifyTx(ctx, tx, userID, "mfa_factor_suspended", "Passkey suspended",
			"A passkey on your account was suspended because its counter regressed. Sign in and re-enroll if this was you.",
			"mfa-clone:"+factorID.String())
		return factorID, true, nil
	}
	newCount := int64(cred.Authenticator.SignCount)
	effective := stored
	if newCount > effective {
		effective = newCount
	}
	if _, err := tx.Exec(ctx, `UPDATE user_mfa_factors SET sign_count=$2, last_used_at=now() WHERE id=$1`, factorID, effective); err != nil {
		return uuid.Nil, false, database.MapError(err)
	}
	return factorID, false, nil
}

// FinishLogin completes a WebAuthn assertion for mode auth/preauth/
// stepup. Returns userID, factorID, and (for preauth) the
// password-stage time. For stepup, the linked challenge is completed
// and the session upgraded, all in the ceremony transaction.
func (s *WebAuthnService) FinishLogin(ctx context.Context, ceremonyRaw string, req *http.Request) (uuid.UUID, uuid.UUID, time.Time, error) {
	if !s.Enabled() {
		return uuid.Nil, uuid.Nil, time.Time{}, ErrWebAuthnDisabled
	}
	var outUser, outFactor uuid.UUID
	var authTime time.Time
	cloneSuspended := false
	err := s.svc.repo.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		userID, sessionID, st, created, err := loadCeremony(ctx, tx, ceremonyRaw, "", s.svc.now())
		if err != nil {
			return err
		}
		authTime = created
		u, lerr := s.loadUserTx(ctx, tx, userID)
		if lerr != nil {
			return lerr
		}
		cred, err := s.wa.FinishLogin(u, st.Session, req)
		if err != nil {
			return ErrInvalidCode
		}
		fid2, cloned, aerr := s.applySignCount(ctx, tx, userID, *cred)
		if aerr != nil {
			return aerr
		}
		factorID := fid2
		cloneSuspended = cloned
		if cloneSuspended {
			// Suspension is committed with this tx; the ceremony
			// itself is rejected after commit (below).
			_, _ = tx.Exec(ctx, `UPDATE preauth_challenges SET consumed_at=now() WHERE challenge_hash=$1`, hashRaw(ceremonyRaw))
			return nil
		}
		outUser, outFactor = userID, factorID
		if _, err := tx.Exec(ctx, `UPDATE preauth_challenges SET consumed_at=now() WHERE challenge_hash=$1`, hashRaw(ceremonyRaw)); err != nil {
			return database.MapError(err)
		}
		if st.PreauthHash != "" {
			// Consume the login pre-auth challenge too.
			var consumed *time.Time
			var expires time.Time
			var pcreated time.Time
			err := tx.QueryRow(ctx, `SELECT consumed_at, expires_at, created_at FROM preauth_challenges WHERE challenge_hash=$1 FOR UPDATE`, st.PreauthHash).
				Scan(&consumed, &expires, &pcreated)
			if err != nil {
				return database.MapError(err)
			}
			if consumed != nil || s.svc.now().After(expires) {
				return ErrChallenge
			}
			authTime = pcreated
			if _, err := tx.Exec(ctx, `UPDATE preauth_challenges SET consumed_at=now() WHERE challenge_hash=$1`, st.PreauthHash); err != nil {
				return database.MapError(err)
			}
			return s.svc.auditTx(ctx, tx, &userID, nil, "mfa.login_success", rbac.AuditSuccess, "", map[string]any{"method": "webauthn", "aal": AAL2})
		}
		if st.StepupHash != "" {
			if sessionID == nil {
				return ErrChallenge
			}
			var chalID uuid.UUID
			var completed *time.Time
			var expires time.Time
			err := tx.QueryRow(ctx, `SELECT id, completed_at, expires_at FROM stepup_challenges
				WHERE challenge_hash=$1 AND user_id=$2 AND session_id=$3 AND completed_at IS NULL FOR UPDATE`,
				st.StepupHash, userID, *sessionID).Scan(&chalID, &completed, &expires)
			if err != nil {
				return ErrChallenge
			}
			if completed != nil || s.svc.now().After(expires) {
				return ErrChallenge
			}
			if _, err := tx.Exec(ctx, `UPDATE stepup_challenges SET completed_at=now(), consumed_at=now(), strong_method='webauthn', strong_factor_id=$2 WHERE id=$1`, chalID, factorID); err != nil {
				return database.MapError(err)
			}
			if err := s.svc.upgradeSessionTx(ctx, tx, *sessionID, MethodWebA, &factorID); err != nil {
				return err
			}
			return s.svc.auditTx(ctx, tx, &userID, sessionID, "mfa.stepup_success", rbac.AuditSuccess, "", map[string]any{"method": "webauthn"})
		}
		// Plain authenticated assertion: upgrade session assurance.
		if sessionID != nil {
			if err := s.svc.upgradeSessionTx(ctx, tx, *sessionID, MethodWebA, &factorID); err != nil {
				return err
			}
		}
		return s.svc.auditTx(ctx, tx, &userID, sessionID, "mfa.login_success", rbac.AuditSuccess, "", map[string]any{"method": "webauthn", "aal": AAL2})
	})
	if err != nil {
		return uuid.Nil, uuid.Nil, time.Time{}, err
	}
	if cloneSuspended {
		return uuid.Nil, uuid.Nil, time.Time{}, ErrCloneDetection
	}
	return outUser, outFactor, authTime, nil
}

func (s *WebAuthnService) loadUserTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (*WebAuthnUser, error) {
	var email string
	if err := tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&email); err != nil {
		return nil, database.MapError(err)
	}
	rows, err := tx.Query(ctx, `SELECT credential_id, public_key, sign_count FROM user_mfa_factors
		WHERE user_id = $1 AND kind = 'webauthn' AND status = 'active'`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	var creds []webauthn.Credential
	for rows.Next() {
		var cid string
		var pk []byte
		var sc int64
		if err := rows.Scan(&cid, &pk, &sc); err != nil {
			return nil, database.MapError(err)
		}
		idBytes, derr := base64.RawURLEncoding.DecodeString(cid)
		if derr != nil {
			continue
		}
		if sc < 0 || sc > 4294967295 {
			continue // sign count outside uint32 range: credential unusable, fail closed by omission
		}
		creds = append(creds, webauthn.Credential{ID: idBytes, PublicKey: pk, Authenticator: webauthn.Authenticator{SignCount: uint32(sc)}}) // #nosec G115 -- range-checked immediately above
	}
	name := email
	if name == "" {
		name = userID.String()
	}
	return &WebAuthnUser{userID: userID, name: name, displayName: name, credentials: creds}, rows.Err()
}

// StoreCredential persists a credential directly (test fixtures /
// virtual-authenticator seeding). Production registration goes
// through FinishRegistration.
func (s *WebAuthnService) StoreCredential(ctx context.Context, userID uuid.UUID, label string, cred webauthn.Credential) error {
	cid := base64.RawURLEncoding.EncodeToString(cred.ID)
	_, err := s.svc.repo.db.Pool.Exec(ctx, `INSERT INTO user_mfa_factors (user_id, kind, label, status, credential_id, public_key, sign_count, verified_at)
		VALUES ($1,'webauthn',$2,'active',$3,$4,$5,now())
		ON CONFLICT (credential_id) WHERE credential_id <> '' AND status <> 'revoked' DO NOTHING`,
		userID, label, cid, cred.PublicKey, int64(cred.Authenticator.SignCount))
	return database.MapError(err)
}
