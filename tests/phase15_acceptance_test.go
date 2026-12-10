package tests

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Podugboch/PaySplit/internal/app"
	"github.com/Podugboch/PaySplit/internal/approvals"
	"github.com/Podugboch/PaySplit/internal/auth"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/dataprotection"
	"github.com/Podugboch/PaySplit/internal/mfa"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/Podugboch/PaySplit/migrations"
	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Phase 15 final acceptance hardening tests (§A–§O).

func TestPhase15AcceptanceEnrollmentGrantAbuse(t *testing.T) {
	h := newHarnessMFA(t, true)
	ctx := h.ctx
	h.register("acc-grant@example.com")
	uid := h.phase11UserID(t, "acc-grant@example.com")
	h.p13Grant(t, uid, rbac.RoleSecurityAdmin)
	h.register("acc-grant-other@example.com")
	otherID := h.phase11UserID(t, "acc-grant-other@example.com")
	h.p13Grant(t, otherID, rbac.RoleSecurityAdmin)

	loginChallenge := func() string {
		st, resp, _ := h.do("POST", "/v1/auth/login", map[string]any{"email": "acc-grant@example.com", "password": testPassword}, "", map[string]string{})
		if st != http.StatusOK {
			t.Fatalf("login status=%d", st)
		}
		d := resp["data"].(map[string]any)
		if d["purpose"] != "login_enroll" {
			t.Fatalf("purpose=%v want login_enroll", d["purpose"])
		}
		return d["challenge"].(string)
	}
	// Stolen password only: no grant → rejected, and NO pending factor created.
	pre := loginChallenge()
	st, _, _ := h.do("POST", "/v1/auth/mfa/login/enroll-totp", map[string]any{"challenge": pre, "label": "Atk"}, "", map[string]string{})
	if st != http.StatusBadRequest {
		t.Fatalf("enroll without grant status=%d want 400", st)
	}
	var n int
	_ = h.db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM user_mfa_factors WHERE user_id=$1`, uid).Scan(&n)
	if n != 0 {
		t.Fatalf("pending factor created without grant (n=%d)", n)
	}
	// Cross-user grant substitution rejected.
	grantOther := p15IssueGrant(t, h.db, otherID)
	st, _, _ = h.do("POST", "/v1/auth/mfa/login/enroll-totp", map[string]any{"challenge": pre, "label": "Atk", "enrollment_grant": grantOther}, "", map[string]string{})
	if st != http.StatusBadRequest {
		t.Fatalf("cross-user grant status=%d want 400", st)
	}
	// Expired grant rejected.
	grantExp := p15IssueGrant(t, h.db, uid)
	if _, err := h.db.Pool.Exec(ctx, `UPDATE mfa_enrollment_grants SET expires_at = now() - interval '1 minute' WHERE user_id=$1 AND consumed_at IS NULL`, uid); err != nil {
		t.Fatal(err)
	}
	st, _, _ = h.do("POST", "/v1/auth/mfa/login/enroll-totp", map[string]any{"challenge": pre, "label": "Atk", "enrollment_grant": grantExp}, "", map[string]string{})
	if st != http.StatusBadRequest {
		t.Fatalf("expired grant status=%d want 400", st)
	}
	// Valid grant: enroll + activate; grant consumed atomically.
	grant := p15IssueGrant(t, h.db, uid)
	st, resp, _ := h.do("POST", "/v1/auth/mfa/login/enroll-totp", map[string]any{"challenge": pre, "label": "Boot", "enrollment_grant": grant}, "", map[string]string{})
	if st != http.StatusCreated {
		t.Fatalf("enroll with grant status=%d resp=%v", st, resp)
	}
	fidStr := resp["data"].(map[string]any)["factor_id"].(string)
	fid, _ := uuid.Parse(fidStr)
	cipher, _ := dataprotection.ParseKeys(h.cfg.DataEncryptionKeys, h.cfg.DataEncryptionCurrentKID)
	secret := p15Secret(t, h.db, cipher, uid, fid)
	st, resp, _ = h.do("POST", "/v1/auth/mfa/login/enroll-totp/verify", map[string]any{"challenge": pre, "factor_id": fidStr, "code": p15Code(t, secret, time.Now()), "enrollment_grant": grant}, "", map[string]string{})
	if st != http.StatusOK {
		t.Fatalf("activate with grant status=%d resp=%v", st, resp)
	}
	// Grant replay: a second enrollment attempt with the consumed grant fails.
	st, _, _ = h.do("POST", "/v1/auth/mfa/login/enroll-totp", map[string]any{"challenge": pre, "label": "Again", "enrollment_grant": grant}, "", map[string]string{})
	if st == http.StatusCreated {
		t.Fatal("grant replay succeeded")
	}
	var consumed int
	_ = h.db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM mfa_enrollment_grants WHERE user_id=$1 AND consumed_at IS NOT NULL`, uid).Scan(&consumed)
	if consumed != 1 {
		t.Fatalf("consumed grants=%d want 1", consumed)
	}
	// Promotion without factor: a user promoted to privileged AFTER an
	// AAL1 login cannot use that session (validator gate) and next
	// login is login_enroll.
	h.register("acc-promote@example.com")
	access, _ := h.registerAndLoginTokens(t, "acc-promote2@example.com")
	_ = access
	puid := h.phase11UserID(t, "acc-promote2@example.com")
	h.expect("GET", "/v1/users/me", nil, access, http.StatusOK)
	h.p13Grant(t, puid, rbac.RoleSecurityAdmin)
	st, _, _ = h.do("GET", "/v1/admin/health", nil, access, map[string]string{})
	if st != http.StatusUnauthorized {
		t.Fatalf("promoted AAL1 session privileged access status=%d want 401", st)
	}
}

func TestPhase15AcceptanceTOTPThrottle(t *testing.T) {
	_, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	cipher := p15Cipher(t)
	svc := mfa.NewService(db, cipher, p15Pepper)
	uid := p15User(t, db, "acc-throttle@example.com")
	fid, _, _ := svc.BeginTOTPEnrollment(ctx, uid, "Phone")
	secret := p15Secret(t, db, cipher, uid, fid)
	base := time.Now().UTC().Truncate(30 * time.Second)
	if _, err := svc.ActivateTOTPEnrollment(ctx, uid, fid, p15Code(t, secret, base), base); err != nil {
		t.Fatal(err)
	}
	// Five wrong codes lock the bucket.
	for i := 0; i < 5; i++ {
		if err := svc.VerifyTOTP(ctx, uid, fid, "000000", base.Add(30*time.Second)); err == nil {
			t.Fatal("wrong code accepted")
		}
	}
	goodAt := base.Add(30 * time.Second)
	if err := svc.VerifyTOTP(ctx, uid, fid, p15Code(t, secret, goodAt), goodAt); !errors.Is(err, mfa.ErrInvalidCode) {
		t.Fatalf("locked correct code err=%v", err)
	}
	// Recreating challenges does not reset the counter.
	pre, err := svc.CreatePreauth(ctx, uid, "login")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.CompleteLoginTOTP(ctx, pre, fid, p15Code(t, secret, goodAt), goodAt); !errors.Is(err, mfa.ErrInvalidCode) {
		t.Fatalf("complete after recreate err=%v want locked invalid", err)
	}
	pre2, _ := svc.CreatePreauth(ctx, uid, "login")
	if _, _, err := svc.CompleteLoginTOTP(ctx, pre2, fid, p15Code(t, secret, goodAt), goodAt); !errors.Is(err, mfa.ErrInvalidCode) {
		t.Fatalf("second recreated challenge err=%v", err)
	}
	// After lock expiry (simulated by moving locked_until into past),
	// legitimate authentication succeeds with a fresh step code.
	if _, err := db.Pool.Exec(ctx, `UPDATE mfa_attempts SET locked_until = now() - interval '1 second' WHERE user_id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	next := base.Add(60 * time.Second)
	if err := svc.VerifyTOTP(ctx, uid, fid, p15Code(t, secret, next), next); err != nil {
		t.Fatalf("verify after cooldown: %v", err)
	}
	// Replay across purposes: the just-used code cannot step up.
	sid := p15Session(t, db, uid)
	var tv int64
	_ = db.Pool.QueryRow(ctx, `SELECT token_version FROM users WHERE id=$1`, uid).Scan(&tv)
	digest := mfa.OperationDigest("acc", "replay-x")
	raw, _ := svc.IssueChallenge(ctx, mfa.Binding{UserID: uid, SessionID: sid, TokenVersion: tv, OperationDigest: digest, IntentHash: digest})
	if err := svc.CompleteChallenge(ctx, mfa.CompleteRequest{
		UserID: uid, SessionID: sid, TokenVersion: tv, Raw: raw,
		OperationDigest: digest, IntentHash: digest, FactorID: fid,
		Code: p15Code(t, secret, next), Now: next,
	}); !errors.Is(err, mfa.ErrReplay) {
		t.Fatalf("cross-purpose replay err=%v want ErrReplay", err)
	}
	// Concurrent wrong attempts converge to locked state.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = svc.VerifyTOTP(ctx, uid, fid, "111111", next.Add(30*time.Second))
		}()
	}
	wg.Wait()
	if _, _, err := svc.CompleteLoginTOTP(ctx, mustPreauth(t, svc, uid), fid, p15Code(t, secret, next.Add(30*time.Second)), next.Add(30*time.Second)); err == nil {
		t.Fatal("correct code accepted after concurrent wrong attempts (expected lockout)")
	}
}

func mustPreauth(t *testing.T, svc *mfa.Service, uid uuid.UUID) string {
	t.Helper()
	raw, err := svc.CreatePreauth(context.Background(), uid, "login")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sha256Sum(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestPhase15AcceptanceExecutionEvidence(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	cipher := p15Cipher(t)
	mfaSvc := mfa.NewService(h.db, cipher, p15Pepper)
	apprSvc := approvals.NewService(h.db)
	apprSvc.SetStepUp(mfaSvc)
	apprSvc.SetStepUpRequiredDefault(true)
	base := time.Now().UTC().Truncate(30 * time.Second)

	mk := func(email string) (uuid.UUID, string, uuid.UUID, uuid.UUID) {
		uid, _ := h.p14User(t, email, rbac.RoleSecurityAdmin)
		fid, secret := p15SvcUser(t, h.db, mfaSvc, cipher, uid, base)
		sid := p15Session(t, h.db, uid)
		return uid, secret, sid, fid
	}
	makerID, makerSecret, makerSID, makerFID := mk("acc-exec-maker@example.com")
	checkerID, checkerSecret, checkerSID, checkerFID := mk("acc-exec-checker@example.com")
	var tv int64
	_ = h.db.Pool.QueryRow(ctx, `SELECT token_version FROM users WHERE id=$1`, makerID).Scan(&tv)

	complete := func(userID, sid uuid.UUID, secret string, fid uuid.UUID, digest, intentHash string, intentID *uuid.UUID, at time.Time) {
		t.Helper()
		raw, err := mfaSvc.IssueChallenge(ctx, mfa.Binding{
			UserID: userID, SessionID: sid, TokenVersion: tv,
			OperationType: "routing.verify", OperationDigest: digest, IntentHash: intentHash, IntentID: intentID,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := mfaSvc.CompleteChallenge(ctx, mfa.CompleteRequest{
			UserID: userID, SessionID: sid, TokenVersion: tv, Raw: raw,
			OperationType: "routing.verify", OperationDigest: digest, IntentHash: intentHash,
			FactorID: fid, Code: p15Code(t, secret, at), Now: at,
		}); err != nil {
			t.Fatalf("complete stepup: %v", err)
		}
	}
	step := func(i int) time.Time { return base.Add(time.Duration(i) * 30 * time.Second) }

	params := map[string]any{"provider": "monnify"}
	paramsJSON, _ := json.Marshal(params)
	makerDigest := approvals.CanonicalHash("routing.verify", 1, makerID, "provider", "monnify", "", nil, paramsJSON)
	complete(makerID, makerSID, makerSecret, makerFID, makerDigest, makerDigest, nil, step(1))
	it, err := apprSvc.CreateIntent(ctx, makerID, approvals.CreateInput{
		OperationType: "routing.verify", TargetType: "provider", TargetID: "monnify",
		Params: params, Reason: "execution evidence test", IdempotencyKey: "acc-exec-1", SessionID: &makerSID,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	// Maker evidence cannot decide (checker-bound consumption happens
	// in Decide with checker identity; maker already consumed theirs).
	complete(checkerID, checkerSID, checkerSecret, checkerFID, it.IntentHash, it.IntentHash, &it.ID, step(1))
	if err := apprSvc.Decide(ctx, checkerID, it.ID, true, "ok", &checkerSID, "", "127.0.0.1"); err != nil {
		t.Fatalf("decide: %v", err)
	}
	// Duplicate decision cannot satisfy anything more.
	if err := apprSvc.Decide(ctx, checkerID, it.ID, true, "again", &checkerSID, "", "127.0.0.1"); !errors.Is(err, approvals.ErrDuplicate) {
		// state already APPROVED → invalid state is also a correct refusal
		if !errors.Is(err, approvals.ErrInvalidState) {
			t.Fatalf("duplicate decide err=%v", err)
		}
	}
	// Execution evidence minted for a DIFFERENT intent must not claim this one.
	otherIntent := uuid.New()
	complete(checkerID, checkerSID, checkerSecret, checkerFID,
		approvals.ExecutionDigest("routing.verify", otherIntent, it.IntentHash), it.IntentHash, &otherIntent, step(2))
	if _, err := apprSvc.ClaimExecutionAs(ctx, checkerID, &checkerSID, it.ID); !errors.Is(err, approvals.ErrStepUpRequired) {
		t.Fatalf("foreign execution evidence err=%v", err)
	}
	// Correct execution evidence completes and claims exactly once (concurrent replay loses).
	complete(checkerID, checkerSID, checkerSecret, checkerFID,
		approvals.ExecutionDigest("routing.verify", it.ID, it.IntentHash), it.IntentHash, &it.ID, step(3))
	var wg sync.WaitGroup
	results := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := apprSvc.ClaimExecutionAs(ctx, checkerID, &checkerSID, it.ID)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	okCount := 0
	for e := range results {
		if e == nil {
			okCount++
		}
	}
	if okCount != 1 {
		t.Fatalf("concurrent claims winners=%d want 1", okCount)
	}
	// Old ConsumeForOperation wrapper fails closed under mandatory
	// policy (fresh APPROVED intent so the evidence gate is reached).
	params2 := map[string]any{"provider": "paystack"}
	paramsJSON2, _ := json.Marshal(params2)
	digest2 := approvals.CanonicalHash("routing.verify", 1, makerID, "provider", "paystack", "", nil, paramsJSON2)
	complete(makerID, makerSID, makerSecret, makerFID, digest2, digest2, nil, step(4))
	it2, err := apprSvc.CreateIntent(ctx, makerID, approvals.CreateInput{
		OperationType: "routing.verify", TargetType: "provider", TargetID: "paystack",
		Params: params2, Reason: "legacy consume test", IdempotencyKey: "acc-exec-2", SessionID: &makerSID,
	})
	if err != nil {
		t.Fatal(err)
	}
	complete(checkerID, checkerSID, checkerSecret, checkerFID, it2.IntentHash, it2.IntentHash, &it2.ID, step(4))
	if err := apprSvc.Decide(ctx, checkerID, it2.ID, true, "ok", &checkerSID, "", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	svc2 := approvals.NewService(h.db)
	svc2.SetStepUp(mfaSvc)
	svc2.SetStepUpRequiredDefault(true)
	err = h.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return svc2.ConsumeForOperation(ctx, tx, it2.ID, "routing.verify", "paystack")
	})
	if !errors.Is(err, approvals.ErrStepUpRequired) {
		t.Fatalf("legacy consume err=%v want ErrStepUpRequired", err)
	}
}

func TestPhase15AcceptancePolicyAndRevocation(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	// Restore policy row whatever happens (ResetDB preserves it).
	defer func() {
		_, _ = h.db.Pool.Exec(ctx, `INSERT INTO approval_policies (operation_type, maker_permission, checker_permission, quorum, ttl_minutes, active, step_up_required)
			VALUES ('salary.resume','salary:resume:propose','salary:resume:decide',1,30,true,true)
			ON CONFLICT (operation_type) DO UPDATE SET active=true, step_up_required=true, quorum=1, policy_version=1`)
	}()
	svc := approvals.NewService(h.db)
	if _, err := h.db.Pool.Exec(ctx, `UPDATE approval_policies SET active=false WHERE operation_type='salary.resume'`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PolicyFor(ctx, h.db.Pool, "salary.resume"); !errors.Is(err, approvals.ErrPolicyNotFound) {
		t.Fatalf("disabled policy err=%v", err)
	}
	if _, err := h.db.Pool.Exec(ctx, `DELETE FROM approval_policies WHERE operation_type='salary.resume'`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PolicyFor(ctx, h.db.Pool, "salary.resume"); !errors.Is(err, approvals.ErrPolicyNotFound) && !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("missing policy err=%v", err)
	}
	if _, err := h.db.Pool.Exec(ctx, `INSERT INTO approval_policies (operation_type, maker_permission, checker_permission, quorum, ttl_minutes, active, step_up_required)
		VALUES ('salary.resume','salary:resume:propose','salary:resume:decide',1,30,true,true)`); err != nil {
		t.Fatal(err)
	}
	// Stale policy version: bump policy_version after intent creation → Decide fails.
	cipher := p15Cipher(t)
	mfaSvc := mfa.NewService(h.db, cipher, p15Pepper)
	makerID, _ := h.p14User(t, "acc-pol-maker@example.com", rbac.RoleSecurityAdmin)
	checkerID, _ := h.p14User(t, "acc-pol-checker@example.com", rbac.RoleSecurityAdmin)
	it, err := svc.CreateIntent(ctx, makerID, approvals.CreateInput{
		OperationType: "salary.resume", TargetType: "provider", TargetID: "global",
		Params: map[string]any{"generation": int64(0)}, Reason: "stale policy test", IdempotencyKey: "acc-pol-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool.Exec(ctx, `UPDATE approval_policies SET policy_version = policy_version + 1 WHERE operation_type='salary.resume'`); err != nil {
		t.Fatal(err)
	}
	if err := svc.Decide(ctx, checkerID, it.ID, true, "ok", nil, "", "127.0.0.1"); !errors.Is(err, approvals.ErrInvalidState) {
		t.Fatalf("stale policy decide err=%v", err)
	}
	// Recovery assurance cannot satisfy evidence (downgraded assurance).
	uid := p15User(t, h.db, "acc-pol-rec@example.com")
	sid := p15Session(t, h.db, uid)
	if err := mfaSvc.UpgradeAssurance(ctx, sid, "recovery", nil); err != nil {
		t.Fatal(err)
	}
	err = h.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return mfaSvc.ConsumeEvidenceInTx(ctx, tx, mfa.EvidenceRequest{
			UserID: uid, SessionID: sid, OperationDigest: "x", IntentHash: "x", RequiredAAL: 2, PolicyVersion: 1,
		})
	})
	if !errors.Is(err, mfa.ErrAssurance) {
		t.Fatalf("recovery evidence err=%v want ErrAssurance", err)
	}
}

func TestPhase15AcceptanceProviderGeneration(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	svc := approvals.NewService(h.db)
	makerID, _ := h.p14User(t, "acc-gen-maker@example.com", rbac.RoleSecurityAdmin)
	checkerID, _ := h.p14User(t, "acc-gen-checker@example.com", rbac.RoleSecurityAdmin)
	// Generation 0 intent approved.
	params := map[string]any{"provider": "monnify", "generation": int64(0)}
	it, err := svc.CreateIntent(ctx, makerID, approvals.CreateInput{
		OperationType: "routing.enable", TargetType: "provider", TargetID: "monnify",
		Params: params, Reason: "enable test", IdempotencyKey: "acc-gen-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Decide(ctx, checkerID, it.ID, true, "ok", nil, "", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	// Protective disable bumps generation.
	if err := svc2BumpGen(ctx, h.db, "monnify"); err != nil {
		t.Fatal(err)
	}
	err = h.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return svc.ConsumeForRoutingEnableX(ctx, tx, it.ID, "monnify", checkerID, nil)
	})
	if !errors.Is(err, approvals.ErrInvalidState) {
		t.Fatalf("stale generation enable err=%v want ErrInvalidState", err)
	}
	// Intent bound to the NEW generation approves and consumes fine.
	gen, err := approvals.ProviderGeneration(ctx, h.db.Pool, "monnify")
	if err != nil {
		t.Fatal(err)
	}
	it2, err := svc.CreateIntent(ctx, makerID, approvals.CreateInput{
		OperationType: "routing.enable", TargetType: "provider", TargetID: "monnify",
		Params: map[string]any{"provider": "monnify", "generation": gen}, Reason: "enable gen2", IdempotencyKey: "acc-gen-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Decide(ctx, checkerID, it2.ID, true, "ok", nil, "", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	err = h.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return svc.ConsumeForRoutingEnableX(ctx, tx, it2.ID, "monnify", checkerID, nil)
	})
	if err != nil {
		t.Fatalf("current generation enable: %v", err)
	}
}

func svc2BumpGen(ctx context.Context, db *database.DB, provider string) error {
	return db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return approvals.BumpProviderGeneration(ctx, tx, provider)
	})
}

func TestPhase15AcceptanceForgedWebAuthnCounter(t *testing.T) {
	h := newHarnessMFA(t, false)
	email := "acc-wa-forge@example.com"
	access, _ := h.registerAndLoginTokens(t, email)
	uid := h.phase11UserID(t, email)
	va := newVirtualAuth("http://localhost", "localhost")
	st, resp, _ := h.do("POST", "/v1/auth/mfa/webauthn/registration/options", map[string]any{}, access, map[string]string{})
	if st != http.StatusCreated {
		t.Fatalf("reg options %d", st)
	}
	ceremony := p15Ceremony(t, resp)
	oj, _ := json.Marshal(resp)
	regResp := va.registrationResponse(p15OptionsChallenge(t, oj))
	st, resp, _ = h.do("POST", "/v1/auth/mfa/webauthn/registration/complete?ceremony="+ceremony, regResp, access, map[string]string{})
	if st != http.StatusCreated {
		t.Fatalf("reg complete %d resp=%v", st, resp)
	}
	assertWith := func(mut func(map[string]any), count uint32) int {
		va.signCount = count
		st, resp, _ := h.do("POST", "/v1/auth/mfa/webauthn/authentication/options", map[string]any{}, access, map[string]string{})
		if st != http.StatusCreated {
			t.Fatalf("auth options %d resp=%v", st, resp)
		}
		cer := p15Ceremony(t, resp)
		oj, _ := json.Marshal(resp)
		body := va.assertionResponse(p15OptionsChallenge(t, oj), "http://localhost")
		if mut != nil {
			mut(body)
		}
		st, _, _ = h.do("POST", "/v1/auth/mfa/webauthn/authentication/complete?ceremony="+cer, body, access, map[string]string{})
		return st
	}
	factorStatus := func() string {
		var s string
		_ = h.db.Pool.QueryRow(h.ctx, `SELECT status FROM user_mfa_factors WHERE user_id=$1 AND kind='webauthn'`, uid).Scan(&s)
		return s
	}
	// Valid assertion count=1 establishes counter.
	if st := assertWith(nil, 1); st != http.StatusOK {
		t.Fatalf("valid assertion %d", st)
	}
	// Stored counter jumps to 9; a FORGED assertion (bad signature)
	// with regressed counter=3 must NOT suspend the factor.
	if _, err := h.db.Pool.Exec(h.ctx, `UPDATE user_mfa_factors SET sign_count=9 WHERE user_id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	tamper := func(body map[string]any) {
		r := body["response"].(map[string]any)
		sig, _ := base64.RawURLEncoding.DecodeString(r["signature"].(string))
		sig[0] ^= 0xff
		r["signature"] = base64.RawURLEncoding.EncodeToString(sig)
	}
	if st := assertWith(tamper, 3); st == http.StatusOK {
		t.Fatal("forged assertion accepted")
	}
	if factorStatus() != "active" {
		t.Fatalf("forged assertion suspended factor (status=%s) — suspension must require valid signature", factorStatus())
	}
	// Wrong challenge with regressed counter also must not suspend.
	wrongChal := func(body map[string]any) {
		r := body["response"].(map[string]any)
		cdRaw, _ := base64.RawURLEncoding.DecodeString(r["clientDataJSON"].(string))
		var cd map[string]any
		_ = json.Unmarshal(cdRaw, &cd)
		cd["challenge"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		nb, _ := json.Marshal(cd)
		r["clientDataJSON"] = base64.RawURLEncoding.EncodeToString(nb)
	}
	if st := assertWith(wrongChal, 3); st == http.StatusOK {
		t.Fatal("wrong-challenge assertion accepted")
	}
	if factorStatus() != "active" {
		t.Fatalf("wrong-challenge assertion suspended factor")
	}
	// Valid signature + regressed counter DOES suspend.
	if st := assertWith(nil, 3); st == http.StatusOK {
		t.Fatal("valid regressed assertion accepted")
	}
	if factorStatus() != "suspended" {
		t.Fatalf("valid regressed status=%s want suspended", factorStatus())
	}
}

func TestPhase15AcceptanceOverlapLocks(t *testing.T) {
	_, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	cipher := p15Cipher(t)
	svc := mfa.NewService(db, cipher, p15Pepper)
	uid := p15User(t, db, "acc-overlap@example.com")
	fid, secret := p15SvcUser(t, db, svc, cipher, uid, time.Now().UTC().Truncate(30*time.Second))
	base := time.Now().UTC().Truncate(30 * time.Second)
	sid := p15Session(t, db, uid)
	var tv int64
	_ = db.Pool.QueryRow(ctx, `SELECT token_version FROM users WHERE id=$1`, uid).Scan(&tv)
	digest := mfa.OperationDigest("overlap", "session")
	raw, _ := svc.IssueChallenge(ctx, mfa.Binding{UserID: uid, SessionID: sid, TokenVersion: tv, OperationDigest: digest, IntentHash: digest})
	stepAt := base.Add(30 * time.Second)
	if err := svc.CompleteChallenge(ctx, mfa.CompleteRequest{
		UserID: uid, SessionID: sid, TokenVersion: tv, Raw: raw,
		OperationDigest: digest, IntentHash: digest, FactorID: fid,
		Code: p15Code(t, secret, stepAt), Now: stepAt,
	}); err != nil {
		t.Fatal(err)
	}
	waitForLock := func() {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			var n int
			_ = db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND state='active'`).Scan(&n)
			if n > 0 {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("second transaction never blocked on lock (overlap not established)")
	}
	// Session revocation (txA holds session lock, uncommitted) vs
	// evidence consumption (txB must block, then fail after A commits).
	txA, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := txA.Exec(ctx, `UPDATE auth_sessions SET revoked_at=now() WHERE id=$1`, sid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return svc.ConsumeEvidenceInTx(ctx, tx, mfa.EvidenceRequest{
				UserID: uid, SessionID: sid, TokenVersion: tv,
				OperationDigest: digest, IntentHash: digest, RequiredAAL: 2, PolicyVersion: 1,
			})
		})
	}()
	waitForLock()
	if err := txA.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, mfa.ErrAssurance) {
		t.Fatalf("overlapping consume after revocation err=%v want ErrAssurance", err)
	}
	// Factor revocation (txA holds factor lock, uncommitted) vs TOTP verify.
	txB, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := txB.Exec(ctx, `UPDATE user_mfa_factors SET status='revoked', revoked_at=now() WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	verifyAt := base.Add(2 * 30 * time.Second)
	done2 := make(chan error, 1)
	go func() {
		done2 <- svc.VerifyTOTP(ctx, uid, fid, p15Code(t, secret, verifyAt), verifyAt)
	}()
	waitForLock()
	if err := txB.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done2; err == nil {
		t.Fatal("verify succeeded against factor revoked by overlapping tx")
	}
}

func TestPhase15AcceptanceAuditRollback(t *testing.T) {
	_, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	cipher := p15Cipher(t)
	svc := mfa.NewService(db, cipher, p15Pepper)
	uid := p15User(t, db, "acc-audit@example.com")
	fid, _, err := svc.BeginTOTPEnrollment(ctx, uid, "Phone")
	if err != nil {
		t.Fatal(err)
	}
	secret := p15Secret(t, db, cipher, uid, fid)
	base := time.Now().UTC().Truncate(30 * time.Second)
	// Break the audit chain head: mandatory audit must abort activation.
	var headSeq int64
	var headHash string
	if err := db.Pool.QueryRow(ctx, `SELECT last_seq, last_hash FROM audit_chain_head WHERE id=true`).Scan(&headSeq, &headHash); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `DELETE FROM audit_chain_head WHERE id=true`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = db.Pool.Exec(ctx, `INSERT INTO audit_chain_head (id,last_seq,last_hash) VALUES (true,$1,$2) ON CONFLICT (id) DO NOTHING`, headSeq, headHash)
	}()
	if _, err := svc.ActivateTOTPEnrollment(ctx, uid, fid, p15Code(t, secret, base), base); err == nil {
		t.Fatal("activation succeeded despite mandatory audit failure")
	}
	var status string
	_ = db.Pool.QueryRow(ctx, `SELECT status FROM user_mfa_factors WHERE id=$1`, fid).Scan(&status)
	if status != "pending" {
		t.Fatalf("factor status=%s after audit failure want pending (rolled back)", status)
	}
}

func TestPhase15AcceptanceRestrictedProbes(t *testing.T) {
	binDir := pgClientBinDir(t)
	dsn, db := testsupport.StartPostgres(t)
	ctx := context.Background()
	script := filepath.Join("..", "scripts", "postgres_roles.sql")
	psql := "psql"
	if binDir != "" {
		psql = filepath.Join(binDir, "psql")
	}
	apply := exec.Command(psql, dsn,
		"-v", "app_password=app-test-secret", "-v", "worker_password=worker-test-secret",
		"-v", "readonly_password=readonly-test-secret", "-v", "migrator_password=migrator-test-secret",
		"-v", "ON_ERROR_STOP=1", "-q", "-f", script)
	apply.Env = pgClientEnv(binDir)
	if out, err := apply.CombinedOutput(); err != nil {
		t.Fatalf("apply roles: %v\n%s", err, out)
	}
	connectAs := func(user, pass string) *pgxpool.Pool {
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(user, pass)
		pool, err := pgxpool.New(ctx, u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	appPool := connectAs("paysplit_app", "app-test-secret")
	workerPool := connectAs("paysplit_worker", "worker-test-secret")
	// Worker: no MFA table access at all.
	uid := p15User(t, db, "acc-restricted@example.com")
	if _, err := workerPool.Exec(ctx, `SELECT secret_cipher FROM user_mfa_factors WHERE user_id=$1`, uid); err == nil {
		t.Fatal("worker can read factor secrets")
	}
	if _, err := workerPool.Exec(ctx, `INSERT INTO preauth_challenges (user_id, purpose, challenge_hash, expires_at) VALUES ($1,'login','x',now())`, uid); err == nil {
		t.Fatal("worker can insert preauth challenges")
	}
	// App: cannot issue enrollment grants (migrator-only function).
	sum := sha256Sum("deadbeef")
	if _, err := appPool.Exec(ctx, `SELECT * FROM issue_mfa_enrollment_grant($1,$2)`, uid, sum); err == nil {
		t.Fatal("app role can issue enrollment grants")
	}
	// App: cannot write grants table directly.
	if _, err := appPool.Exec(ctx, `INSERT INTO mfa_enrollment_grants (user_id, token_hash, expires_at) VALUES ($1,'abc',now())`, uid); err == nil {
		t.Fatal("app role can insert enrollment grants directly")
	}
	// App: cannot weaken designated step-up policy (column revoke).
	if _, err := appPool.Exec(ctx, `UPDATE approval_policies SET step_up_required=false WHERE operation_type='salary.resume'`); err == nil {
		t.Fatal("app role can weaken step_up_required policy")
	}
	// Migrator CAN issue (positive control via owner connection above
	// already proven in p15IssueGrant tests; here verify app can validate).
	raw := p15IssueGrant(t, db, uid)
	cipher := p15Cipher(t)
	svc := mfa.NewService(database.WrapPool(appPool), cipher, p15Pepper)
	ok, err := svc.ValidateEnrollmentGrant(ctx, uid, raw)
	if err != nil || !ok {
		t.Fatalf("app-role grant validation ok=%v err=%v", ok, err)
	}
}

func TestPhase15AcceptanceMigrationUpgrade(t *testing.T) {
	root := t.TempDir()
	port := freeTCPPort(t)
	cfg := embeddedpostgres.DefaultConfig().
		Port(uint32(port)).Database("postgres").Username("postgres").Password("postgres").
		RuntimePath(filepath.Join(root, "runtime")).DataPath(filepath.Join(root, "data")).
		CachePath(pgCachePathForVersion(filepath.Join(root, "cache"))).Logger(nil)
	pg := embeddedpostgres.NewDatabase(cfg)
	if err := pg.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.Stop() }()
	ctx := context.Background()
	dsn := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/postgres?sslmode=disable", port)
	// Migrate only to v24.
	subset := subsetFS(t, 24)
	if err := database.Migrate(ctx, dsn, subset); err != nil {
		t.Fatalf("migrate to 24: %v", err)
	}
	pool, err := database.Open(ctx, dsn, 4, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	hasher := auth.DefaultPasswordHasher()
	pwHash, _ := hasher.Hash("upgrade-password-123")
	var uid uuid.UUID
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, first_name, last_name) VALUES ('upg-priv@example.com',$1,'Up','G') RETURNING id`, pwHash).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	var custID uuid.UUID
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, first_name, last_name) VALUES ('upg-cust@example.com','x','Cu','St') RETURNING id`).Scan(&custID); err != nil {
		t.Fatal(err)
	}
	// Privileged role assignment (granted_by = distinct bootstrap user).
	var bootID uuid.UUID
	if err := pool.Pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, first_name, last_name) VALUES ('upg-boot@example.com','x','Bo','Ot') RETURNING id`).Scan(&bootID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, reason) SELECT $1, id, $2, 'upgrade fixture' FROM roles WHERE name='security_admin'`, uid, bootID); err != nil {
		t.Fatal(err)
	}
	// Active + revoked legacy sessions.
	sidActive := uuid.New()
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO auth_sessions (id, user_id, token_version, expires_at) VALUES ($1,$2,1,now()+interval '1 hour')`, sidActive, uid); err != nil {
		t.Fatal(err)
	}
	sidRevoked := uuid.New()
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO auth_sessions (id, user_id, token_version, expires_at, revoked_at) VALUES ($1,$2,1,now()+interval '1 hour',now())`, sidRevoked, uid); err != nil {
		t.Fatal(err)
	}
	// Wallet + KYC + job + intents (pending/approved/consumed).
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO wallets (user_id, type, available_balance, reserved_balance) VALUES ($1,'collection',424242,0)`, custID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO kyc_verifications (user_id, id_type, identifier_masked, status) VALUES ($1,'nin','***1234','pending')`, custID); err != nil {
		t.Fatalf("kyc seed: %v", err)
	}
	if _, err := pool.Pool.Exec(ctx, `INSERT INTO jobs (type, payload, status) VALUES ('test_job','{}','queued')`); err != nil {
		t.Fatal(err)
	}
	for i, state := range []string{"PENDING", "APPROVED", "EXECUTED"} {
		hx := sha256Sum(fmt.Sprintf("upg-intent-%d", i))
		if _, err := pool.Pool.Exec(ctx, `INSERT INTO approval_intents (operation_type, policy_version, maker_id, target_type, target_id, intent_hash, idempotency_key, state, expires_at)
			VALUES ('salary.resume',1,$1,'provider','global',$2,$3,$4, now()+interval '1 hour')`,
			uid, hx, fmt.Sprintf("upg-%d", i), state); err != nil {
			t.Fatalf("intent seed %s: %v", state, err)
		}
	}
	// Upgrade to latest (00026). Run twice (interrupted/idempotent re-run).
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	if err := database.Migrate(ctx, dsn, migrations.FS); err != nil {
		t.Fatalf("re-migrate idempotent: %v", err)
	}
	if v, err := database.MigrationVersion(ctx, dsn, migrations.FS); err != nil || v != 31 {
		t.Fatalf("version=%d err=%v want 31", v, err)
	}
	// Legacy sessions remain AAL1; data preserved.
	var aal int
	if err := pool.Pool.QueryRow(ctx, `SELECT aal FROM auth_sessions WHERE id=$1`, sidActive).Scan(&aal); err != nil {
		t.Fatal(err)
	}
	if aal != 1 {
		t.Fatalf("legacy session aal=%d want 1 (no silent elevation)", aal)
	}
	var bal int64
	if err := pool.Pool.QueryRow(ctx, `SELECT available_balance FROM wallets WHERE user_id=$1 AND type='collection'`, custID).Scan(&bal); err != nil || bal != 424242 {
		t.Fatalf("wallet bal=%d err=%v", bal, err)
	}
	var intentStates int
	_ = pool.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM approval_intents WHERE maker_id=$1`, uid).Scan(&intentStates)
	if intentStates != 3 {
		t.Fatalf("intents preserved=%d want 3", intentStates)
	}
	var seededTrue int
	_ = pool.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM approval_policies WHERE step_up_required`).Scan(&seededTrue)
	if seededTrue != 10 {
		t.Fatalf("policies with step_up_required=%d want 10 seeded (9 Phase 14 + risk.policy.activate)", seededTrue)
	}
	// Controlled privileged enrollment on upgraded DB (no admin lockout):
	// login → login_enroll → grant → enroll+activate → AAL2 session works.
	pool.Close()
	ps := newFakePaystack(t)
	bt := newFakeBytid(t)
	mn := newFakeMonnify(t)
	ucfg := testConfig(dsn, ps.server.URL, bt.server.URL, mn.server.URL)
	ucfg.MFARequiredForPrivileged = true
	ucfg.WebAuthnRPID = "localhost"
	ucfg.WebAuthnRPOrigins = []string{"http://localhost"}
	// testConfig AutoMigrate=false; DB already migrated.
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	upgApp, err := app.New(actx, ucfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer upgApp.Close()
	srv := httptest.NewServer(upgApp.Router)
	defer srv.Close()
	do := func(method, path, token string, body any) (int, map[string]any) {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(ctx, method, srv.URL+path, rdr)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	st, resp := do("POST", "/v1/auth/login", "", map[string]any{"email": "upg-priv@example.com", "password": "upgrade-password-123"})
	if st != http.StatusOK {
		t.Fatalf("upgraded login status=%d resp=%v", st, resp)
	}
	pre := resp["data"].(map[string]any)["challenge"].(string)
	grantPool, err := database.Open(ctx, dsn, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	grant := p15IssueGrant(t, grantPool, uid)
	grantPool.Close()
	st, resp = do("POST", "/v1/auth/mfa/login/enroll-totp", "", map[string]any{"challenge": pre, "label": "Upg", "enrollment_grant": grant})
	if st != http.StatusCreated {
		t.Fatalf("upgraded enroll status=%d resp=%v", st, resp)
	}
	fidStr := resp["data"].(map[string]any)["factor_id"].(string)
	fid, _ := uuid.Parse(fidStr)
	cipher, _ := dataprotection.ParseKeys(ucfg.DataEncryptionKeys, ucfg.DataEncryptionCurrentKID)
	secret := p15Secret(t, upgApp.DB, cipher, uid, fid)
	st, resp = do("POST", "/v1/auth/mfa/login/enroll-totp/verify", "", map[string]any{"challenge": pre, "factor_id": fidStr, "code": p15Code(t, secret, time.Now()), "enrollment_grant": grant})
	if st != http.StatusOK {
		t.Fatalf("upgraded activate status=%d resp=%v", st, resp)
	}
	token := resp["data"].(map[string]any)["access_token"].(string)
	st, _ = do("GET", "/v1/admin/health", token, nil)
	if st != http.StatusOK {
		t.Fatalf("upgraded privileged health status=%d", st)
	}
	_ = strings.TrimSpace
}

func subsetFS(t *testing.T, maxVersion int) fstest.MapFS {
	t.Helper()
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	subset := fstest.MapFS{}
	for _, e := range entries {
		if e.IsDir() || migrationVersionAbove(e.Name(), maxVersion) {
			continue
		}
		data, err := fs.ReadFile(migrations.FS, e.Name())
		if err != nil {
			t.Fatal(err)
		}
		subset[e.Name()] = &fstest.MapFile{Data: data}
	}
	return subset
}
