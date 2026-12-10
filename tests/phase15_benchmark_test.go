package tests

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/approvals"
	"github.com/Podugboch/PaySplit/internal/dataprotection"
	"github.com/Podugboch/PaySplit/internal/mfa"
	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"
)

// Retained Phase 15 benchmark (reproducible):
//
//	go test ./tests/ -run TestPhase15Benchmark -v -count=1
//
// Measures server-side TOTP verify, challenge issue, and assurance
// reads on the embedded PostgreSQL (10-connection pool in harness
// config). Human interaction time is excluded by construction.
// Synthetic benchmark only — NOT production capacity evidence.

func TestPhase15Benchmark(t *testing.T) {
	h := newHarness(t)
	cipher, _ := dataprotection.ParseKeys(h.cfg.DataEncryptionKeys, h.cfg.DataEncryptionCurrentKID)
	svc := mfa.NewService(h.db, cipher, h.cfg.RefreshPepper)
	ctx := context.Background()
	uid := uuid.New()
	if _, err := h.db.Pool.Exec(ctx, `INSERT INTO users (id, email, password_hash) VALUES ($1,'bench15@example.com','x')`, uid); err != nil {
		t.Fatal(err)
	}
	fid, _, err := svc.BeginTOTPEnrollment(ctx, uid, "bench")
	if err != nil {
		t.Fatal(err)
	}
	secret := p15Secret(t, h.db, cipher, uid, fid)
	base := time.Now().UTC().Truncate(30 * time.Second)
	if _, err := svc.ActivateTOTPEnrollment(ctx, uid, fid, p15Code(t, secret, base), base); err != nil {
		t.Fatal(err)
	}
	sid := p15Session(t, h.db, uid)
	var tv int64
	_ = h.db.Pool.QueryRow(ctx, `SELECT token_version FROM users WHERE id=$1`, uid).Scan(&tv)

	measure := func(label string, n int, fn func(i int) error) {
		var lat []time.Duration
		var errs int
		var mu sync.Mutex
		start := time.Now()
		var wg sync.WaitGroup
		for w := 0; w < 10; w++ {
			wg.Add(1)
			go func(baseIdx int) {
				defer wg.Done()
				for i := 0; i < n/10; i++ {
					s := time.Now()
					err := fn(baseIdx*(n/10) + i)
					mu.Lock()
					lat = append(lat, time.Since(s))
					if err != nil {
						errs++
					}
					mu.Unlock()
				}
			}(w)
		}
		wg.Wait()
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		el := time.Since(start)
		pct := func(p float64) time.Duration {
			if len(lat) == 0 {
				return 0
			}
			return lat[int(p*float64(len(lat)-1))]
		}
		fmt.Printf("BENCH15 %s n=%d errs=%d elapsed=%v rps=%.1f p50=%v p95=%v p99=%v\n",
			label, len(lat), errs, el.Round(time.Millisecond), float64(len(lat))/el.Seconds(),
			pct(.5).Round(time.Microsecond), pct(.95).Round(time.Microsecond), pct(.99).Round(time.Microsecond))
	}
	// Sequential distinct-step TOTP verify (replay-safe).
	{
		var lat []time.Duration
		start := time.Now()
		errs := 0
		for i := 0; i < 200; i++ {
			at := base.Add(time.Duration(i+1) * 30 * time.Second)
			s := time.Now()
			if err := svc.VerifyTOTP(ctx, uid, fid, mustCode(t, secret, at), at); err != nil {
				errs++
			}
			lat = append(lat, time.Since(s))
		}
		sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
		el := time.Since(start)
		fmt.Printf("BENCH15 totp_verify_seq n=200 errs=%d elapsed=%v rps=%.1f p50=%v p95=%v p99=%v\n",
			errs, el.Round(time.Millisecond), 200/el.Seconds(),
			lat[100].Round(time.Microsecond), lat[190].Round(time.Microsecond), lat[198].Round(time.Microsecond))
	}
	measure("challenge_issue", 200, func(i int) error {
		_, err := svc.IssueChallenge(ctx, mfa.Binding{UserID: uid, SessionID: sid, TokenVersion: tv,
			OperationDigest: mfa.OperationDigest(fmt.Sprintf("bench:%d", i))})
		return err
	})
	measure("assurance_read", 200, func(i int) error {
		_, err := svc.AssuranceFresh(ctx, sid, 15*time.Minute, false)
		return err
	})
	measure("challenge_complete_tamper", 100, func(i int) error {
		raw, err := svc.IssueChallenge(ctx, mfa.Binding{UserID: uid, SessionID: sid, TokenVersion: tv,
			OperationDigest: mfa.OperationDigest(fmt.Sprintf("benchc:%d", i))})
		if err != nil {
			return err
		}
		// Wrong digest: exercises the completion rejection path.
		return svc.CompleteChallenge(ctx, mfa.CompleteRequest{
			UserID: uid, SessionID: sid, TokenVersion: tv, Raw: raw,
			OperationDigest: "wrong", FactorID: fid, Code: "000000", Now: time.Now(),
		})
	})

	// WebAuthn assertion verification (virtual authenticator, sequential
	// distinct counters): full Begin+Finish ceremony per iteration.
	{
		waSvc, werr := mfa.NewWebAuthnService(svc, "localhost", "PaySplit Test", []string{"http://localhost"})
		if werr != nil {
			t.Fatal(werr)
		}
		waUID := uuid.New()
		if _, err := h.db.Pool.Exec(ctx, `INSERT INTO users (id, email, password_hash) VALUES ($1,'bench15wa@example.com','x')`, waUID); err != nil {
			t.Fatal(err)
		}
		va := newVirtualAuth("http://localhost", "localhost")
		if err := waSvc.StoreCredential(ctx, waUID, "bench", webauthn.Credential{ID: va.credID, PublicKey: cosePubKey(va.priv)}); err != nil {
			t.Fatal(err)
		}
		var lat []time.Duration
		start := time.Now()
		errs := 0
		for i := 0; i < 100; i++ {
			s := time.Now()
			opts, ceremony, berr := waSvc.BeginLogin(ctx, waUID, nil, "auth", "", "")
			if berr != nil {
				errs++
				lat = append(lat, time.Since(s))
				continue
			}
			var parsed struct {
				PublicKey struct {
					Challenge string `json:"challenge"`
				} `json:"publicKey"`
			}
			_ = json.Unmarshal(opts, &parsed)
			va.signCount = uint32(i + 1)
			body, _ := json.Marshal(va.assertionResponse(parsed.PublicKey.Challenge, "http://localhost"))
			req := httptest.NewRequest("POST", "/wa", bytes.NewReader(body))
			if _, _, _, ferr := waSvc.FinishLogin(ctx, ceremony, req); ferr != nil {
				errs++
			}
			lat = append(lat, time.Since(s))
		}
		sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
		el := time.Since(start)
		fmt.Printf("BENCH15 webauthn_verify_seq n=100 errs=%d elapsed=%v rps=%.1f p50=%v p95=%v p99=%v\n",
			errs, el.Round(time.Millisecond), 100/el.Seconds(),
			lat[50].Round(time.Microsecond), lat[95].Round(time.Microsecond), lat[99].Round(time.Microsecond))
	}
	// Evidence complete+consume (sequential distinct steps, own user).
	{
		evUID := uuid.New()
		if _, err := h.db.Pool.Exec(ctx, `INSERT INTO users (id, email, password_hash) VALUES ($1,'bench15ev@example.com','x')`, evUID); err != nil {
			t.Fatal(err)
		}
		evFID, _, _ := svc.BeginTOTPEnrollment(ctx, evUID, "bench")
		evSecret := p15Secret(t, h.db, cipher, evUID, evFID)
		if _, err := svc.ActivateTOTPEnrollment(ctx, evUID, evFID, p15Code(t, evSecret, base), base); err != nil {
			t.Fatal(err)
		}
		evSID := p15Session(t, h.db, evUID)
		var lat []time.Duration
		start := time.Now()
		errs := 0
		for i := 0; i < 100; i++ {
			s := time.Now()
			digest := mfa.OperationDigest(fmt.Sprintf("bench-ev:%d", i))
			raw, berr := svc.IssueChallenge(ctx, mfa.Binding{UserID: evUID, SessionID: evSID, TokenVersion: tv, OperationDigest: digest, IntentHash: digest})
			at := base.Add(time.Duration(i+1) * 30 * time.Second)
			if berr == nil {
				berr = svc.CompleteChallenge(ctx, mfa.CompleteRequest{
					UserID: evUID, SessionID: evSID, TokenVersion: tv, Raw: raw,
					OperationDigest: digest, IntentHash: digest, FactorID: evFID,
					Code: mustCode(t, evSecret, at), Now: at,
				})
			}
			if berr == nil {
				berr = h.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
					return svc.ConsumeEvidenceInTx(ctx, tx, mfa.EvidenceRequest{
						UserID: evUID, SessionID: evSID, TokenVersion: tv,
						OperationDigest: digest, IntentHash: digest, RequiredAAL: 2, PolicyVersion: 1,
					})
				})
			}
			if berr != nil {
				errs++
			}
			lat = append(lat, time.Since(s))
		}
		sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
		el := time.Since(start)
		fmt.Printf("BENCH15 evidence_complete_consume_seq n=100 errs=%d elapsed=%v rps=%.1f p50=%v p95=%v p99=%v\n",
			errs, el.Round(time.Millisecond), 100/el.Seconds(),
			lat[50].Round(time.Microsecond), lat[95].Round(time.Microsecond), lat[99].Round(time.Microsecond))
	}
	// Privileged approval create+decide+claim WITH MFA (sequential, n=30).
	{
		apprSvc := approvals.NewService(h.db)
		apprSvc.SetStepUp(svc)
		apprSvc.SetStepUpRequiredDefault(true)
		mkBenchUser := func(email string) (uuid.UUID, string, uuid.UUID, uuid.UUID) {
			u := uuid.New()
			if _, err := h.db.Pool.Exec(ctx, `INSERT INTO users (id, email, password_hash) VALUES ($1,$2,'x')`, u, email); err != nil {
				t.Fatal(err)
			}
			if _, err := h.db.Pool.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, reason) SELECT $1, id, $2, 'bench' FROM roles WHERE name='security_admin'`, u, uid); err != nil {
				t.Fatal(err)
			}
			f, _, _ := svc.BeginTOTPEnrollment(ctx, u, "bench")
			sec := p15Secret(t, h.db, cipher, u, f)
			if _, err := svc.ActivateTOTPEnrollment(ctx, u, f, p15Code(t, sec, base), base); err != nil {
				t.Fatal(err)
			}
			return u, sec, p15Session(t, h.db, u), f
		}
		mMaker, mSecret, mSID, mFID := mkBenchUser("bench15maker@example.com")
		cChecker, cSecret, cSID, cFID := mkBenchUser("bench15checker@example.com")
		completeBench := func(userID, sid uuid.UUID, secret string, fid uuid.UUID, digest, intentHash string, intentID *uuid.UUID, at time.Time) error {
			raw, err := svc.IssueChallenge(ctx, mfa.Binding{UserID: userID, SessionID: sid, TokenVersion: tv, OperationType: "routing.verify", OperationDigest: digest, IntentHash: intentHash, IntentID: intentID})
			if err != nil {
				return err
			}
			return svc.CompleteChallenge(ctx, mfa.CompleteRequest{
				UserID: userID, SessionID: sid, TokenVersion: tv, Raw: raw,
				OperationDigest: digest, IntentHash: intentHash, FactorID: fid,
				Code: mustCode(t, secret, at), Now: at,
			})
		}
		var lat []time.Duration
		start := time.Now()
		errs := 0
		for i := 0; i < 30; i++ {
			s := time.Now()
			paramsJSON, _ := json.Marshal(map[string]any{"provider": "monnify", "seq": i})
			digest := approvals.CanonicalHash("routing.verify", 1, mMaker, "provider", "monnify", "", nil, paramsJSON)
			stepAt := func(k int) time.Time { return base.Add(time.Duration(1+i*4+k) * 30 * time.Second) }
			err := completeBench(mMaker, mSID, mSecret, mFID, digest, digest, nil, stepAt(0))
			var it *approvals.Intent
			if err == nil {
				it, err = apprSvc.CreateIntent(ctx, mMaker, approvals.CreateInput{
					OperationType: "routing.verify", TargetType: "provider", TargetID: "monnify",
					Params: map[string]any{"provider": "monnify", "seq": i}, Reason: "bench mfa",
					IdempotencyKey: fmt.Sprintf("bench-apr-%d", i), SessionID: &mSID,
				})
			}
			if err == nil {
				err = completeBench(cChecker, cSID, cSecret, cFID, it.IntentHash, it.IntentHash, &it.ID, stepAt(1))
			}
			if err == nil {
				err = apprSvc.Decide(ctx, cChecker, it.ID, true, "ok", &cSID, "", "127.0.0.1")
			}
			if err == nil {
				err = completeBench(cChecker, cSID, cSecret, cFID, approvals.ExecutionDigest("routing.verify", it.ID, it.IntentHash), it.IntentHash, &it.ID, stepAt(2))
			}
			if err == nil {
				_, err = apprSvc.ClaimExecutionAs(ctx, cChecker, &cSID, it.ID)
			}
			if err != nil {
				if errs == 0 {
					fmt.Printf("BENCH15 approval first error i=%d err=%v\n", i, err)
				}
				errs++
			}
			lat = append(lat, time.Since(s))
		}
		sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
		el := time.Since(start)
		fmt.Printf("BENCH15 approval_create_decide_claim_mfa_seq n=30 errs=%d elapsed=%v rps=%.1f p50=%v p95=%v p99=%v\n",
			errs, el.Round(time.Millisecond), 30/el.Seconds(),
			lat[15].Round(time.Microsecond), lat[28].Round(time.Microsecond), lat[29].Round(time.Microsecond))
	}
	_ = totp.GenerateCode
}

func mustCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func cosePubKey(priv *ecdsa.PrivateKey) []byte {
	pad := func(b []byte) []byte {
		for len(b) < 32 {
			b = append([]byte{0}, b...)
		}
		return b
	}
	out, _ := cbor.Marshal(map[int64]any{1: int64(2), 3: int64(-7), -1: int64(1), -2: pad(priv.PublicKey.X.Bytes()), -3: pad(priv.PublicKey.Y.Bytes())})
	return out
}
