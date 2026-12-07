package salaryid_test

// B17 regression tests: transactional cross-version uniqueness of active
// payroll sources. Creation must reject a second ACTIVE source for the
// same (user, provider, sender account) across current, previous, and
// legacy-bare HMAC fingerprint forms — including under concurrency and
// key rotation — while never touching other users or historical rows.

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	b17KeyV1 = "b17-test-key-v1-0123456789abcdef0123"
	b17KeyV2 = "b17-test-key-v2-fedcba9876543210fedc"
	b17Bank  = "058"
	b17Acct  = "0123456789"
)

func b17Svc(e *env, version, key, previous string) *salaryid.Service {
	return salaryid.NewService(e.db, salaryid.ParseSenderKeys(version, key, previous))
}

func b17CreateWith(t *testing.T, e *env, svc *salaryid.Service, keys salaryid.SenderKeys, userID uuid.UUID) error {
	t.Helper()
	src := &salaryid.PayrollSource{UserID: userID, Provider: "paystack",
		Fingerprint:  keys.FingerprintCurrent("paystack", b17Bank, b17Acct),
		Fingerprints: keys.AllFingerprints("paystack", b17Bank, b17Acct),
		SenderBank:   b17Bank, DisplayName: "Employer"}
	return e.db.WithTx(e.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return svc.CreatePayrollSource(e.ctx, tx, src)
	})
}

func b17ActiveCount(t *testing.T, e *env, userID uuid.UUID) int {
	t.Helper()
	var n int
	if err := e.db.Pool.QueryRow(e.ctx,
		`SELECT COUNT(*) FROM payroll_sources WHERE user_id=$1 AND is_active`, userID).Scan(&n); err != nil {
		t.Fatalf("count active: %v", err)
	}
	return n
}

func TestB17PayrollSourceUniqueness(t *testing.T) {
	// Shared embedded PostgreSQL: initialise here if
	// TestSalaryIdPrimitives has not run yet (order-independent), and
	// stop only a database we started ourselves.
	if sharedDB == nil {
		_, db, stop, err := testsupport.StartPostgresProcess()
		if err != nil {
			t.Fatalf("start postgres: %v", err)
		}
		sharedDB = db
		sharedSvc = salaryid.NewService(db, salaryid.ParseSenderKeys("v1", "test-salary-sender-hmac-key-0123456789ab", ""))
		t.Cleanup(func() { stop(); db.Close() })
	}
	keysV1 := salaryid.ParseSenderKeys("v1", b17KeyV1, "")
	keysRotated := salaryid.ParseSenderKeys("v2", b17KeyV2, "v1:"+b17KeyV1)

	t.Run("concurrent_creation_exactly_one_active", func(t *testing.T) {
		e := newEnv(t)
		userID := e.seedUser(t, "b17-conc@example.com")
		svc := b17Svc(e, "v1", b17KeyV1, "")
		const n = 8
		var wg sync.WaitGroup
		errs := make([]error, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				errs[i] = b17CreateWith(t, e, svc, keysV1, userID)
			}(i)
		}
		wg.Wait()
		ok, conflicts := 0, 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, salaryid.ErrConflict):
				conflicts++
			default:
				t.Fatalf("unexpected error: %v", err)
			}
		}
		if ok != 1 || conflicts != n-1 {
			t.Fatalf("ok=%d conflicts=%d, want 1/%d", ok, conflicts, n-1)
		}
		if got := b17ActiveCount(t, e, userID); got != 1 {
			t.Fatalf("active sources=%d, want 1", got)
		}
	})

	t.Run("rotation_duplicate_rejected", func(t *testing.T) {
		e := newEnv(t)
		userID := e.seedUser(t, "b17-rot@example.com")
		svcV1 := b17Svc(e, "v1", b17KeyV1, "")
		if err := b17CreateWith(t, e, svcV1, keysV1, userID); err != nil {
			t.Fatalf("v1 create: %v", err)
		}
		svcRotated := b17Svc(e, "v2", b17KeyV2, "v1:"+b17KeyV1)
		err := b17CreateWith(t, e, svcRotated, keysRotated, userID)
		if !errors.Is(err, salaryid.ErrConflict) {
			t.Fatalf("rotated duplicate err=%v, want ErrConflict", err)
		}
		if got := b17ActiveCount(t, e, userID); got != 1 {
			t.Fatalf("active sources=%d, want 1", got)
		}
		// A different sender account still succeeds after rotation.
		src := &salaryid.PayrollSource{UserID: userID, Provider: "paystack",
			Fingerprint:  keysRotated.FingerprintCurrent("paystack", b17Bank, "9876543210"),
			Fingerprints: keysRotated.AllFingerprints("paystack", b17Bank, "9876543210"),
			SenderBank:   b17Bank, DisplayName: "Other"}
		if err := e.db.WithTx(e.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return svcRotated.CreatePayrollSource(e.ctx, tx, src)
		}); err != nil {
			t.Fatalf("different account after rotation: %v", err)
		}
	})

	t.Run("legacy_bare_duplicate_rejected", func(t *testing.T) {
		e := newEnv(t)
		userID := e.seedUser(t, "b17-legacy@example.com")
		bare := salaryid.FingerprintSenderAccount(b17KeyV1, "paystack", b17Bank, b17Acct)
		if bare == "" {
			t.Fatal("legacy fingerprint empty")
		}
		// Simulate a pre-versioning row as backfilled by migration 00016.
		if _, err := e.db.Pool.Exec(e.ctx, `INSERT INTO payroll_sources
			(user_id, provider, sender_fingerprint, sender_fingerprints, sender_bank, display_name, is_active)
			VALUES ($1,'paystack',$2,ARRAY[$2],$3,'Legacy',true)`, userID, bare, b17Bank); err != nil {
			t.Fatalf("seed legacy: %v", err)
		}
		svcRotated := b17Svc(e, "v2", b17KeyV2, "v1:"+b17KeyV1)
		err := b17CreateWith(t, e, svcRotated, keysRotated, userID)
		if !errors.Is(err, salaryid.ErrConflict) {
			t.Fatalf("legacy duplicate err=%v, want ErrConflict", err)
		}
		if got := b17ActiveCount(t, e, userID); got != 1 {
			t.Fatalf("active sources=%d, want 1 (legacy row preserved)", got)
		}
	})

	t.Run("ownership_isolation", func(t *testing.T) {
		e := newEnv(t)
		u1 := e.seedUser(t, "b17-own1@example.com")
		u2 := e.seedUser(t, "b17-own2@example.com")
		svc := b17Svc(e, "v1", b17KeyV1, "")
		if err := b17CreateWith(t, e, svc, keysV1, u1); err != nil {
			t.Fatalf("user1 create: %v", err)
		}
		if err := b17CreateWith(t, e, svc, keysV1, u2); err != nil {
			t.Fatalf("user2 same account must be allowed: %v", err)
		}
		if b17ActiveCount(t, e, u1) != 1 || b17ActiveCount(t, e, u2) != 1 {
			t.Fatal("each user must hold exactly one active source")
		}
	})

	t.Run("rollback_leaves_no_row", func(t *testing.T) {
		e := newEnv(t)
		userID := e.seedUser(t, "b17-rb@example.com")
		svc := b17Svc(e, "v1", b17KeyV1, "")
		boom := errors.New("forced rollback")
		src := &salaryid.PayrollSource{UserID: userID, Provider: "paystack",
			Fingerprint:  keysV1.FingerprintCurrent("paystack", b17Bank, b17Acct),
			Fingerprints: keysV1.AllFingerprints("paystack", b17Bank, b17Acct),
			SenderBank:   b17Bank, DisplayName: "Employer"}
		err := e.db.WithTx(e.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := svc.CreatePayrollSource(e.ctx, tx, src); err != nil {
				return err
			}
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatalf("tx err=%v, want forced rollback", err)
		}
		if got := b17ActiveCount(t, e, userID); got != 0 {
			t.Fatalf("active sources after rollback=%d, want 0", got)
		}
		// Lock released and retry succeeds.
		if err := b17CreateWith(t, e, svc, keysV1, userID); err != nil {
			t.Fatalf("create after rollback: %v", err)
		}
	})

	t.Run("reactivation_conflict", func(t *testing.T) {
		e := newEnv(t)
		userID := e.seedUser(t, "b17-react@example.com")
		svcV1 := b17Svc(e, "v1", b17KeyV1, "")
		srcA := &salaryid.PayrollSource{UserID: userID, Provider: "paystack",
			Fingerprint:  keysV1.FingerprintCurrent("paystack", b17Bank, b17Acct),
			Fingerprints: keysV1.AllFingerprints("paystack", b17Bank, b17Acct),
			SenderBank:   b17Bank, DisplayName: "A"}
		if err := e.db.WithTx(e.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return svcV1.CreatePayrollSource(e.ctx, tx, srcA)
		}); err != nil {
			t.Fatalf("create A: %v", err)
		}
		// Deactivate A, then create the rotated successor (allowed while A inactive).
		if err := e.db.WithTx(e.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return svcV1.DeactivatePayrollSource(e.ctx, tx, userID, srcA.ID)
		}); err != nil {
			t.Fatalf("deactivate A: %v", err)
		}
		svcRotated := b17Svc(e, "v2", b17KeyV2, "v1:"+b17KeyV1)
		if err := b17CreateWith(t, e, svcRotated, keysRotated, userID); err != nil {
			t.Fatalf("create rotated B while A inactive: %v", err)
		}
		// Reactivating A would duplicate B: must conflict, A stays inactive.
		tru := true
		err := e.db.WithTx(e.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, uerr := svcRotated.UpdatePayrollSource(e.ctx, tx, userID, srcA.ID,
				salaryid.UpdatePayrollSourceInput{IsActive: &tru})
			return uerr
		})
		if !errors.Is(err, salaryid.ErrConflict) {
			t.Fatalf("reactivate A err=%v, want ErrConflict", err)
		}
		got, gerr := svcV1.GetPayrollSource(e.ctx, e.db.Pool, userID, srcA.ID)
		if gerr != nil || got.IsActive {
			t.Fatalf("A must remain inactive (got=%+v err=%v)", got, gerr)
		}
		if n := b17ActiveCount(t, e, userID); n != 1 {
			t.Fatalf("active=%d, want 1", n)
		}
	})

	t.Run("detect_duplicates_readonly", func(t *testing.T) {
		e := newEnv(t)
		userID := e.seedUser(t, "b17-detect@example.com")
		forms1 := keysV1.AllFingerprints("paystack", b17Bank, b17Acct)
		forms2 := keysRotated.AllFingerprints("paystack", b17Bank, b17Acct)
		// Bypass the service (SQL) to simulate pre-enforcement duplicates:
		// two active rows whose form sets overlap on the v1 forms.
		var id1, id2 uuid.UUID
		if err := e.db.Pool.QueryRow(e.ctx, `INSERT INTO payroll_sources
			(user_id, provider, sender_fingerprint, sender_fingerprints, sender_bank, display_name, is_active)
			VALUES ($1,'paystack',$2,$3,$4,'Old',true) RETURNING id`,
			userID, forms1[0], forms1, b17Bank).Scan(&id1); err != nil {
			t.Fatalf("seed dup1: %v", err)
		}
		if err := e.db.Pool.QueryRow(e.ctx, `INSERT INTO payroll_sources
			(user_id, provider, sender_fingerprint, sender_fingerprints, sender_bank, display_name, is_active)
			VALUES ($1,'paystack',$2,$3,$4,'New',true) RETURNING id`,
			userID, forms2[0], forms2, b17Bank).Scan(&id2); err != nil {
			t.Fatalf("seed dup2: %v", err)
		}
		groups, err := e.svc.DetectDuplicatePayrollSources(e.ctx, e.db.Pool)
		if err != nil {
			t.Fatalf("detect: %v", err)
		}
		if len(groups) != 1 {
			t.Fatalf("groups=%d, want 1 (%+v)", len(groups), groups)
		}
		g := groups[0]
		if g.UserID != userID || g.Provider != "paystack" || len(g.SourceIDs) != 2 {
			t.Fatalf("unexpected group: %+v", g)
		}
		if g.RecommendedID != id2 || g.OldestID != id1 {
			t.Fatalf("recommendation wrong: %+v (want keep %s)", g, id2)
		}
		// Read-only: both rows still active and unchanged.
		if n := b17ActiveCount(t, e, userID); n != 2 {
			t.Fatalf("detection mutated state: active=%d, want 2", n)
		}
	})

	t.Run("confirm_salary_source_creation_conflict", func(t *testing.T) {
		e := newEnv(t)
		userID := e.seedUser(t, "b17-confirm@example.com")
		if _, err := e.db.Pool.Exec(e.ctx, `UPDATE users SET kyc_tier=2 WHERE id=$1`, userID); err != nil {
			t.Fatalf("tier: %v", err)
		}
		svcV1 := b17Svc(e, "v1", b17KeyV1, "")
		if err := b17CreateWith(t, e, svcV1, keysV1, userID); err != nil {
			t.Fatalf("seed source: %v", err)
		}
		dep := e.seedDeposit(t, userID, 10_000_000, "b17-dep-1")
		svcRotated := b17Svc(e, "v2", b17KeyV2, "v1:"+b17KeyV1)
		ctx := context.Background()
		err := e.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, _, err := svcRotated.RecordUnconfirmedCredit(ctx, tx, userID, dep, 10_000_000, "credit:b17-dep-1"); err != nil {
				return err
			}
			return svcRotated.RecordEvidenceSnapshot(ctx, tx, userID, dep, salaryid.EvidenceSnapshot{
				Provider: "paystack", SenderBank: b17Bank, SenderAccountNumber: b17Acct, SenderName: "Employer",
			}, "test")
		})
		if err != nil {
			t.Fatalf("seed evidence: %v", err)
		}
		err = e.db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return svcRotated.ConfirmSalary(ctx, tx, userID, dep, salaryid.ConfirmOptions{
				CreatePayrollSource: true, DisplayName: "Employer"})
		})
		if !errors.Is(err, salaryid.ErrConflict) {
			t.Fatalf("confirm-create duplicate err=%v, want ErrConflict", err)
		}
		if n := b17ActiveCount(t, e, userID); n != 1 {
			t.Fatalf("active=%d, want 1 (original preserved)", n)
		}
	})
}
