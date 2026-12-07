package salaryid_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/salaryid"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type env struct {
	db  *database.DB
	svc *salaryid.Service
	ctx context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	// One embedded PostgreSQL per test file run is created by the caller
	// through sharedEnv (see TestSalaryIdPrimitives).
	return sharedEnv(t)
}

var (
	sharedDB  *database.DB
	sharedSvc *salaryid.Service
)

func sharedEnv(t *testing.T) *env {
	t.Helper()
	testsupport.ResetDB(t, sharedDB)
	return &env{db: sharedDB, svc: sharedSvc, ctx: context.Background()}
}

func (e *env) seedUser(t *testing.T, email string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := e.db.Pool.QueryRow(e.ctx,
		`INSERT INTO users (email, password_hash, first_name, last_name) VALUES ($1,'x','A','B') RETURNING id`,
		email).Scan(&id)
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	return id
}

func (e *env) seedDeposit(t *testing.T, userID uuid.UUID, amount int64, ref string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := e.db.Pool.QueryRow(e.ctx, `INSERT INTO salary_deposits
		(user_id, amount_kobo, provider, provider_reference, status)
		VALUES ($1,$2,'paystack',$3,'processed') RETURNING id`,
		userID, amount, ref).Scan(&id)
	if err != nil {
		t.Fatalf("seed deposit: %v", err)
	}
	return id
}

func (e *env) balances(t *testing.T, userID uuid.UUID) *salaryid.Balances {
	t.Helper()
	b, err := e.svc.GetBalances(e.ctx, e.db.Pool, userID)
	if err != nil {
		t.Fatalf("balances: %v", err)
	}
	return b
}

func (e *env) reconcile(t *testing.T, userID uuid.UUID) *salaryid.Report {
	t.Helper()
	r, err := e.svc.ReconcileProvenance(e.ctx, e.db.Pool, userID)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !r.Balanced {
		t.Fatalf("provenance unbalanced: %+v drifts=%v", r, r.Drifts)
	}
	return r
}

func (e *env) inTx(t *testing.T, fn func(tx pgx.Tx) error) {
	t.Helper()
	if err := e.db.WithTx(e.ctx, pgx.TxOptions{}, fn); err != nil {
		t.Fatalf("tx: %v", err)
	}
}

func TestSalaryIdPrimitives(t *testing.T) {
	dsn, db, stop, err := testsupport.StartPostgresProcess()
	_ = dsn
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	defer stop()
	defer db.Close()
	sharedDB = db
	sharedSvc = salaryid.NewService(db, salaryid.ParseSenderKeys("v1", "test-salary-sender-hmac-key-0123456789ab", ""))

	t.Run("credit_allocate_consume_restore", func(t *testing.T) {
		e := newEnv(t)
		userID := e.seedUser(t, "p1@example.com")
		dep := e.seedDeposit(t, userID, 50_000_000, "dep-1")
		fp := salaryid.FingerprintSenderAccount("test-key", "paystack", "058", "0123456789")
		if fp == "" || fp == salaryid.FingerprintSenderAccount("other-key", "paystack", "058", "0123456789") {
			t.Fatal("fingerprint must depend on key")
		}
		if got := salaryid.FingerprintSenderAccount("test-key", "paystack", "058", "0123-456-789"); got != fp {
			t.Fatal("fingerprint must normalize non-digits")
		}
		var srcID uuid.UUID
		e.inTx(t, func(tx pgx.Tx) error {
			src := &salaryid.PayrollSource{UserID: userID, Provider: "paystack",
				Fingerprint: fp, SenderBank: "058", DisplayName: "Employer", NarrationPattern: "salary"}
			if err := e.svc.CreatePayrollSource(e.ctx, tx, src); err != nil {
				return err
			}
			srcID = src.ID
			entry, created, err := e.svc.RecordUnconfirmedCredit(e.ctx, tx, userID, dep, 50_000_000, "credit:dep-1")
			if err != nil || !created || entry == nil {
				return fmt.Errorf("credit: created=%v err=%v", created, err)
			}
			// Idempotent replay: no double credit.
			_, created2, err := e.svc.RecordUnconfirmedCredit(e.ctx, tx, userID, dep, 50_000_000, "credit:dep-1")
			if err != nil || created2 {
				return fmt.Errorf("credit replay: created=%v err=%v", created2, err)
			}
			return nil
		})
		if b := e.balances(t, userID); b.UnconfirmedUnconsumed != 50_000_000 || b.IdentifiedUnconsumed != 0 {
			t.Fatalf("after credit: %+v", b)
		}
		e.inTx(t, func(tx pgx.Tx) error {
			return e.svc.AllocateToIdentified(e.ctx, tx, userID, dep, &srcID, "user:test", "confirmed", "classify:dep-1")
		})
		if b := e.balances(t, userID); b.IdentifiedUnconsumed != 50_000_000 || b.UnconfirmedUnconsumed != 0 {
			t.Fatalf("after allocate: %+v", b)
		}
		e.reconcile(t, userID)

		var entryID uuid.UUID
		e.inTx(t, func(tx pgx.Tx) error {
			cons, err := e.svc.Consume(e.ctx, tx, salaryid.ConsumeInput{
				UserID: userID, AmountKobo: 15_000_000, Bucket: salaryid.BucketIdentified,
				Reference: "exec-1",
			})
			if err != nil {
				return err
			}
			if len(cons) != 1 || cons[0].AmountKobo != 15_000_000 {
				return fmt.Errorf("consumptions=%+v", cons)
			}
			entryID = cons[0].EntryID
			// Replay is idempotent.
			again, err := e.svc.Consume(e.ctx, tx, salaryid.ConsumeInput{
				UserID: userID, AmountKobo: 15_000_000, Bucket: salaryid.BucketIdentified,
				Reference: "exec-1",
			})
			if err != nil || len(again) != 1 || again[0].EntryID != entryID {
				return fmt.Errorf("consume replay: %+v err=%v", again, err)
			}
			return nil
		})
		if b := e.balances(t, userID); b.IdentifiedUnconsumed != 35_000_000 {
			t.Fatalf("after consume: %+v", b)
		}
		// Unconfirmed bucket is empty: must fail, never supplement.
		e.inTx(t, func(tx pgx.Tx) error {
			_, err := e.svc.Consume(e.ctx, tx, salaryid.ConsumeInput{
				UserID: userID, AmountKobo: 1, Bucket: salaryid.BucketUnconfirmed, Reference: "exec-bad",
			})
			if !errors.Is(err, salaryid.ErrInsufficientUnconfirmed) {
				return fmt.Errorf("want ErrInsufficientUnconfirmed, got %v", err)
			}
			return nil
		})
		// Restore original provenance, then re-consume via a new reference.
		e.inTx(t, func(tx pgx.Tx) error {
			_, created, err := e.svc.RestoreConsumption(e.ctx, tx, entryID, "restore:"+entryID.String())
			if err != nil || !created {
				return fmt.Errorf("restore: created=%v err=%v", created, err)
			}
			_, created2, err := e.svc.RestoreConsumption(e.ctx, tx, entryID, "restore:"+entryID.String())
			if err != nil || created2 {
				return fmt.Errorf("restore replay: created=%v err=%v", created2, err)
			}
			return nil
		})
		if b := e.balances(t, userID); b.IdentifiedUnconsumed != 50_000_000 {
			t.Fatalf("after restore: %+v", b)
		}
		e.reconcile(t, userID)
	})

	t.Run("concurrent_consume_cannot_overspend", func(t *testing.T) {
		e := newEnv(t)
		userID := e.seedUser(t, "p2@example.com")
		dep := e.seedDeposit(t, userID, 10_000_000, "dep-2")
		e.inTx(t, func(tx pgx.Tx) error {
			if _, _, err := e.svc.RecordUnconfirmedCredit(e.ctx, tx, userID, dep, 10_000_000, "credit:dep-2"); err != nil {
				return err
			}
			return e.svc.AllocateToIdentified(e.ctx, tx, userID, dep, nil, "user:test", "confirmed", "classify:dep-2")
		})
		var wg sync.WaitGroup
		var mu sync.Mutex
		succeeded, insufficient := 0, 0
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				err := e.db.WithTx(e.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
					_, err := e.svc.Consume(e.ctx, tx, salaryid.ConsumeInput{
						UserID: userID, AmountKobo: 1_000_000, Bucket: salaryid.BucketIdentified,
						Reference: fmt.Sprintf("race-%d", i),
					})
					return err
				})
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					succeeded++
				case errors.Is(err, salaryid.ErrInsufficientIdentified):
					insufficient++
				default:
					t.Errorf("unexpected error: %v", err)
				}
			}(i)
		}
		wg.Wait()
		if succeeded != 10 || insufficient != 10 {
			t.Fatalf("succeeded=%d insufficient=%d, want 10/10", succeeded, insufficient)
		}
		if b := e.balances(t, userID); b.IdentifiedUnconsumed != 0 {
			t.Fatalf("after race: %+v", b)
		}
		e.reconcile(t, userID)
	})

	t.Run("rollback_and_reversal_deficit", func(t *testing.T) {
		e := newEnv(t)
		userID := e.seedUser(t, "p3@example.com")
		dep := e.seedDeposit(t, userID, 50_000_000, "dep-3")
		// Rolled-back credit leaves no trace.
		_ = e.db.WithTx(e.ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, _, err := e.svc.RecordUnconfirmedCredit(e.ctx, tx, userID, dep, 50_000_000, "credit:dep-3"); err != nil {
				return err
			}
			return errors.New("boom")
		})
		if b := e.balances(t, userID); b.UnconfirmedUnconsumed != 0 {
			t.Fatalf("after rollback: %+v", b)
		}
		e.inTx(t, func(tx pgx.Tx) error {
			if _, _, err := e.svc.RecordUnconfirmedCredit(e.ctx, tx, userID, dep, 50_000_000, "credit:dep-3"); err != nil {
				return err
			}
			return e.svc.AllocateToIdentified(e.ctx, tx, userID, dep, nil, "user:test", "confirmed", "classify:dep-3")
		})
		// Consume ₦200k (20,000,000) as if distributed, then reverse full ₦500k.
		e.inTx(t, func(tx pgx.Tx) error {
			_, err := e.svc.Consume(e.ctx, tx, salaryid.ConsumeInput{
				UserID: userID, AmountKobo: 20_000_000, Bucket: salaryid.BucketIdentified, Reference: "exec-3",
			})
			return err
		})
		var deficit int64
		e.inTx(t, func(tx pgx.Tx) error {
			var err error
			deficit, err = e.svc.ReversalDebit(e.ctx, tx, userID, dep, 50_000_000, "reversal:dep-3", "system:test", "provider reversal")
			return err
		})
		if deficit != 20_000_000 {
			t.Fatalf("deficit=%d, want 20000000", deficit)
		}
		if b := e.balances(t, userID); b.IdentifiedUnconsumed != 0 || b.Deficit != 20_000_000 {
			t.Fatalf("after reversal: %+v", b)
		}
		e.reconcile(t, userID)
		// New identified credit covers the deficit first.
		dep2 := e.seedDeposit(t, userID, 30_000_000, "dep-4")
		e.inTx(t, func(tx pgx.Tx) error {
			if _, _, err := e.svc.RecordUnconfirmedCredit(e.ctx, tx, userID, dep2, 30_000_000, "credit:dep-4"); err != nil {
				return err
			}
			return e.svc.AllocateToIdentified(e.ctx, tx, userID, dep2, nil, "user:test", "confirmed", "classify:dep-4")
		})
		if b := e.balances(t, userID); b.Deficit != 0 || b.IdentifiedUnconsumed != 10_000_000 {
			t.Fatalf("after deficit cover: %+v", b)
		}
		e.reconcile(t, userID)
	})

	t.Run("ownership_and_profile_isolation", func(t *testing.T) {
		e := newEnv(t)
		owner := e.seedUser(t, "p4@example.com")
		other := e.seedUser(t, "p5@example.com")
		depA := e.seedDeposit(t, owner, 20_000_000, "dep-a")
		depB := e.seedDeposit(t, owner, 20_000_000, "dep-b")
		mkSource := func(fp string) uuid.UUID {
			var id uuid.UUID
			e.inTx(t, func(tx pgx.Tx) error {
				src := &salaryid.PayrollSource{UserID: owner, Provider: "paystack", Fingerprint: fp, DisplayName: "Emp"}
				if err := e.svc.CreatePayrollSource(e.ctx, tx, src); err != nil {
					return err
				}
				id = src.ID
				return nil
			})
			return id
		}
		srcA := mkSource("fp-a")
		srcB := mkSource("fp-b")
		for i, dep := range []uuid.UUID{depA, depB} {
			src := srcA
			if i == 1 {
				src = srcB
			}
			d := dep
			s := src
			e.inTx(t, func(tx pgx.Tx) error {
				if _, _, err := e.svc.RecordUnconfirmedCredit(e.ctx, tx, owner, d, 20_000_000, fmt.Sprintf("credit:%s", d)); err != nil {
					return err
				}
				return e.svc.AllocateToIdentified(e.ctx, tx, owner, d, &s, "user:test", "confirmed", fmt.Sprintf("classify:%s", d))
			})
		}
		// Wrong owner cannot consume.
		e.inTx(t, func(tx pgx.Tx) error {
			_, err := e.svc.Consume(e.ctx, tx, salaryid.ConsumeInput{
				UserID: other, AmountKobo: 1, Bucket: salaryid.BucketIdentified, Reference: "evil",
			})
			if err == nil {
				return fmt.Errorf("wrong-owner consume unexpectedly succeeded")
			}
			return nil
		})
		// Profile A consumption touches only A's deposit.
		e.inTx(t, func(tx pgx.Tx) error {
			cons, err := e.svc.Consume(e.ctx, tx, salaryid.ConsumeInput{
				UserID: owner, AmountKobo: 5_000_000, Bucket: salaryid.BucketIdentified,
				PayrollSourceID: &srcA, Reference: "exec-profile-a",
			})
			if err != nil {
				return err
			}
			if len(cons) != 1 || cons[0].DepositID != depA {
				return fmt.Errorf("profile consumption leaked: %+v", cons)
			}
			return nil
		})
		if b := e.balances(t, owner); b.IdentifiedUnconsumed != 35_000_000 {
			t.Fatalf("after profile consume: %+v", b)
		}
		e.reconcile(t, owner)
	})
}
