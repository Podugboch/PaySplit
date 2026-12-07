package database

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// RetryOperation retries only transient transaction conflicts
// (serialization failure/deadlock), bounded by maxAttempts.
func TestRetryOperationRetriesSerializationConflicts(t *testing.T) {
	calls := 0
	err := RetryOperation(context.Background(), 5, func() error {
		calls++
		if calls < 3 {
			return &pgconn.PgError{Code: "40001"}
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Fatalf("err=%v calls=%d, want nil/3", err, calls)
	}
	// Non-retryable errors are not retried.
	calls = 0
	err = RetryOperation(context.Background(), 5, func() error {
		calls++
		return errors.New("boom")
	})
	if err == nil || calls != 1 {
		t.Fatalf("err=%v calls=%d, want boom/1", err, calls)
	}
	// Exhaustion returns the last conflict.
	calls = 0
	err = RetryOperation(context.Background(), 3, func() error {
		calls++
		return &pgconn.PgError{Code: "40P01"}
	})
	if err == nil || calls != 3 {
		t.Fatalf("err=%v calls=%d, want deadlock/3", err, calls)
	}
	// Context cancellation stops retries.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls = 0
	_ = RetryOperation(ctx, 5, func() error {
		calls++
		return &pgconn.PgError{Code: "40001"}
	})
	if calls > 1 {
		t.Fatalf("calls=%d after cancel, want <=1", calls)
	}
	_ = time.Microsecond
}
