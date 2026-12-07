package tests

import (
	"context"
	"testing"

	"github.com/Podugboch/PaySplit/internal/testsupport"
)

// TestEmbeddedPostgres is a smoke test proving the integration harness can boot
// PostgreSQL and apply every migration.
func TestEmbeddedPostgres(t *testing.T) {
	_, db := testsupport.StartPostgres(t)
	var n int
	if err := db.Pool.QueryRow(context.Background(), `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		t.Fatalf("query users: %v", err)
	}
	if n != 0 {
		t.Fatalf("expected empty users table, got %d", n)
	}
}
