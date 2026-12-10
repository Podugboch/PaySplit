// Command rbac-bootstrap assigns the FIRST security_admin (and optionally
// finance_ops) to an existing user, outside HTTP, using migrator
// credentials. There is deliberately no HTTP bootstrap endpoint.
//
// Usage (operator, with migrator DATABASE_URL):
//
//	go run ./cmd/rbac-bootstrap --email ops@example.com \
//	  --roles security_admin,finance_ops --reason "initial security bootstrap"
//
// The assignment is transactional, writes a chained audit event, and is
// idempotent (re-running refreshes granted_by/reason for the same rows).
// No default credentials exist; the operator chooses the identity
// explicitly. Run migration 00019 first. This initial-bootstrap path is
// the single documented exception to the no-self-grant rule: there is
// no granter yet, so granted_by records the target itself and the audit
// event records actor_type=systembootstrap.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Podugboch/PaySplit/internal/config"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/rbac"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func main() {
	email := flag.String("email", "", "existing user email to elevate")
	rolesFlag := flag.String("roles", "security_admin", "comma-separated roles (no emergency_admin)")
	reason := flag.String("reason", "", "mandatory audit reason (>=3 chars)")
	flag.Parse()
	if *email == "" || len(strings.TrimSpace(*reason)) < 3 {
		log.Fatal("--email and --reason (>=3 chars) are required")
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL (migrator credentials) is required")
	}
	// Checkpoint condition A: this operator CLI reads DATABASE_URL
	// directly, so it must enforce the same production authenticated-TLS
	// gate as config.Load rather than bypassing it.
	if os.Getenv("APP_ENV") == "production" {
		if problems := config.ValidateDatabaseURLTLS(dsn); len(problems) > 0 {
			log.Fatalf("insecure production DATABASE_URL: %s", strings.Join(problems, "; "))
		}
	}
	roles := []string{}
	for _, r := range strings.Split(*rolesFlag, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if rbac.NonDelegableRoles[r] {
			log.Fatalf("role %q is not delegable via bootstrap", r)
		}
		roles = append(roles, r)
	}
	if len(roles) == 0 {
		log.Fatal("no roles requested")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := database.Open(ctx, dsn, 2, 1, 0)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer db.Close()

	var target uuid.UUID
	if err := db.Pool.QueryRow(ctx, `SELECT id FROM users WHERE lower(email) = lower($1)`, *email).Scan(&target); err != nil {
		log.Fatalf("target user not found: %v", err)
	}
	for _, roleName := range roles {
		err := db.WithTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var roleID uuid.UUID
			if err := tx.QueryRow(ctx, `SELECT id FROM roles WHERE name = $1`, roleName).Scan(&roleID); err != nil {
				return fmt.Errorf("role %q: %w", roleName, err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, reason)
				VALUES ($1,$2,$1,$3)
				ON CONFLICT (user_id, role_id) DO UPDATE
				  SET granted_by = EXCLUDED.granted_by, reason = EXCLUDED.reason, expires_at = NULL`,
				target, roleID, strings.TrimSpace(*reason)); err != nil {
				return err
			}
			return rbac.AppendAudit(ctx, tx, rbac.AuditEvent{
				ActorID: nil, ActorType: "system", Permission: rbac.PermRolesAssign,
				Action: "rbac.bootstrap.assign", TargetType: "user", TargetID: target.String(),
				Outcome: rbac.AuditSuccess, ReasonCode: "bootstrap",
				Metadata: map[string]any{"permission": rbac.PermRolesAssign, "target_role": roleName, "reason": strings.TrimSpace(*reason)},
			})
		})
		if err != nil {
			log.Fatalf("bootstrap role %q: %v", roleName, err)
		}
		fmt.Printf("assigned role %s to user %s (audit-chained)\n", roleName, target)
	}
}
