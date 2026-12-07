package split

import (
	"context"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RuleRepository persists split rules.
type RuleRepository struct{}

// NewRuleRepository returns a rule repository.
func NewRuleRepository() *RuleRepository { return &RuleRepository{} }

const ruleColumns = `id, user_id, name, type, amount_kobo, percentage_bps, beneficiary_id,
	priority, is_active, created_at, updated_at`

func scanRule(row pgx.Row) (*Rule, error) {
	var r Rule
	err := row.Scan(&r.ID, &r.UserID, &r.Name, &r.Type, &r.AmountKobo, &r.PercentageBps, &r.BeneficiaryID,
		&r.Priority, &r.IsActive, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &r, nil
}

// Create inserts a rule.
func (r *RuleRepository) Create(ctx context.Context, q database.Querier, in *Rule) error {
	return database.MapError(q.QueryRow(ctx, `INSERT INTO split_rules
		(user_id, name, type, amount_kobo, percentage_bps, beneficiary_id, priority, is_active)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, created_at, updated_at`,
		in.UserID, in.Name, in.Type, in.AmountKobo, in.PercentageBps, in.BeneficiaryID, in.Priority, in.IsActive).
		Scan(&in.ID, &in.CreatedAt, &in.UpdatedAt))
}

// GetForUser loads one rule enforcing ownership.
func (r *RuleRepository) GetForUser(ctx context.Context, q database.Querier, id, userID uuid.UUID) (*Rule, error) {
	return scanRule(q.QueryRow(ctx, `SELECT `+ruleColumns+` FROM split_rules WHERE id = $1 AND user_id = $2`, id, userID))
}

// List returns a user's rules, active first then priority.
func (r *RuleRepository) List(ctx context.Context, q database.Querier, userID uuid.UUID, activeOnly bool) ([]Rule, error) {
	rows, err := q.Query(ctx, `SELECT `+ruleColumns+` FROM split_rules
		WHERE user_id = $1 AND (NOT $2 OR is_active)
		ORDER BY is_active DESC, priority ASC, created_at ASC`, userID, activeOnly)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Rule, 0)
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, database.MapError(rows.Err())
}

// Update replaces mutable rule fields.
func (r *RuleRepository) Update(ctx context.Context, q database.Querier, in *Rule) (*Rule, error) {
	return scanRule(q.QueryRow(ctx, `UPDATE split_rules SET
		name = $3, type = $4, amount_kobo = $5, percentage_bps = $6, beneficiary_id = $7,
		priority = $8, is_active = $9, updated_at = now()
		WHERE id = $1 AND user_id = $2
		RETURNING `+ruleColumns,
		in.ID, in.UserID, in.Name, in.Type, in.AmountKobo, in.PercentageBps, in.BeneficiaryID, in.Priority, in.IsActive))
}

// Delete removes a rule.
func (r *RuleRepository) Delete(ctx context.Context, q database.Querier, id, userID uuid.UUID) error {
	tag, err := q.Exec(ctx, `DELETE FROM split_rules WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return database.MapError(err)
	}
	if tag.RowsAffected() == 0 {
		return database.ErrNotFound
	}
	return nil
}

// SetActive toggles a rule.
func (r *RuleRepository) SetActive(ctx context.Context, q database.Querier, id, userID uuid.UUID, active bool) (*Rule, error) {
	return scanRule(q.QueryRow(ctx, `UPDATE split_rules SET is_active = $3, updated_at = now()
		WHERE id = $1 AND user_id = $2 RETURNING `+ruleColumns, id, userID, active))
}

// SumActivePercentBps totals active percentage-based rules, optionally
// excluding one rule (for updates).
func (r *RuleRepository) SumActivePercentBps(ctx context.Context, q database.Querier, userID uuid.UUID, exclude *uuid.UUID) (int, error) {
	var total int
	err := q.QueryRow(ctx, `SELECT COALESCE(SUM(percentage_bps), 0) FROM split_rules
		WHERE user_id = $1 AND is_active AND percentage_bps IS NOT NULL
		  AND ($2::uuid IS NULL OR id <> $2)`, userID, exclude).Scan(&total)
	return total, database.MapError(err)
}

// ActiveEngineRules loads active rules as engine input.
func (r *RuleRepository) ActiveEngineRules(ctx context.Context, q database.Querier, userID uuid.UUID) ([]EngineRule, error) {
	rows, err := q.Query(ctx, `SELECT id, type, COALESCE(amount_kobo, 0), COALESCE(percentage_bps, 0),
			beneficiary_id, priority
		FROM split_rules WHERE user_id = $1 AND is_active
		ORDER BY priority ASC, id ASC`, userID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]EngineRule, 0)
	for rows.Next() {
		var r EngineRule
		var kind string
		if err := rows.Scan(&r.ID, &kind, &r.AmountKobo, &r.PercentageBps, &r.BeneficiaryID, &r.Priority); err != nil {
			return nil, database.MapError(err)
		}
		r.Kind = RuleKind(kind)
		out = append(out, r)
	}
	return out, database.MapError(rows.Err())
}
