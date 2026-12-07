package split

import (
	"context"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ExecutionRepository persists split executions and allocations.
type ExecutionRepository struct{}

// NewExecutionRepository returns an execution repository.
func NewExecutionRepository() *ExecutionRepository { return &ExecutionRepository{} }

// Create inserts an execution and fills generated fields.
func (r *ExecutionRepository) Create(ctx context.Context, q database.Querier, e *Execution) error {
	err := q.QueryRow(ctx, `INSERT INTO split_executions
		(user_id, salary_deposit_id, reference, source, incoming_amount_kobo,
		 total_allocated_kobo, remainder_kobo, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, created_at, updated_at`,
		e.UserID, e.SalaryDepositID, e.Reference, e.Source, e.IncomingAmountKobo,
		e.TotalAllocatedKobo, e.RemainderKobo, e.Status).
		Scan(&e.ID, &e.CreatedAt, &e.UpdatedAt)
	return database.MapError(err)
}

// CreateAllocation inserts one allocation line.
func (r *ExecutionRepository) CreateAllocation(ctx context.Context, q database.Querier, a *Allocation) error {
	err := q.QueryRow(ctx, `INSERT INTO split_allocations
		(execution_id, rule_id, beneficiary_id, destination_wallet_id, kind, amount_kobo, status, error)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, created_at, updated_at`,
		a.ExecutionID, a.RuleID, a.BeneficiaryID, a.DestinationWalletID, a.Kind, a.AmountKobo, a.Status, a.Error).
		Scan(&a.ID, &a.CreatedAt, &a.UpdatedAt)
	return database.MapError(err)
}

// UpdateAllocationStatus records an allocation outcome.
func (r *ExecutionRepository) UpdateAllocationStatus(ctx context.Context, q database.Querier, id uuid.UUID, status string, errMsg *string) error {
	_, err := q.Exec(ctx, `UPDATE split_allocations SET status = $2, error = $3, updated_at = now() WHERE id = $1`,
		id, status, errMsg)
	return database.MapError(err)
}

// RefreshExecutionStatus derives the execution status from its allocations.
func (r *ExecutionRepository) RefreshExecutionStatus(ctx context.Context, q database.Querier, id uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE split_executions se SET
		status = CASE
			WHEN EXISTS (SELECT 1 FROM split_allocations a WHERE a.execution_id = se.id AND a.status IN ('pending','processing')) THEN 'processing'
			WHEN EXISTS (SELECT 1 FROM split_allocations a WHERE a.execution_id = se.id AND a.status = 'failed') THEN 'partially_failed'
			ELSE 'completed'
		END,
		completed_at = CASE
			WHEN EXISTS (SELECT 1 FROM split_allocations a WHERE a.execution_id = se.id AND a.status IN ('pending','processing')) THEN NULL
			ELSE now()
		END,
		updated_at = now()
		WHERE se.id = $1`, id)
	return database.MapError(err)
}

const executionColumns = `id, user_id, salary_deposit_id, reference, source, incoming_amount_kobo,
	total_allocated_kobo, remainder_kobo, status, error, created_at, updated_at, completed_at`

func scanExecution(row pgx.Row) (*Execution, error) {
	var e Execution
	err := row.Scan(&e.ID, &e.UserID, &e.SalaryDepositID, &e.Reference, &e.Source, &e.IncomingAmountKobo,
		&e.TotalAllocatedKobo, &e.RemainderKobo, &e.Status, &e.Error, &e.CreatedAt, &e.UpdatedAt, &e.CompletedAt)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &e, nil
}

// GetForUser loads an execution with allocations, enforcing ownership.
func (r *ExecutionRepository) GetForUser(ctx context.Context, q database.Querier, id, userID uuid.UUID) (*Execution, error) {
	e, err := scanExecution(q.QueryRow(ctx, `SELECT `+executionColumns+` FROM split_executions
		WHERE id = $1 AND user_id = $2`, id, userID))
	if err != nil {
		return nil, err
	}
	allocs, err := r.ListAllocations(ctx, q, e.ID)
	if err != nil {
		return nil, err
	}
	e.Allocations = allocs
	return e, nil
}

// GetByDepositID loads the execution for a salary deposit (duplicate guard).
func (r *ExecutionRepository) GetByDepositID(ctx context.Context, q database.Querier, depositID uuid.UUID) (*Execution, error) {
	return scanExecution(q.QueryRow(ctx, `SELECT `+executionColumns+` FROM split_executions WHERE salary_deposit_id = $1`, depositID))
}

// ListForUser returns recent executions.
func (r *ExecutionRepository) ListForUser(ctx context.Context, q database.Querier, userID uuid.UUID, limit, offset int) ([]Execution, error) {
	rows, err := q.Query(ctx, `SELECT `+executionColumns+` FROM split_executions
		WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3`, userID, limit, offset)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Execution, 0)
	for rows.Next() {
		e, err := scanExecution(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, database.MapError(rows.Err())
}

// ListAllocations returns an execution's allocation lines.
func (r *ExecutionRepository) ListAllocations(ctx context.Context, q database.Querier, executionID uuid.UUID) ([]Allocation, error) {
	rows, err := q.Query(ctx, `SELECT id, execution_id, rule_id, beneficiary_id, destination_wallet_id,
			kind, amount_kobo, status, error, created_at, updated_at
		FROM split_allocations WHERE execution_id = $1 ORDER BY created_at, id`, executionID)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Allocation, 0)
	for rows.Next() {
		var a Allocation
		if err := rows.Scan(&a.ID, &a.ExecutionID, &a.RuleID, &a.BeneficiaryID, &a.DestinationWalletID,
			&a.Kind, &a.AmountKobo, &a.Status, &a.Error, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, database.MapError(err)
		}
		out = append(out, a)
	}
	return out, database.MapError(rows.Err())
}
