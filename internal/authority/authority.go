package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrStaleWorker is returned when a financial mutation is attempted
// without a valid execution origin, or under a superseded/expired/
// mismatched worker claim.
var ErrStaleWorker = errors.New("worker: stale or mismatched job authority")

// Origin identifies where a financial mutation is executing. It is
// set ONLY at composition roots: the job runner (worker), the HTTP
// auth middleware (API, principal-bound), and app/test internal
// wiring (internal). Service code must never set an origin for its
// callers; dropping a worker context therefore fails closed
// (missing origin) instead of masquerading as API execution.
type Origin int

const (
	OriginNone Origin = iota
	OriginWorker
	OriginAPI
	OriginInternal
)

// Authority is the durable claim identity granted by Queue.Claim and
// propagated through handler context (Phase 18 fencing).
type Authority struct {
	JobID        uuid.UUID
	JobType      string
	WorkerID     string
	FencingToken int64
}

type authorityCtxKey struct{}
type originCtxKey struct{}

type originInfo struct {
	origin    Origin
	principal string // API: authenticated principal id (user/session)
	label     string // Internal: composition-root label
}

// ContextWithAuthority binds claim authority (worker origin).
func ContextWithAuthority(ctx context.Context, a Authority) context.Context {
	ctx = context.WithValue(ctx, authorityCtxKey{}, a)
	return context.WithValue(ctx, originCtxKey{}, originInfo{origin: OriginWorker})
}

// ContextWithAPIOrigin marks authenticated API execution. Called by
// HTTP auth middleware with the validated principal identity.
func ContextWithAPIOrigin(ctx context.Context, principal string) context.Context {
	return context.WithValue(ctx, originCtxKey{}, originInfo{origin: OriginAPI, principal: principal})
}

// ContextWithInternalOrigin marks authorized internal synchronous
// execution. Called only at composition roots (app wiring, worker
// maintenance loops, test harness) with a non-empty label.
func ContextWithInternalOrigin(ctx context.Context, label string) context.Context {
	return context.WithValue(ctx, originCtxKey{}, originInfo{origin: OriginInternal, label: label})
}

func originFromContext(ctx context.Context) (originInfo, bool) {
	o, ok := ctx.Value(originCtxKey{}).(originInfo)
	return o, ok && o.origin != OriginNone
}

// OriginFromContext exposes the execution origin for auditing/tests.
func OriginFromContext(ctx context.Context) (Origin, string, bool) {
	o, ok := originFromContext(ctx)
	if !ok {
		return OriginNone, "", false
	}
	if o.origin == OriginAPI {
		return o.origin, o.principal, true
	}
	return o.origin, o.label, true
}

// AuthorityFromContext extracts claim authority, if the caller is a
// worker handler.
func AuthorityFromContext(ctx context.Context) (Authority, bool) {
	a, ok := ctx.Value(authorityCtxKey{}).(Authority)
	return a, ok && a.JobID != uuid.Nil
}

// ValidateAuthorityInTx enforces the execution-origin contract inside
// the caller's transaction:
//   - worker origin: full durable claim validation (row-locked);
//   - API origin: requires a non-empty authenticated principal;
//   - internal origin: requires a non-empty composition-root label;
//   - missing origin: REFUSED (a dropped worker context must not
//     silently become "API" execution).
//
// An optional target check (job payload binding) may be supplied via
// ValidateAuthorityTargetInTx.
func ValidateAuthorityInTx(ctx context.Context, tx pgx.Tx) error {
	return validateOrigin(ctx, tx, nil)
}

// ValidateAuthorityTargetInTx additionally binds worker authority to
// the exact job payload target: check receives the durable jobs
// payload (loaded under the same FOR UPDATE lock) and must return
// ErrStaleWorker-wrapped errors on mismatch. API/internal origins do
// not invoke check (their binding is principal/ownership enforced by
// the calling service).
func ValidateAuthorityTargetInTx(ctx context.Context, tx pgx.Tx, check func(payload json.RawMessage) error) error {
	return validateOrigin(ctx, tx, check)
}

func validateOrigin(ctx context.Context, tx pgx.Tx, check func(payload json.RawMessage) error) error {
	if a, ok := AuthorityFromContext(ctx); ok {
		return validateWorker(ctx, tx, a, check)
	}
	o, ok := originFromContext(ctx)
	if !ok {
		return fmt.Errorf("%w: missing execution origin", ErrStaleWorker)
	}
	switch o.origin {
	case OriginAPI:
		if o.principal == "" {
			return fmt.Errorf("%w: API origin without authenticated principal", ErrStaleWorker)
		}
		return nil
	case OriginInternal:
		if o.label == "" {
			return fmt.Errorf("%w: internal origin without label", ErrStaleWorker)
		}
		return nil
	case OriginWorker:
		return fmt.Errorf("%w: worker origin without claim authority", ErrStaleWorker)
	default:
		return fmt.Errorf("%w: unknown execution origin", ErrStaleWorker)
	}
}

func validateWorker(ctx context.Context, tx pgx.Tx, a Authority, check func(payload json.RawMessage) error) error {
	var lockedBy *string
	var token int64
	var status string
	var typ string
	var valid bool
	var payload json.RawMessage
	err := tx.QueryRow(ctx, `SELECT locked_by, fencing_token, status, type,
		(status = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at > now()),
		payload
		FROM jobs WHERE id = $1 FOR UPDATE`, a.JobID).
		Scan(&lockedBy, &token, &status, &typ, &valid, &payload)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: job not found", ErrStaleWorker)
		}
		return database.MapError(err)
	}
	if typ != a.JobType && a.JobType != "" {
		return fmt.Errorf("%w: job type mismatch", ErrStaleWorker)
	}
	if status != "running" || !valid {
		return fmt.Errorf("%w: lease no longer current (status=%s)", ErrStaleWorker, status)
	}
	if lockedBy == nil || *lockedBy != a.WorkerID {
		return fmt.Errorf("%w: lease owner mismatch", ErrStaleWorker)
	}
	if token != a.FencingToken {
		return fmt.Errorf("%w: fencing token superseded", ErrStaleWorker)
	}
	if check != nil {
		if err := check(payload); err != nil {
			return err
		}
	}
	return nil
}

// ValidateAuthority checks an explicit authority against the jobs row
// inside tx (row-locked) without origin context. Retained for
// direct callers/tests; mutation boundaries should prefer
// ValidateAuthorityInTx.
func ValidateAuthority(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, a Authority) error {
	// q is expected to be a transaction (FOR UPDATE semantics).
	var lockedBy *string
	var token int64
	var status string
	var typ string
	var valid bool
	err := q.QueryRow(ctx, `SELECT locked_by, fencing_token, status, type,
		(status = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at > now())
		FROM jobs WHERE id = $1 FOR UPDATE`, a.JobID).
		Scan(&lockedBy, &token, &status, &typ, &valid)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: job not found", ErrStaleWorker)
		}
		return database.MapError(err)
	}
	if typ != a.JobType && a.JobType != "" {
		return fmt.Errorf("%w: job type mismatch", ErrStaleWorker)
	}
	if status != "running" || !valid {
		return fmt.Errorf("%w: lease no longer current (status=%s)", ErrStaleWorker, status)
	}
	if lockedBy == nil || *lockedBy != a.WorkerID {
		return fmt.Errorf("%w: lease owner mismatch", ErrStaleWorker)
	}
	if token != a.FencingToken {
		return fmt.Errorf("%w: fencing token superseded", ErrStaleWorker)
	}
	return nil
}

func (a Authority) String() string {
	return fmt.Sprintf("job=%s type=%s worker=%s token=%d", a.JobID, a.JobType, a.WorkerID, a.FencingToken)
}
