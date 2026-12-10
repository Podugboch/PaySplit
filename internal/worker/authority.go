package worker

import (
	"context"
	"encoding/json"

	"github.com/Podugboch/PaySplit/internal/authority"
	"github.com/jackc/pgx/v5"
)

// ErrStaleWorker aliases authority.ErrStaleWorker (see
// internal/authority for the execution-origin contract).
var ErrStaleWorker = authority.ErrStaleWorker

// Origin aliases authority.Origin.
type Origin = authority.Origin

const (
	OriginNone     = authority.OriginNone
	OriginWorker   = authority.OriginWorker
	OriginAPI      = authority.OriginAPI
	OriginInternal = authority.OriginInternal
)

// Authority aliases authority.Authority.
type Authority = authority.Authority

// ContextWithAuthority binds claim authority (worker origin).
func ContextWithAuthority(ctx context.Context, a Authority) context.Context {
	return authority.ContextWithAuthority(ctx, a)
}

// ContextWithAPIOrigin marks authenticated API execution.
func ContextWithAPIOrigin(ctx context.Context, principal string) context.Context {
	return authority.ContextWithAPIOrigin(ctx, principal)
}

// ContextWithInternalOrigin marks authorized internal synchronous
// execution (composition roots only).
func ContextWithInternalOrigin(ctx context.Context, label string) context.Context {
	return authority.ContextWithInternalOrigin(ctx, label)
}

// AuthorityFromContext extracts claim authority, if present.
func AuthorityFromContext(ctx context.Context) (Authority, bool) {
	return authority.AuthorityFromContext(ctx)
}

// OriginFromContext exposes the execution origin.
func OriginFromContext(ctx context.Context) (Origin, string, bool) {
	return authority.OriginFromContext(ctx)
}

// ValidateAuthorityInTx enforces the origin contract in-tx.
func ValidateAuthorityInTx(ctx context.Context, tx pgx.Tx) error {
	return authority.ValidateAuthorityInTx(ctx, tx)
}

// ValidateAuthorityTargetInTx additionally binds worker authority
// to the durable job payload target.
func ValidateAuthorityTargetInTx(ctx context.Context, tx pgx.Tx, check func(payload json.RawMessage) error) error {
	return authority.ValidateAuthorityTargetInTx(ctx, tx, check)
}

// ValidateAuthority checks an explicit authority against the jobs
// row inside tx (row-locked).
func ValidateAuthority(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, a Authority) error {
	return authority.ValidateAuthority(ctx, q, a)
}
