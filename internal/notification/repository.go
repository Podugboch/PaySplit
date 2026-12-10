package notification

import (
	"context"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Repository persists the notification outbox.
type Repository struct{}

// NewRepository returns a notification repository.
func NewRepository() *Repository { return &Repository{} }

const columns = `id, user_id, channel, type, recipient, subject, body, status,
	provider_reference, error, attempts, sent_at, created_at, updated_at, dedupe_key, token_ciphertext`

func scan(row pgx.Row) (*Notification, error) {
	var n Notification
	err := row.Scan(&n.ID, &n.UserID, &n.Channel, &n.Type, &n.Recipient, &n.Subject, &n.Body, &n.Status,
		&n.ProviderReference, &n.Error, &n.Attempts, &n.SentAt, &n.CreatedAt, &n.UpdatedAt, &n.DedupeKey, &n.TokenCiphertext)
	if err != nil {
		return nil, database.MapError(err)
	}
	return &n, nil
}

// Create inserts a pending notification.
func (r *Repository) Create(ctx context.Context, q database.Querier, n *Notification) error {
	err := q.QueryRow(ctx, `INSERT INTO notifications
		(user_id, channel, type, recipient, subject, body, status)
		VALUES ($1, $2, $3, $4, $5, $6, 'pending')
		RETURNING id, status, created_at, updated_at`,
		n.UserID, n.Channel, n.Type, n.Recipient, n.Subject, n.Body).
		Scan(&n.ID, &n.Status, &n.CreatedAt, &n.UpdatedAt)
	return database.MapError(err)
}

// CreateWithTokenCiphertext inserts a pending notification whose one-time
// token exists only as ciphertext (see token_crypto.go). The caller must
// pre-allocate n.ID: the ciphertext AAD binds this immutable record id, so
// it has to exist before encryption. A zero id is generated here as a
// safety net, but then v2 binding cannot be used by the caller.
func (r *Repository) CreateWithTokenCiphertext(ctx context.Context, q database.Querier, n *Notification) error {
	if n.ID == uuid.Nil {
		n.ID = uuid.New()
	}
	err := q.QueryRow(ctx, `INSERT INTO notifications
		(id, user_id, channel, type, recipient, subject, body, status, token_ciphertext)
		VALUES ($8, $1, $2, $3, $4, $5, $6, 'pending', $7)
		RETURNING id, status, created_at, updated_at`,
		n.UserID, n.Channel, n.Type, n.Recipient, n.Subject, n.Body, n.TokenCiphertext, n.ID).
		Scan(&n.ID, &n.Status, &n.CreatedAt, &n.UpdatedAt)
	return database.MapError(err)
}

// ClearTokenCiphertext wipes encrypted token material after delivery.
func (r *Repository) ClearTokenCiphertext(ctx context.Context, q database.Querier, id uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE notifications SET token_ciphertext = NULL, updated_at = now() WHERE id = $1`, id)
	return database.MapError(err)
}

// PurgeExpiredTokenCiphertexts wipes encrypted token material whose
// underlying one-time token has expired (reset 1h, verification 24h).
func (r *Repository) PurgeExpiredTokenCiphertexts(ctx context.Context, q database.Querier) error {
	_, err := q.Exec(ctx, `UPDATE notifications SET token_ciphertext = NULL
		WHERE token_ciphertext IS NOT NULL AND (
			(type = 'password_reset' AND created_at < now() - interval '1 hour') OR
			(type = 'email_verification' AND created_at < now() - interval '24 hours') OR
			(type NOT IN ('password_reset','email_verification') AND created_at < now() - interval '24 hours'))`)
	return database.MapError(err)
}

// PurgeExpiredBodies blanks bodies of terminal notifications older than
// the retention cutoff (metadata retained for audit/dedupe evidence).
func (r *Repository) PurgeExpiredBodies(ctx context.Context, q database.Querier, olderThan time.Time) (int64, error) {
	tag, err := q.Exec(ctx, `UPDATE notifications SET body = '', updated_at = now()
		WHERE status IN ('sent', 'failed') AND created_at < $1 AND body <> ''`, olderThan)
	if err != nil {
		return 0, database.MapError(err)
	}
	return tag.RowsAffected(), nil
}

// GetByID loads a notification.
func (r *Repository) GetByID(ctx context.Context, q database.Querier, id uuid.UUID) (*Notification, error) {
	return scan(q.QueryRow(ctx, `SELECT `+columns+` FROM notifications WHERE id = $1`, id))
}

// MarkSent records successful delivery.
func (r *Repository) MarkSent(ctx context.Context, q database.Querier, id uuid.UUID, providerRef *string) error {
	_, err := q.Exec(ctx, `UPDATE notifications
		SET status = 'sent', sent_at = now(), attempts = attempts + 1,
		    provider_reference = $2, error = NULL, updated_at = now()
		WHERE id = $1`, id, providerRef)
	return database.MapError(err)
}

// MarkFailed records a failed delivery attempt.
func (r *Repository) MarkFailed(ctx context.Context, q database.Querier, id uuid.UUID, reason string) error {
	_, err := q.Exec(ctx, `UPDATE notifications
		SET status = 'failed', attempts = attempts + 1, error = $2, updated_at = now()
		WHERE id = $1`, id, reason)
	return database.MapError(err)
}

// ListRetryable returns unsent notifications under the attempt cap.
func (r *Repository) ListRetryable(ctx context.Context, q database.Querier, limit, maxAttempts int) ([]Notification, error) {
	rows, err := q.Query(ctx, `SELECT `+columns+` FROM notifications
		WHERE status IN ('pending', 'failed') AND attempts < $1
		ORDER BY created_at LIMIT $2`, maxAttempts, limit)
	if err != nil {
		return nil, database.MapError(err)
	}
	defer rows.Close()
	out := make([]Notification, 0)
	for rows.Next() {
		n, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *n)
	}
	return out, database.MapError(rows.Err())
}

// CreateDeduped inserts a notification unless its dedupe_key already
// exists (partial unique index). Returns created=false and populates n
// from the existing row when deduplicated.
func (r *Repository) CreateDeduped(ctx context.Context, q database.Querier, n *Notification) (bool, error) {
	err := q.QueryRow(ctx, `INSERT INTO notifications
		(user_id, channel, type, recipient, subject, body, status, dedupe_key)
		VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7)
		ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING
		RETURNING id, status, created_at, updated_at`,
		n.UserID, n.Channel, n.Type, n.Recipient, n.Subject, n.Body, n.DedupeKey).
		Scan(&n.ID, &n.Status, &n.CreatedAt, &n.UpdatedAt)
	if err == nil {
		return true, nil
	}
	if err != pgx.ErrNoRows {
		return false, database.MapError(err)
	}
	existing, err := r.GetByDedupeKey(ctx, q, *n.DedupeKey)
	if err != nil {
		return false, err
	}
	*n = *existing
	return false, nil
}

// GetByDedupeKey loads a notification by its dedupe key.
func (r *Repository) GetByDedupeKey(ctx context.Context, q database.Querier, key string) (*Notification, error) {
	return scan(q.QueryRow(ctx, `SELECT `+columns+` FROM notifications WHERE dedupe_key = $1`, key))
}
