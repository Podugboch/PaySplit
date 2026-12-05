package middleware

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Idempotency provides exactly-once semantics for money-moving requests. It
// must be mounted after authentication.
type Idempotency struct {
	DB *database.DB
}

// NewIdempotency builds the middleware.
func NewIdempotency(db *database.DB) *Idempotency { return &Idempotency{DB: db} }

// Handle wraps a handler. Responses to duplicate requests are replayed from the
// idempotency store; concurrent duplicates receive 409.
func (m *Idempotency) Handle(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID := UserID(r.Context())
		if userID == uuid.Nil {
			httpx.Error(w, http.StatusUnauthorized, "unauthenticated", "Authentication is required.")
			return
		}
		key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if key == "" || len(key) > 255 {
			httpx.Error(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header (max 255 chars) is required.")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "Could not read request body.")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		sum := sha256.Sum256(append([]byte(r.Method+" "+r.URL.Path+" "), body...))
		requestHash := hex.EncodeToString(sum[:])

		// Expired keys are removed lazily so a reused key can be inserted.
		_, _ = m.DB.Pool.Exec(r.Context(), `DELETE FROM idempotency_keys
			WHERE user_id = $1 AND key = $2 AND expires_at < now()`, userID, key)

		var id uuid.UUID
		err = m.DB.Pool.QueryRow(r.Context(), `INSERT INTO idempotency_keys
			(user_id, key, method, path, request_hash)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (user_id, key) DO NOTHING
			RETURNING id`, userID, key, r.Method, r.URL.Path, requestHash).Scan(&id)
		if err != nil {
			if !errors.Is(err, pgx.ErrNoRows) {
				httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not process idempotency key.")
				return
			}
			// Existing key: replay or reject.
			var storedHash, status, method, path string
			var code *int
			var respBody []byte
			err := m.DB.Pool.QueryRow(r.Context(), `SELECT request_hash, status, method, path, response_code, response_body
				FROM idempotency_keys WHERE user_id = $1 AND key = $2`, userID, key).
				Scan(&storedHash, &status, &method, &path, &code, &respBody)
			if err != nil {
				httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load idempotency key.")
				return
			}
			if storedHash != requestHash || method != r.Method || path != r.URL.Path {
				httpx.Error(w, http.StatusUnprocessableEntity, "idempotency_key_reuse", "This Idempotency-Key was used for a different request.")
				return
			}
			if status != "completed" {
				httpx.Error(w, http.StatusConflict, "idempotency_in_progress", "A request with this Idempotency-Key is still in progress.")
				return
			}
			w.Header().Set("Idempotency-Replayed", "true")
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			if code != nil {
				w.WriteHeader(*code)
			}
			if len(respBody) > 0 {
				_, _ = w.Write(respBody)
			}
			return
		}

		rec := &responseCapture{header: make(http.Header), status: http.StatusOK}
		next.ServeHTTP(rec, r)
		for k, vals := range rec.header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(rec.status)
		_, _ = w.Write(rec.body.Bytes())

		if rec.status >= 500 {
			// Transient failures must be retryable with the same key.
			_, _ = m.DB.Pool.Exec(r.Context(), `DELETE FROM idempotency_keys WHERE id = $1`, id)
			return
		}
		var stored any
		if json.Valid(rec.body.Bytes()) {
			stored = json.RawMessage(rec.body.Bytes())
		}
		_, _ = m.DB.Pool.Exec(r.Context(), `UPDATE idempotency_keys
			SET status = 'completed', response_code = $2, response_body = $3
			WHERE id = $1`, id, rec.status, stored)
	})
}

type responseCapture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *responseCapture) Header() http.Header { return r.header }

func (r *responseCapture) WriteHeader(code int) { r.status = code }

func (r *responseCapture) Write(b []byte) (int, error) { return r.body.Write(b) }
