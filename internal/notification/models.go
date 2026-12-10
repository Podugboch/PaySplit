// Package notification renders and delivers transactional email. Messages are
// persisted before delivery so a worker can retry transient failures.
package notification

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// Notification is a persisted outbox message.
type Notification struct {
	ID                uuid.UUID  `json:"id"`
	UserID            *uuid.UUID `json:"user_id,omitempty"`
	Channel           string     `json:"channel"`
	Type              string     `json:"type"`
	Recipient         string     `json:"recipient"`
	Subject           string     `json:"subject"`
	Body              string     `json:"-"`
	Status            string     `json:"status"`
	ProviderReference *string    `json:"provider_reference,omitempty"`
	Error             *string    `json:"error,omitempty"`
	Attempts          int        `json:"attempts"`
	SentAt            *time.Time `json:"sent_at,omitempty"`
	// TokenCiphertext is the encrypted one-time token for auth emails.
	// The plaintext token is never persisted in Body; it is decrypted
	// only in memory at delivery time and cleared after send.
	TokenCiphertext *string   `json:"-"`
	DedupeKey       *string   `json:"-"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Statuses.
const (
	StatusPending = "pending"
	StatusSent    = "sent"
	StatusFailed  = "failed"
)

// ErrNotFound is returned for unknown notifications.
var ErrNotFound = errors.New("notification not found")

// ErrNoSender is returned when the configured sender cannot deliver.
var ErrNoSender = errors.New("no email sender configured")
