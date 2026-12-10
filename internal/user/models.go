// Package user owns user profiles and KYC/email state persisted on the user.
package user

import (
	"time"

	"github.com/google/uuid"
)

// User is the persisted account record. PasswordHash is never serialized.
type User struct {
	ID           uuid.UUID `json:"id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	FirstName    string    `json:"first_name"`
	LastName     string    `json:"last_name"`
	Phone        *string   `json:"phone,omitempty"`
	Role         string    `json:"role"`
	Status       string    `json:"status"`
	// TokenVersion is the account security version embedded in access
	// tokens; bumping it revokes every outstanding access token.
	TokenVersion    int64      `json:"-"`
	EmailVerifiedAt *time.Time `json:"email_verified_at,omitempty"`
	KYCStatus       string     `json:"kyc_status"`
	KYCTier         int        `json:"kyc_tier"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// EmailVerified reports whether the user has confirmed their email address.
func (u *User) EmailVerified() bool { return u.EmailVerifiedAt != nil }
