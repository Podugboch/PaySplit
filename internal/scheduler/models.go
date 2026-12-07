// Package scheduler implements recurring salary split schedules with
// duplicate-safe claiming.
package scheduler

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// Frequencies.
const (
	Monthly  = "monthly"
	Weekly   = "weekly"
	Biweekly = "biweekly"
)

// JobRunSchedule is the background job type for a due schedule.
const JobRunSchedule = "run_schedule"

// Schedule is a recurring split instruction.
type Schedule struct {
	ID         uuid.UUID  `json:"id"`
	UserID     uuid.UUID  `json:"user_id"`
	Frequency  string     `json:"frequency"`
	DayOfMonth *int       `json:"day_of_month,omitempty"`
	AmountKobo *int64     `json:"amount_kobo,omitempty"`
	NextRunAt  time.Time  `json:"next_run_at"`
	LastRunAt  *time.Time `json:"last_run_at,omitempty"`
	IsActive   bool       `json:"is_active"`
	// Phase 10C.3 provenance preferences (additive, migration 00013).
	AllowPartialDistribution bool       `json:"allow_partial_distribution"`
	PayrollSourceID          *uuid.UUID `json:"payroll_source_id,omitempty"`
	CreatedAt                time.Time  `json:"created_at"`
	UpdatedAt                time.Time  `json:"updated_at"`
}

// Errors returned by the scheduler.
var (
	ErrNotFound        = errors.New("schedule not found")
	ErrInvalidSchedule = errors.New("invalid schedule")
)

// Validate checks schedule fields.
func Validate(frequency string, dayOfMonth *int, amount *int64) error {
	switch frequency {
	case Monthly:
		if dayOfMonth == nil || *dayOfMonth < 1 || *dayOfMonth > 28 {
			return ErrInvalidSchedule
		}
	case Weekly, Biweekly:
	default:
		return ErrInvalidSchedule
	}
	if amount != nil && *amount <= 0 {
		return ErrInvalidSchedule
	}
	return nil
}

// FirstRun computes the first occurrence at or after now. Monthly runs at
// 09:00 UTC on the configured day.
func FirstRun(now time.Time, frequency string, dayOfMonth *int) time.Time {
	now = now.UTC()
	switch frequency {
	case Weekly:
		return now.AddDate(0, 0, 7)
	case Biweekly:
		return now.AddDate(0, 0, 14)
	case Monthly:
		day := 1
		if dayOfMonth != nil {
			day = *dayOfMonth
		}
		candidate := time.Date(now.Year(), now.Month(), day, 9, 0, 0, 0, time.UTC)
		if !candidate.After(now) {
			candidate = time.Date(now.Year(), now.Month()+1, day, 9, 0, 0, 0, time.UTC)
		}
		return candidate
	default:
		return now
	}
}

// NextRun advances a schedule after a run. It keeps advancing until the result
// is in the future so a paused worker does not replay missed cycles.
func NextRun(after time.Time, frequency string, dayOfMonth *int, now time.Time) time.Time {
	next := after
	for !next.After(now) {
		switch frequency {
		case Weekly:
			next = next.AddDate(0, 0, 7)
		case Biweekly:
			next = next.AddDate(0, 0, 14)
		case Monthly:
			day := 1
			if dayOfMonth != nil {
				day = *dayOfMonth
			}
			next = time.Date(next.Year(), next.Month()+1, day, 9, 0, 0, 0, time.UTC)
		default:
			return now.AddDate(0, 0, 1)
		}
	}
	return next
}
