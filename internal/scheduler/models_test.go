package scheduler

import (
	"testing"
	"time"
)

func TestFirstRunMonthly(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	day := 10
	got := FirstRun(now, Monthly, &day)
	want := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// Past this month's day -> next month.
	now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	got = FirstRun(now, Monthly, &day)
	want = time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestNextRunSkipsMissedCycles(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	last := now.AddDate(0, 0, -21) // three missed weekly cycles
	got := NextRun(last, Weekly, nil, now)
	if !got.After(now) {
		t.Fatalf("next run %v should be after now", got)
	}
	if got.Sub(last) != 28*24*time.Hour {
		t.Fatalf("unexpected advance: %v", got.Sub(last))
	}

	biweekly := NextRun(now.AddDate(0, 0, -30), Biweekly, nil, now)
	if !biweekly.After(now) {
		t.Fatalf("biweekly next run %v should be after now", biweekly)
	}
}

func TestValidate(t *testing.T) {
	day := 31
	if err := Validate(Monthly, &day, nil); err == nil {
		t.Fatal("day 31 should be rejected (1-28 only)")
	}
	day = 5
	if err := Validate(Monthly, &day, nil); err != nil {
		t.Fatal(err)
	}
	if err := Validate(Weekly, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := Validate("daily", nil, nil); err == nil {
		t.Fatal("unsupported frequency accepted")
	}
	zero := int64(0)
	if err := Validate(Weekly, nil, &zero); err == nil {
		t.Fatal("zero amount accepted")
	}
}
