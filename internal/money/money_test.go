package money

import "testing"

func TestNairaRoundTrip(t *testing.T) {
	cases := []struct {
		kobo  Kobo
		naira string
	}{
		{0, "0.00"},
		{1, "0.01"},
		{99, "0.99"},
		{100, "1.00"},
		{600_000_00, "600000.00"},
		{123_456, "1234.56"},
	}
	for _, c := range cases {
		if got := c.kobo.Naira(); got != c.naira {
			t.Fatalf("%d: got %q want %q", c.kobo, got, c.naira)
		}
		parsed, err := ParseNaira(c.naira)
		if err != nil {
			t.Fatalf("parse %q: %v", c.naira, err)
		}
		if parsed != c.kobo {
			t.Fatalf("parse %q = %d want %d", c.naira, parsed, c.kobo)
		}
	}
}

func TestPercentBpsFloor(t *testing.T) {
	cases := []struct {
		amount Kobo
		bps    int64
		want   Kobo
	}{
		{600_000_00, 1000, 60_000_00}, // 10%
		{100, 1000, 10},               // 10% of 100 kobo
		{101, 1000, 10},               // floor(10.1)
		{99, 3333, 32},                // floor(32.9967)
		{600_000_00, 10000, 600_000_00},
		{600_000_00, 0, 0},
	}
	for _, c := range cases {
		got, err := c.amount.PercentBps(c.bps)
		if err != nil {
			t.Fatalf("percent: %v", err)
		}
		if got != c.want {
			t.Fatalf("%d * %dbps = %d want %d", c.amount, c.bps, got, c.want)
		}
	}
}

func TestPercentBpsRejectsInvalid(t *testing.T) {
	if _, err := Kobo(100).PercentBps(10001); err == nil {
		t.Fatal("expected error for >100%")
	}
	if _, err := Kobo(100).PercentBps(-1); err == nil {
		t.Fatal("expected error for negative bps")
	}
}

func TestSubNeverNegative(t *testing.T) {
	if _, err := Kobo(10).Sub(11); err == nil {
		t.Fatal("expected error")
	}
	got, err := Kobo(10).Sub(10)
	if err != nil || got != 0 {
		t.Fatalf("got %d, %v", got, err)
	}
}
