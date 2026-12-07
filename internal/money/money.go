// Package money contains the integer-kobo monetary primitives used across
// PaySplit. Floating point is never used for money.
package money

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Kobo is an amount in Nigerian kobo (1 NGN = 100 kobo).
type Kobo int64

// ErrNegative is returned when an operation would produce a negative amount.
var ErrNegative = errors.New("money: amount would be negative")

// Add returns k + other.
func (k Kobo) Add(other Kobo) Kobo { return k + other }

// Sub returns k - other, or an error if the result would be negative.
func (k Kobo) Sub(other Kobo) (Kobo, error) {
	if other > k {
		return 0, ErrNegative
	}
	return k - other, nil
}

// PercentBps returns floor(k * bps / 10000), i.e. a percentage expressed in
// basis points (100 bps = 1%, 10000 bps = 100%) rounded down to the kobo.
// Rounding down can never allocate more money than is available; the residual
// kobo are explicitly retained by the caller.
func (k Kobo) PercentBps(bps int64) (Kobo, error) {
	if bps < 0 || bps > 10000 {
		return 0, fmt.Errorf("money: basis points must be in [0,10000], got %d", bps)
	}
	if k < 0 {
		return 0, ErrNegative
	}
	return Kobo(int64(k) * bps / 10000), nil
}

// Naira formats the amount as a decimal naira string, e.g. 123456 -> "1234.56".
func (k Kobo) Naira() string {
	sign := ""
	v := int64(k)
	if v < 0 {
		sign = "-"
		v = -v
	}
	return fmt.Sprintf("%s%d.%02d", sign, v/100, v%100)
}

// String implements fmt.Stringer.
func (k Kobo) String() string { return "NGN " + k.Naira() }

// ParseNaira parses a decimal naira string ("1234.56", "1000") into kobo.
// At most two decimal places are accepted.
func ParseNaira(s string) (Kobo, error) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "₦"))
	s = strings.ReplaceAll(s, ",", "")
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	whole, frac, hasFrac := strings.Cut(s, ".")
	if whole == "" {
		whole = "0"
	}
	if len(frac) > 2 || (hasFrac && frac == "") {
		return 0, fmt.Errorf("money: invalid naira amount %q", s)
	}
	for len(frac) < 2 {
		frac += "0"
	}
	n, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("money: invalid naira amount %q", s)
	}
	f, err := strconv.ParseInt(frac, 10, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("money: invalid naira amount %q", s)
	}
	k := Kobo(n*100 + f)
	if neg {
		k = -k
	}
	return k, nil
}
