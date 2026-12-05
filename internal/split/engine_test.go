package split

import (
	"errors"
	"math/rand"
	"testing"

	"github.com/google/uuid"
)

func id(n byte) uuid.UUID {
	var u uuid.UUID
	u[15] = n
	return u
}

func fixedRule(n byte, amount int64, priority int) EngineRule {
	return EngineRule{ID: id(n), Kind: KindFixed, AmountKobo: amount, Priority: priority}
}

func pctRule(n byte, bps int64, priority int) EngineRule {
	return EngineRule{ID: id(n), Kind: KindPercentage, PercentageBps: bps, Priority: priority}
}

func assertConserved(t *testing.T, res *EngineResult) {
	t.Helper()
	if res.TotalAllocatedKobo+res.RemainderKobo != res.IncomingKobo {
		t.Fatalf("conservation violated: %d + %d != %d", res.TotalAllocatedKobo, res.RemainderKobo, res.IncomingKobo)
	}
	var sum int64
	for _, a := range res.Allocations {
		if a.AmountKobo <= 0 {
			t.Fatalf("non-positive allocation %d", a.AmountKobo)
		}
		sum += a.AmountKobo
	}
	if sum != res.TotalAllocatedKobo {
		t.Fatalf("allocation sum %d != total %d", sum, res.TotalAllocatedKobo)
	}
	if res.RemainderKobo < 0 {
		t.Fatal("negative remainder")
	}
}

func TestFixedAmounts(t *testing.T) {
	res, err := Calculate(600_000_00, []EngineRule{
		fixedRule(1, 100_000_00, 10),
		fixedRule(2, 50_000_00, 20),
		fixedRule(3, 200_000_00, 30),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertConserved(t, res)
	if res.TotalAllocatedKobo != 350_000_00 || res.RemainderKobo != 250_000_00 {
		t.Fatalf("got total=%d remainder=%d", res.TotalAllocatedKobo, res.RemainderKobo)
	}
}

func TestPercentageSplits(t *testing.T) {
	res, err := Calculate(600_000_00, []EngineRule{
		pctRule(1, 1000, 10), // 10%
		pctRule(2, 500, 20),  // 5%
	})
	if err != nil {
		t.Fatal(err)
	}
	assertConserved(t, res)
	if res.Allocations[0].AmountKobo != 60_000_00 {
		t.Fatalf("10%% of 600000 = %d", res.Allocations[0].AmountKobo)
	}
	if res.Allocations[1].AmountKobo != 30_000_00 {
		t.Fatalf("5%% of 600000 = %d", res.Allocations[1].AmountKobo)
	}
	if res.RemainderKobo != 510_000_00 {
		t.Fatalf("remainder %d", res.RemainderKobo)
	}
}

func TestMixedPriorityOrder(t *testing.T) {
	res, err := Calculate(100_000, []EngineRule{
		fixedRule(1, 70_000, 200), // low priority
		pctRule(2, 2000, 100),     // 20% = 20_000, high priority
		fixedRule(3, 9_000, 150),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertConserved(t, res)
	if res.Allocations[0].RuleID != id(2) || res.Allocations[1].RuleID != id(3) || res.Allocations[2].RuleID != id(1) {
		t.Fatalf("unexpected priority order: %+v", res.Allocations)
	}
	if res.TotalAllocatedKobo != 99_000 || res.RemainderKobo != 1_000 {
		t.Fatalf("total=%d remainder=%d", res.TotalAllocatedKobo, res.RemainderKobo)
	}
}

func TestSavingsAllocation(t *testing.T) {
	res, err := Calculate(600_000_00, []EngineRule{
		{ID: id(1), Kind: KindSavings, PercentageBps: 2500, Priority: 10}, // 25% savings
	})
	if err != nil {
		t.Fatal(err)
	}
	assertConserved(t, res)
	if res.Allocations[0].Kind != AllocationSavings || res.Allocations[0].AmountKobo != 150_000_00 {
		t.Fatalf("unexpected savings allocation: %+v", res.Allocations[0])
	}
}

func TestRoundingKeepsRemainder(t *testing.T) {
	// 33.33% of 100 kobo = 33.33 -> 33; 33.33% = 33; remainder 34.
	res, err := Calculate(100, []EngineRule{
		pctRule(1, 3333, 10),
		pctRule(2, 3333, 20),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertConserved(t, res)
	if res.TotalAllocatedKobo != 66 || res.RemainderKobo != 34 {
		t.Fatalf("total=%d remainder=%d", res.TotalAllocatedKobo, res.RemainderKobo)
	}
}

func TestInsufficientFunds(t *testing.T) {
	_, err := Calculate(50_000, []EngineRule{
		fixedRule(1, 30_000, 10),
		fixedRule(2, 30_000, 20),
	})
	if !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("expected insufficient funds, got %v", err)
	}
	var ife *InsufficientFundsError
	if !errors.As(err, &ife) || ife.RuleID != id(2) || ife.Remaining != 20_000 {
		t.Fatalf("unexpected error detail: %+v", ife)
	}
}

func TestDeterministicRegardlessOfInputOrder(t *testing.T) {
	rules := []EngineRule{
		pctRule(1, 1000, 20),
		fixedRule(2, 5_000, 20), // same priority -> id tie-break
		fixedRule(3, 7_000, 10),
	}
	first, err := Calculate(100_000, rules)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		rand.Shuffle(len(rules), func(a, b int) { rules[a], rules[b] = rules[b], rules[a] })
		res, err := Calculate(100_000, rules)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Allocations) != len(first.Allocations) {
			t.Fatal("different allocation count")
		}
		for j := range res.Allocations {
			if res.Allocations[j] != first.Allocations[j] {
				t.Fatalf("non-deterministic result at %d: %+v vs %+v", j, res.Allocations[j], first.Allocations[j])
			}
		}
	}
}

func TestInvalidRules(t *testing.T) {
	cases := []EngineRule{
		{ID: id(1), Kind: KindFixed, AmountKobo: 0},
		{ID: id(2), Kind: KindPercentage, PercentageBps: 0},
		{ID: id(3), Kind: KindPercentage, PercentageBps: 10001},
		{ID: id(4), Kind: KindSavings},
		{ID: id(5), Kind: RuleKind("bogus")},
		{ID: uuid.Nil, Kind: KindFixed, AmountKobo: 100},
	}
	for _, r := range cases {
		if _, err := Calculate(1000, []EngineRule{r}); !errors.Is(err, ErrInvalidRule) {
			t.Fatalf("rule %+v: expected invalid rule, got %v", r, err)
		}
	}
	if _, err := Calculate(0, nil); !errors.Is(err, ErrInvalidAmount) {
		t.Fatalf("expected invalid amount, got %v", err)
	}
	if _, err := Calculate(1000, []EngineRule{fixedRule(1, 10, 0), fixedRule(1, 10, 1)}); !errors.Is(err, ErrInvalidRule) {
		t.Fatal("expected duplicate rule id error")
	}
}

func TestPercentageExactlyOneHundred(t *testing.T) {
	res, err := Calculate(1_234_567, []EngineRule{pctRule(1, 10000, 10)})
	if err != nil {
		t.Fatal(err)
	}
	assertConserved(t, res)
	if res.TotalAllocatedKobo != 1_234_567 || res.RemainderKobo != 0 {
		t.Fatalf("100%% should allocate everything: total=%d remainder=%d", res.TotalAllocatedKobo, res.RemainderKobo)
	}
}

func TestFixedExactlyIncoming(t *testing.T) {
	res, err := Calculate(50_000, []EngineRule{fixedRule(1, 50_000, 10)})
	if err != nil {
		t.Fatal(err)
	}
	assertConserved(t, res)
	if res.TotalAllocatedKobo != 50_000 || res.RemainderKobo != 0 {
		t.Fatalf("total=%d remainder=%d", res.TotalAllocatedKobo, res.RemainderKobo)
	}
}

func TestFullPercentageThenSavingsFails(t *testing.T) {
	_, err := Calculate(10_000, []EngineRule{
		pctRule(1, 10000, 10),
		{ID: id(2), Kind: KindSavings, AmountKobo: 1, Priority: 20},
	})
	if !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("expected insufficient funds, got %v", err)
	}
}

func TestTinyPercentageRoundsToZeroAndIsSkipped(t *testing.T) {
	res, err := Calculate(1, []EngineRule{
		pctRule(1, 3333, 10), // floor(0.3333) = 0
		fixedRule(2, 1, 20),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertConserved(t, res)
	if len(res.Allocations) != 1 || res.Allocations[0].RuleID != id(2) {
		t.Fatalf("zero-kobo allocation should be skipped: %+v", res.Allocations)
	}
	if res.RemainderKobo != 0 {
		t.Fatalf("remainder=%d", res.RemainderKobo)
	}
}

func TestSavingsFixedOverRemainingFails(t *testing.T) {
	_, err := Calculate(5_000, []EngineRule{
		fixedRule(1, 4_000, 10),
		{ID: id(2), Kind: KindSavings, AmountKobo: 1_001, Priority: 20},
	})
	if !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("expected insufficient funds, got %v", err)
	}
}

func TestConservationProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 2000; i++ {
		incoming := int64(rng.Intn(10_000_000) + 1)
		n := rng.Intn(8)
		rules := make([]EngineRule, 0, n)
		for j := 0; j < n; j++ {
			switch rng.Intn(3) {
			case 0:
				rules = append(rules, EngineRule{ID: id(byte(j + 1)), Kind: KindFixed,
					AmountKobo: int64(rng.Intn(1_000_000) + 1), Priority: rng.Intn(100)})
			case 1:
				rules = append(rules, EngineRule{ID: id(byte(j + 1)), Kind: KindPercentage,
					PercentageBps: int64(rng.Intn(10000) + 1), Priority: rng.Intn(100)})
			case 2:
				rules = append(rules, EngineRule{ID: id(byte(j + 1)), Kind: KindSavings,
					PercentageBps: int64(rng.Intn(5000) + 1), Priority: rng.Intn(100)})
			}
		}
		res, err := Calculate(incoming, rules)
		if err != nil {
			if errors.Is(err, ErrInsufficientFunds) {
				continue
			}
			t.Fatalf("unexpected error: %v", err)
		}
		if res.TotalAllocatedKobo+res.RemainderKobo != incoming {
			t.Fatalf("case %d: conservation violated", i)
		}
		if res.TotalAllocatedKobo > incoming {
			t.Fatalf("case %d: overspending", i)
		}
	}
}
