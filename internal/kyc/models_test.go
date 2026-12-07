package kyc

import "testing"

func TestMaskIdentifier(t *testing.T) {
	if got := MaskIdentifier("12345678901"); got != "****8901" {
		t.Fatalf("got %q", got)
	}
	if got := MaskIdentifier("12"); got != "****" {
		t.Fatalf("short identifier leaked: %q", got)
	}
}

func TestTierLimits(t *testing.T) {
	l := Limits{Tiers: [4]Limit{
		{},
		{PayoutPerTransactionKobo: 100, PayoutDailyKobo: 150},
		{PayoutPerTransactionKobo: 1000, PayoutDailyKobo: 2000},
		{PayoutPerTransactionKobo: 10000, PayoutDailyKobo: 20000},
	}}
	if err := l.CheckPayout(0, 1, 0); err == nil {
		t.Fatal("tier 0 must not disburse")
	}
	if err := l.CheckPayout(1, 50, 0); err != nil {
		t.Fatal(err)
	}
	if err := l.CheckPayout(1, 101, 0); err == nil {
		t.Fatal("per-transaction limit not enforced")
	}
	if err := l.CheckPayout(1, 100, 100); err == nil {
		t.Fatal("daily limit not enforced")
	}
	if err := l.CheckPayout(3, 10000, 0); err != nil {
		t.Fatal(err)
	}
}

func TestTierFor(t *testing.T) {
	if tierFor(IDTypeNIN, 0) != 1 {
		t.Fatal("NIN should grant tier 1")
	}
	if tierFor(IDTypeBVN, 1) != 1 {
		t.Fatal("plain BVN record match ceilings at tier 1 (ownership remediation)")
	}
	if tierFor(IDTypeLiveness, 1) != 1 {
		t.Fatal("liveness without BVN must not grant tier 3")
	}
	if tierFor(IDTypeLiveness, 2) != 3 {
		t.Fatal("liveness after BVN should grant tier 3")
	}
	if tierFor(IDTypeBVN, 3) != 3 {
		t.Fatal("tier must never decrease")
	}
}

func TestValidateElevenDigits(t *testing.T) {
	if !isElevenDigits("12345678901") {
		t.Fatal("valid number rejected")
	}
	for _, bad := range []string{"", "123", "1234567890a", "123456789012"} {
		if isElevenDigits(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
}
