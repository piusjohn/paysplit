package split

import "testing"

func TestPlanRoundsPercentagesDownFromPostFixedRemainder(t *testing.T) {
	allocations, remainder, err := Plan(10_003, []Rule{
		{ID: "fixed", Kind: "fixed", Value: 1_000},
		{ID: "pct-a", Kind: "percentage", Value: 3_333},
		{ID: "pct-b", Kind: "percentage", Value: 3_333},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []Allocation{
		{RuleID: "fixed", Amount: 1_000},
		{RuleID: "pct-a", Amount: 3_000},
		{RuleID: "pct-b", Amount: 3_000},
	}
	if len(allocations) != len(want) {
		t.Fatalf("got %d allocations, want %d", len(allocations), len(want))
	}
	for i := range want {
		if allocations[i] != want[i] {
			t.Errorf("allocation[%d] = %#v, want %#v", i, allocations[i], want[i])
		}
	}
	if remainder != 3_003 {
		t.Errorf("remainder = %d, want 3003", remainder)
	}
}

func TestPlanPartsSumExactlyToIncome(t *testing.T) {
	const income int64 = 600_001
	allocations, remainder, err := Plan(income, []Rule{
		{ID: "fixed-a", Kind: "fixed", Value: 100_000},
		{ID: "fixed-b", Kind: "fixed", Value: 200_000},
		{ID: "pct", Kind: "percentage", Value: 3_333},
	})
	if err != nil {
		t.Fatal(err)
	}
	var total int64 = remainder
	for _, allocation := range allocations {
		total += allocation.Amount
	}
	if total != income {
		t.Fatalf("parts sum to %d, want income %d", total, income)
	}
}

func TestPlanRejectsFixedAmountsAboveIncome(t *testing.T) {
	if _, _, err := Plan(100, []Rule{
		{ID: "fixed-a", Kind: "fixed", Value: 80},
		{ID: "fixed-b", Kind: "fixed", Value: 30},
	}); err == nil {
		t.Fatal("expected fixed allocations above income to fail")
	}
}

func TestPlanRejectsPercentageTotalAbove100Percent(t *testing.T) {
	if _, _, err := Plan(100, []Rule{
		{ID: "pct-a", Kind: "percentage", Value: 6_000},
		{ID: "pct-b", Kind: "percentage", Value: 5_000},
	}); err == nil {
		t.Fatal("expected percentage total above 100 percent to fail")
	}
}

func TestPlanRejectsZeroBalance(t *testing.T) {
	if _, _, err := Plan(0, nil); err == nil {
		t.Fatal("expected zero balance to fail")
	}
}
