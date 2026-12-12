package split

import "testing"

func TestPlanRoundsDownAndReconciles(t *testing.T) {
	got, remaining, err := Plan(600001, []Rule{{"rent", "percentage", 1000}, {"mother", "fixed", 100000}, {"savings", "fixed", 200000}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Amount != 60000 || got[1].Amount != 100000 || got[2].Amount != 200000 {
		t.Fatalf("unexpected allocation: %#v", got)
	}
	var total int64
	for _, a := range got {
		total += a.Amount
	}
	if total+remaining != 600001 {
		t.Fatalf("not reconciled: allocations %d, remaining %d", total, remaining)
	}
}

func TestPlanRejectsOverspend(t *testing.T) {
	if _, _, err := Plan(100, []Rule{{"a", "fixed", 80}, {"b", "fixed", 30}}); err == nil {
		t.Fatal("expected overspend to fail")
	}
}

func TestPlanRejectsPercentageAboveWhole(t *testing.T) {
	if _, _, err := Plan(100, []Rule{{"a", "percentage", 6000}, {"b", "percentage", 5000}}); err == nil {
		t.Fatal("expected percent overflow to fail")
	}
}
