package split

import "errors"

type Rule struct {
	ID    string
	Kind  string
	Value int64
}
type Allocation struct {
	RuleID string
	Amount int64
}

// Plan computes percentage rules against gross income and fixed rules as exact
// kobo amounts. Percentage fractions round down; the unallocated remainder stays
// in the collection wallet. No amount can be created by rounding.
func Plan(income int64, rules []Rule) ([]Allocation, int64, error) {
	if income <= 0 {
		return nil, 0, errors.New("income must be positive")
	}
	var fixed, basisPoints int64
	for _, r := range rules {
		if r.Value <= 0 {
			return nil, 0, errors.New("rule value must be positive")
		}
		switch r.Kind {
		case "fixed":
			if r.Value > income-fixed {
				return nil, 0, errors.New("fixed rules exceed income")
			}
			fixed += r.Value
		case "percentage":
			if r.Value > 10000 || r.Value > 10000-basisPoints {
				return nil, 0, errors.New("percentage exceeds 100 percent")
			}
			basisPoints += r.Value
		default:
			return nil, 0, errors.New("unknown rule kind")
		}
	}
	if fixed > income || basisPoints > 10000 {
		return nil, 0, errors.New("rules exceed available income")
	}
	out := make([]Allocation, 0, len(rules))
	var total int64
	for _, r := range rules {
		amount := r.Value
		if r.Kind == "percentage" {
			amount = (income/10000)*r.Value + ((income%10000)*r.Value)/10000
		}
		if amount > income-total {
			return nil, 0, errors.New("allocations exceed income")
		}
		if amount > 0 {
			out = append(out, Allocation{RuleID: r.ID, Amount: amount})
			total += amount
		}
	}
	return out, income - total, nil
}
