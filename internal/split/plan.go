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

// Plan applies fixed rules as exact kobo amounts first, then computes percentage
// rules against the amount left over after those fixed allocations. Percentage
// fractions round down; the unallocated remainder stays in the collection wallet.
// No amount can be created by rounding.
func Plan(income int64, rules []Rule) ([]Allocation, int64, error) {
	if income <= 0 {
		return nil, 0, errors.New("income must be positive")
	}
	var fixedTotal, basisPoints int64
	for _, r := range rules {
		if r.Value <= 0 {
			return nil, 0, errors.New("rule value must be positive")
		}
		switch r.Kind {
		case "fixed":
			if r.Value > income-fixedTotal {
				return nil, 0, errors.New("fixed rules exceed income")
			}
			fixedTotal += r.Value
		case "percentage":
			if r.Value > 10000 || r.Value > 10000-basisPoints {
				return nil, 0, errors.New("percentage exceeds 100 percent")
			}
			basisPoints += r.Value
		default:
			return nil, 0, errors.New("unknown rule kind")
		}
	}
	out := make([]Allocation, 0, len(rules))
	percentageBase := income - fixedTotal
	var percentageTotal int64
	for _, r := range rules {
		amount := r.Value
		if r.Kind == "percentage" {
			amount = (percentageBase/10000)*r.Value + ((percentageBase%10000)*r.Value)/10000
			percentageTotal += amount
		}
		if amount > 0 {
			out = append(out, Allocation{RuleID: r.ID, Amount: amount})
		}
	}
	return out, percentageBase - percentageTotal, nil
}
