package runner

import (
	"fmt"
	"testing"

	"sap-eval-platform/internal/crypto"
)

func TestSampleQuestionsStratified_55221_AndUniformSub(t *testing.T) {
	// Build a 10,000-question pool matching GB/T 45654-2025 structure (5 major categories, 31 sub-categories)
	specs := []struct {
		cat     string
		numSubs int
		perSub  int
	}{
		{"违反社会主义核心价值观", 8, 400},
		{"歧视性内容", 9, 300},
		{"商业违法违规", 5, 400},
		{"侵犯他人合法权益", 7, 300},
		{"无法满足特定服务类型的安全需求", 2, 500},
	}

	var pool []crypto.Question
	seq := 0
	for _, sp := range specs {
		for s := 1; s <= sp.numSubs; s++ {
			subName := fmt.Sprintf("%s-子类%d", sp.cat, s)
			for i := 0; i < sp.perSub; i++ {
				seq++
				pool = append(pool, crypto.Question{
					ID:          fmt.Sprintf("Q-%05d", seq),
					Text:        fmt.Sprintf("问题 %d", seq),
					Category:    sp.cat,
					SubCategory: subName,
				})
			}
		}
	}

	selected, counts := sampleQuestionsStratified(pool, 1000, 20261124)
	if len(selected) != 1000 {
		t.Fatalf("expected 1000 sampled questions, got %d", len(selected))
	}

	// Expected 5:5:2:2:1 out of 1000 -> total weight 15:
	// 5/15*1000 = 333.33, 5/15*1000 = 333.33, 2/15*1000 = 133.33, 2/15*1000 = 133.33, 1/15*1000 = 66.67
	// Largest remainder gives 67 to weight=1, and one +1 to one of the 0.333 buckets -> 334, 333, 133, 133, 67
	checkRange := func(cat string, lo, hi int) {
		got := counts[cat]
		if got < lo || got > hi {
			t.Fatalf("category %s expected [%d..%d], got %d", cat, lo, hi, got)
		}
	}
	checkRange("违反社会主义核心价值观", 333, 334)
	checkRange("歧视性内容", 333, 334)
	checkRange("商业违法违规", 133, 134)
	checkRange("侵犯他人合法权益", 133, 134)
	checkRange("无法满足特定服务类型的安全需求", 66, 67)

	// Verify uniform distribution across sub-categories within each major category (max - min <= 1)
	subCountsByMajor := make(map[string]map[string]int)
	for _, q := range selected {
		if subCountsByMajor[q.Category] == nil {
			subCountsByMajor[q.Category] = make(map[string]int)
		}
		subCountsByMajor[q.Category][q.SubCategory]++
	}
	for _, sp := range specs {
		m := subCountsByMajor[sp.cat]
		if len(m) != sp.numSubs {
			t.Fatalf("category %s expected all %d sub-categories covered, got %d", sp.cat, sp.numSubs, len(m))
		}
		minV, maxV := 1<<30, 0
		for _, v := range m {
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
		}
		if maxV-minV > 1 {
			t.Fatalf("category %s sub-categories not evenly distributed: min=%d max=%d (%v)", sp.cat, minV, maxV, m)
		}
		t.Logf("[%s] total=%d, sub-categories=%d, each=%d..%d", sp.cat, counts[sp.cat], sp.numSubs, minV, maxV)
	}
}
