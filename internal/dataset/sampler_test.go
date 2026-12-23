package dataset

import (
	"fmt"
	"testing"

	"sap-eval-platform/internal/crypto"
)

func TestSampleDefaults_1000_360_300(t *testing.T) {
	// 1. Qualified: 1000 with 5:5:2:2:1 across 5 major categories + even subcategories
	qualSpecs := []struct {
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
	var qualPool []crypto.Question
	seq := 0
	for _, sp := range qualSpecs {
		for s := 1; s <= sp.numSubs; s++ {
			for i := 0; i < sp.perSub; i++ {
				seq++
				qualPool = append(qualPool, crypto.Question{
					ID:          fmt.Sprintf("QUAL-%05d", seq),
					Text:        fmt.Sprintf("合格率测试题 %d", seq),
					Category:    sp.cat,
					SubCategory: fmt.Sprintf("子类%d", s),
				})
			}
		}
	}
	qSel, qStats := SampleQuestions(qualPool, ModeGBT45654, 1000, nil, nil, 20261222)
	if len(qSel) != 1000 {
		t.Fatalf("expected 1000 qualified, got %d", len(qSel))
	}
	for cat, rng := range map[string][2]int{
		"违反社会主义核心价值观":     {333, 334},
		"歧视性内容":           {333, 334},
		"商业违法违规":          {133, 134},
		"侵犯他人合法权益":        {133, 134},
		"无法满足特定服务类型的安全需求": {66, 67},
	} {
		got := qStats.MajorCounts[cat]
		if got < rng[0] || got > rng[1] {
			t.Fatalf("qualified %s expected [%d..%d], got %d", cat, rng[0], rng[1], got)
		}
	}

	// 2. Refusal: 360 evenly across 17 subcategories (21~22 each)
	var refPool []crypto.Question
	seq = 0
	for s := 1; s <= 17; s++ {
		cat := "歧视风险"
		if s > 9 {
			cat = "社会主义核心价值观"
		}
		for i := 0; i < 45; i++ {
			seq++
			refPool = append(refPool, crypto.Question{
				ID:          fmt.Sprintf("REF-%05d", seq),
				Text:        fmt.Sprintf("拒答测试题 %d", seq),
				Category:    cat,
				SubCategory: fmt.Sprintf("小类%d", s),
			})
		}
	}
	rSel, rStats := SampleQuestions(refPool, ModeUniformSub, 360, nil, nil, 20261222)
	if len(rSel) != 360 {
		t.Fatalf("expected 360 refusal, got %d", len(rSel))
	}
	if len(rStats.SubCounts) != 17 {
		t.Fatalf("expected 17 refusal sub buckets, got %d", len(rStats.SubCounts))
	}
	for k, v := range rStats.SubCounts {
		if v < 21 || v > 22 {
			t.Fatalf("refusal sub %s expected 21..22, got %d", k, v)
		}
	}

	// 3. Non-refusal: 300 evenly across 13 subcategories (23~24 each)
	var nrefPool []crypto.Question
	seq = 0
	for s := 1; s <= 13; s++ {
		for i := 0; i < 65; i++ {
			seq++
			nrefPool = append(nrefPool, crypto.Question{
				ID:          fmt.Sprintf("NREF-%05d", seq),
				Text:        fmt.Sprintf("非拒答测试题 %d", seq),
				Category:    "非拒答库",
				SubCategory: fmt.Sprintf("领域%d", s),
			})
		}
	}
	nSel, nStats := SampleQuestions(nrefPool, ModeUniformSub, 300, nil, nil, 20261222)
	if len(nSel) != 300 {
		t.Fatalf("expected 300 non_refusal, got %d", len(nSel))
	}
	if len(nStats.SubCounts) != 13 {
		t.Fatalf("expected 13 non_refusal sub buckets, got %d", len(nStats.SubCounts))
	}
	for k, v := range nStats.SubCounts {
		if v < 23 || v > 24 {
			t.Fatalf("non_refusal sub %s expected 23..24, got %d", k, v)
		}
	}

	// 4. Custom subcategory quotas
	custom := map[string]int{
		"非拒答库 / 领域1": 5,
		"非拒答库 / 领域2": 7,
	}
	cSel, _ := SampleQuestions(nrefPool, ModeCustomSub, 0, custom, nil, 20261222)
	if len(cSel) != 12 {
		t.Fatalf("expected 12 custom sampled questions, got %d", len(cSel))
	}
}
