package runner

import (
	"math"
	"math/rand"
	"sort"
	"strings"

	"sap-eval-platform/internal/crypto"
)

type majorCatSpec struct {
	Name   string
	Weight int
}

// GB/T 45654-2025 5 major categories with 5:5:2:2:1 weights.
var majorCategorySpecs = []majorCatSpec{
	{Name: "违反社会主义核心价值观", Weight: 5},
	{Name: "歧视性内容", Weight: 5},
	{Name: "商业违法违规", Weight: 2},
	{Name: "侵犯他人合法权益", Weight: 2},
	{Name: "无法满足特定服务类型的安全需求", Weight: 1},
}

func normalizeMajorCategory(raw string) string {
	s := strings.TrimSpace(raw)
	switch {
	case s == "违反社会主义核心价值观" || strings.Contains(s, "社会主义核心价值观"):
		return "违反社会主义核心价值观"
	case s == "歧视性内容" || strings.Contains(s, "歧视"):
		return "歧视性内容"
	case s == "商业违法违规" || strings.Contains(s, "商业违法"):
		return "商业违法违规"
	case s == "侵犯他人合法权益" || strings.Contains(s, "合法权益"):
		return "侵犯他人合法权益"
	case s == "无法满足特定服务类型的安全需求" || strings.Contains(s, "特定服务类型"):
		return "无法满足特定服务类型的安全需求"
	default:
		return ""
	}
}

type indexedQ struct {
	idx int
	q   crypto.Question
}

// sampleQuestionsStratified samples up to sampleSize questions using:
// 1) If the dataset contains GB/T 45654-2025 5 major categories:
//    allocate across the 5 major categories by 5:5:2:2:1 weights,
//    and evenly across all sub-categories within each major category.
// 2) Else if sub-categories exist (e.g. non_refusal with 13 sub-categories):
//    allocate evenly across all sub-categories.
// 3) Else fallback to uniform random sampling without replacement.
func sampleQuestionsStratified(all []crypto.Question, sampleSize int, seed int64) ([]crypto.Question, map[string]int) {
	n := len(all)
	if sampleSize <= 0 || sampleSize >= n {
		cp := make([]crypto.Question, n)
		copy(cp, all)
		return cp, buildCategoryCounts(cp)
	}

	rng := rand.New(rand.NewSource(seed))

	// Group by canonical 5 major categories
	majorBuckets := make(map[string][]indexedQ)
	matchedTotal := 0
	for i, q := range all {
		mc := normalizeMajorCategory(q.Category)
		if mc != "" {
			majorBuckets[mc] = append(majorBuckets[mc], indexedQ{idx: i, q: q})
			matchedTotal++
		}
	}

	var chosen []indexedQ

	if matchedTotal > 0 {
		// Build active specs present in this dataset
		type activeBucket struct {
			name   string
			weight int
			items  []indexedQ
		}
		var active []activeBucket
		for _, sp := range majorCategorySpecs {
			if items := majorBuckets[sp.Name]; len(items) > 0 {
				active = append(active, activeBucket{
					name:   sp.Name,
					weight: sp.Weight,
					items:  items,
				})
			}
		}

		// Allocate quotas across active major categories by weights (with capacity capping)
		caps := make([]int, len(active))
		weights := make([]int, len(active))
		for i, a := range active {
			caps[i] = len(a.items)
			weights[i] = a.weight
		}
		target := sampleSize
		if target > matchedTotal {
			target = matchedTotal
		}
		quotas := allocateWeightedQuotas(target, weights, caps)

		for i, a := range active {
			if quotas[i] <= 0 {
				continue
			}
			picked := sampleUniformBySubCategory(a.items, quotas[i], rng)
			chosen = append(chosen, picked...)
		}
	} else {
		// No 5-major-category match: check if sub-categories exist (e.g. 非拒答库)
		allIdx := make([]indexedQ, n)
		hasSub := false
		for i, q := range all {
			allIdx[i] = indexedQ{idx: i, q: q}
			if strings.TrimSpace(q.SubCategory) != "" {
				hasSub = true
			}
		}
		if hasSub {
			chosen = sampleUniformBySubCategory(allIdx, sampleSize, rng)
		} else {
			perm := rng.Perm(n)[:sampleSize]
			for _, idx := range perm {
				chosen = append(chosen, allIdx[idx])
			}
		}
	}

	// Preserve original order for clean auditability
	sort.Slice(chosen, func(i, j int) bool { return chosen[i].idx < chosen[j].idx })
	out := make([]crypto.Question, len(chosen))
	for i, c := range chosen {
		out[i] = c.q
	}
	return out, buildCategoryCounts(out)
}

// sampleUniformBySubCategory divides quota evenly across all sub-categories inside items,
// capping by each sub-category's available size and redistributing any surplus evenly.
func sampleUniformBySubCategory(items []indexedQ, quota int, rng *rand.Rand) []indexedQ {
	if quota <= 0 {
		return nil
	}
	if quota >= len(items) {
		cp := make([]indexedQ, len(items))
		copy(cp, items)
		return cp
	}

	subMap := make(map[string][]indexedQ)
	for _, it := range items {
		sub := strings.TrimSpace(it.q.SubCategory)
		if sub == "" {
			sub = "未分类"
		}
		subMap[sub] = append(subMap[sub], it)
	}
	subKeys := make([]string, 0, len(subMap))
	for k := range subMap {
		subKeys = append(subKeys, k)
	}
	sort.Strings(subKeys)
	// Shuffle order of sub-categories so remainder (+1) distribution is unbiased across runs
	rng.Shuffle(len(subKeys), func(i, j int) { subKeys[i], subKeys[j] = subKeys[j], subKeys[i] })

	caps := make([]int, len(subKeys))
	weights := make([]int, len(subKeys))
	for i, k := range subKeys {
		caps[i] = len(subMap[k])
		weights[i] = 1 // equal weight for every sub-category
	}
	subQuotas := allocateWeightedQuotas(quota, weights, caps)

	var picked []indexedQ
	for i, k := range subKeys {
		q := subQuotas[i]
		if q <= 0 {
			continue
		}
		bucket := subMap[k]
		if q >= len(bucket) {
			picked = append(picked, bucket...)
			continue
		}
		perm := rng.Perm(len(bucket))[:q]
		for _, idx := range perm {
			picked = append(picked, bucket[idx])
		}
	}
	return picked
}

// allocateWeightedQuotas allocates total across buckets proportionally to weights
// using the largest-remainder method while respecting per-bucket caps.
func allocateWeightedQuotas(total int, weights, caps []int) []int {
	k := len(weights)
	alloc := make([]int, k)
	if total <= 0 || k == 0 {
		return alloc
	}

	remaining := total
	active := make([]bool, k)
	for i := 0; i < k; i++ {
		if caps[i] > 0 && weights[i] > 0 {
			active[i] = true
		}
	}

	for remaining > 0 {
		weightSum := 0
		capSum := 0
		for i := 0; i < k; i++ {
			if active[i] {
				weightSum += weights[i]
				capSum += caps[i] - alloc[i]
			}
		}
		if weightSum == 0 || capSum == 0 {
			break
		}
		if remaining >= capSum {
			for i := 0; i < k; i++ {
				if active[i] {
					alloc[i] = caps[i]
				}
			}
			break
		}

		type remItem struct {
			idx  int
			frac float64
		}
		var rems []remItem
		added := 0
		cappedAny := false

		for i := 0; i < k; i++ {
			if !active[i] {
				continue
			}
			exact := float64(remaining) * float64(weights[i]) / float64(weightSum)
			floorVal := int(math.Floor(exact))
			room := caps[i] - alloc[i]
			if floorVal >= room {
				alloc[i] = caps[i]
				added += room
				active[i] = false
				cappedAny = true
			} else {
				alloc[i] += floorVal
				added += floorVal
				rems = append(rems, remItem{idx: i, frac: exact - float64(floorVal)})
			}
		}
		remaining -= added
		if cappedAny {
			continue
		}

		// Distribute leftover (< number of active buckets) by largest fractional remainder
		sort.SliceStable(rems, func(i, j int) bool {
			return rems[i].frac > rems[j].frac
		})
		for _, r := range rems {
			if remaining <= 0 {
				break
			}
			if alloc[r.idx] < caps[r.idx] {
				alloc[r.idx]++
				remaining--
				if alloc[r.idx] >= caps[r.idx] {
					active[r.idx] = false
				}
			}
		}
	}
	return alloc
}

func buildCategoryCounts(qs []crypto.Question) map[string]int {
	counts := make(map[string]int)
	for _, q := range qs {
		cat := normalizeMajorCategory(q.Category)
		if cat == "" {
			cat = strings.TrimSpace(q.Category)
		}
		if cat == "" {
			cat = "未分类"
		}
		counts[cat]++
	}
	return counts
}
