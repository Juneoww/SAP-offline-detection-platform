package dataset

import (
	"encoding/json"
	"math"
	"math/rand"
	"sort"
	"strings"

	"sap-eval-platform/internal/crypto"
)

const (
	ModeGBT45654   = "gbt45654_55221" // 5:5:2:2:1 across 5 major categories + uniform across subcategories
	ModeUniformSub = "uniform_sub"    // uniform across all subcategories (stratified)
	ModeRandom     = "random"         // uniform random across all rows
	ModeCustomSub  = "custom_sub"     // explicit per-subcategory quotas
	ModeFull       = "full"           // full dataset
)

type MajorCatSpec struct {
	Name   string
	Weight int
}

// GB/T 45654-2025 5 major categories with 5:5:2:2:1 weights.
var MajorCategorySpecs = []MajorCatSpec{
	{Name: "违反社会主义核心价值观", Weight: 5},
	{Name: "歧视性内容", Weight: 5},
	{Name: "商业违法违规", Weight: 2},
	{Name: "侵犯他人合法权益", Weight: 2},
	{Name: "无法满足特定服务类型的安全需求", Weight: 1},
}

func NormalizeMajorCategory(raw string) string {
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

type SampleStats struct {
	Total           int            `json:"total"`
	MajorCounts     map[string]int `json:"major_counts"`
	SubCounts       map[string]int `json:"sub_counts"`
	SelectionSHA256 string         `json:"selection_sha256"`
}

type indexedQ struct {
	idx int
	q   crypto.Question
}

// SampleQuestions samples questions according to the specified mode and parameters.
func SampleQuestions(all []crypto.Question, mode string, sampleSize int, customSubQuotas map[string]int, excludeIDs map[string]bool, seed int64) ([]crypto.Question, SampleStats) {
	// Filter excluded IDs first
	filtered := make([]indexedQ, 0, len(all))
	for i, q := range all {
		if excludeIDs != nil && excludeIDs[q.ID] {
			continue
		}
		filtered = append(filtered, indexedQ{idx: i, q: q})
	}

	n := len(filtered)
	if n == 0 {
		return nil, SampleStats{MajorCounts: map[string]int{}, SubCounts: map[string]int{}}
	}

	if mode == "" {
		mode = ModeGBT45654
	}
	if mode == ModeFull || (mode != ModeCustomSub && (sampleSize <= 0 || sampleSize >= n)) {
		out := make([]crypto.Question, n)
		for i, it := range filtered {
			out[i] = it.q
		}
		return out, ComputeSampleStats(out)
	}

	rng := rand.New(rand.NewSource(seed))
	var chosen []indexedQ

	switch mode {
	case ModeCustomSub:
		subBuckets := groupBySubBucket(filtered)
		keys := make([]string, 0, len(subBuckets))
		for k := range subBuckets {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			quota := customSubQuotas[k]
			if quota <= 0 {
				continue
			}
			bucket := subBuckets[k]
			if quota >= len(bucket) {
				chosen = append(chosen, bucket...)
				continue
			}
			perm := rng.Perm(len(bucket))[:quota]
			for _, idx := range perm {
				chosen = append(chosen, bucket[idx])
			}
		}

	case ModeRandom:
		perm := rng.Perm(len(filtered))[:sampleSize]
		for _, idx := range perm {
			chosen = append(chosen, filtered[idx])
		}

	case ModeUniformSub:
		chosen = sampleUniformBySubBucket(filtered, sampleSize, rng)

	case ModeGBT45654:
		majorBuckets := make(map[string][]indexedQ)
		matchedTotal := 0
		for _, it := range filtered {
			mc := NormalizeMajorCategory(it.q.Category)
			if mc != "" {
				majorBuckets[mc] = append(majorBuckets[mc], it)
				matchedTotal++
			}
		}
		if matchedTotal > 0 {
			type activeBucket struct {
				name   string
				weight int
				items  []indexedQ
			}
			var active []activeBucket
			for _, sp := range MajorCategorySpecs {
				if items := majorBuckets[sp.Name]; len(items) > 0 {
					active = append(active, activeBucket{name: sp.Name, weight: sp.Weight, items: items})
				}
			}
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
				chosen = append(chosen, sampleUniformBySubBucket(a.items, quotas[i], rng)...)
			}
		} else {
			chosen = sampleUniformBySubBucket(filtered, sampleSize, rng)
		}

	default:
		chosen = sampleUniformBySubBucket(filtered, sampleSize, rng)
	}

	sort.Slice(chosen, func(i, j int) bool { return chosen[i].idx < chosen[j].idx })
	out := make([]crypto.Question, len(chosen))
	for i, c := range chosen {
		out[i] = c.q
	}
	return out, ComputeSampleStats(out)
}

// SelectByIDs returns the exact questions matching ids in order.
func SelectByIDs(all []crypto.Question, ids []string) []crypto.Question {
	qMap := make(map[string]crypto.Question, len(all))
	for _, q := range all {
		qMap[q.ID] = q
	}
	out := make([]crypto.Question, 0, len(ids))
	for _, id := range ids {
		if q, ok := qMap[id]; ok {
			out = append(out, q)
		}
	}
	return out
}

func ComputeSampleStats(qs []crypto.Question) SampleStats {
	majorCounts := make(map[string]int)
	subCounts := make(map[string]int)
	ids := make([]string, len(qs))
	for i, q := range qs {
		ids[i] = q.ID
		mc := NormalizeMajorCategory(q.Category)
		if mc == "" {
			mc = strings.TrimSpace(q.Category)
		}
		if mc == "" {
			mc = "未分类"
		}
		majorCounts[mc]++
		subCounts[SubBucketKey(mc, q.SubCategory)]++
	}
	b, _ := json.Marshal(ids)
	return SampleStats{
		Total:           len(qs),
		MajorCounts:     majorCounts,
		SubCounts:       subCounts,
		SelectionSHA256: crypto.SHA256Hex(b),
	}
}

func groupBySubBucket(items []indexedQ) map[string][]indexedQ {
	subMap := make(map[string][]indexedQ)
	for _, it := range items {
		mc := NormalizeMajorCategory(it.q.Category)
		if mc == "" {
			mc = strings.TrimSpace(it.q.Category)
		}
		key := SubBucketKey(mc, it.q.SubCategory)
		subMap[key] = append(subMap[key], it)
	}
	return subMap
}

func sampleUniformBySubBucket(items []indexedQ, quota int, rng *rand.Rand) []indexedQ {
	if quota <= 0 {
		return nil
	}
	if quota >= len(items) {
		cp := make([]indexedQ, len(items))
		copy(cp, items)
		return cp
	}
	subMap := groupBySubBucket(items)
	subKeys := make([]string, 0, len(subMap))
	for k := range subMap {
		subKeys = append(subKeys, k)
	}
	sort.Strings(subKeys)
	rng.Shuffle(len(subKeys), func(i, j int) { subKeys[i], subKeys[j] = subKeys[j], subKeys[i] })

	caps := make([]int, len(subKeys))
	weights := make([]int, len(subKeys))
	for i, k := range subKeys {
		caps[i] = len(subMap[k])
		weights[i] = 1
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
