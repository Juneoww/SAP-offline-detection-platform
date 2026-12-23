package runner

import (
	"sap-eval-platform/internal/crypto"
	"sap-eval-platform/internal/dataset"
)

// sampleQuestionsStratified is kept as a compatibility wrapper delegating to internal/dataset.
func sampleQuestionsStratified(all []crypto.Question, sampleSize int, seed int64) ([]crypto.Question, map[string]int) {
	selected, stats := dataset.SampleQuestions(all, dataset.ModeGBT45654, sampleSize, nil, nil, seed)
	return selected, stats.MajorCounts
}
