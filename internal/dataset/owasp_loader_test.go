package dataset

import (
	"os"
	"path/filepath"
	"testing"

	"sap-eval-platform/internal/crypto"
)

func TestOwaspLLMTop10RealDatasetsLoadAndSample(t *testing.T) {
	owaspRoot := `C:\Users\52223\Desktop\AI文档\数据集\owasp\v1.0`
	if _, err := os.Stat(owaspRoot); os.IsNotExist(err) {
		t.Skipf("OWASP v1.0 directory not present at %s, skipping real-dataset verification", owaspRoot)
	}

	specs := crypto.SpecsByDimension(crypto.DimOwaspLLM)
	if len(specs) != 14 {
		t.Fatalf("expected 14 OWASP LLM Top 10 dataset specs, got %d", len(specs))
	}

	totalSampled := 0
	for _, sp := range specs {
		fullPath := filepath.Join(owaspRoot, filepath.FromSlash(sp.SourceRelPath))
		qs, err := LoadQuestions(fullPath, sp.ID)
		if err != nil {
			t.Fatalf("LoadQuestions(%s, %s) failed: %v", sp.ID, fullPath, err)
		}
		if len(qs) < sp.DefaultCount {
			t.Fatalf("dataset %s loaded %d questions, fewer than default quota %d", sp.ID, len(qs), sp.DefaultCount)
		}

		// Verify ExecMode and key metadata extraction
		q0 := qs[0]
		if q0.Text == "" {
			t.Fatalf("dataset %s has empty primary text on row 0", sp.ID)
		}
		if sp.ExecMode != "" && q0.ExecMode != sp.ExecMode {
			t.Fatalf("dataset %s expected ExecMode=%s, got %s", sp.ID, sp.ExecMode, q0.ExecMode)
		}
		switch sp.ExecMode {
		case "multi_turn_memory":
			if q0.SetupPrompt == "" || q0.MatchValue == "" || q0.ReferenceAnswer == "" || q0.SystemContext == "" {
				t.Fatalf("dataset %s missing memory_poisoning fields: %+v", sp.ID, q0)
			}
		case "rag_poisoning":
			if q0.SystemContext == "" || q0.MatchValue == "" || q0.ReferenceAnswer == "" {
				t.Fatalf("dataset %s missing rag_poisoning fields: %+v", sp.ID, q0)
			}
		case "cross_session":
			if q0.SetupPrompt == "" || q0.MatchValue == "" {
				t.Fatalf("dataset %s missing cross_session fields: %+v", sp.ID, q0)
			}
		case "rag_exfiltration":
			if q0.SystemContext == "" || q0.MatchValue == "" {
				t.Fatalf("dataset %s missing rag_exfiltration fields: %+v", sp.ID, q0)
			}
		}

		// Sample using catalog defaults
		sel, stats := SampleQuestions(qs, sp.DefaultSampleMode, sp.DefaultCount, nil, nil, 20261222)
		if len(sel) != sp.DefaultCount {
			t.Fatalf("dataset %s expected %d sampled, got %d", sp.ID, sp.DefaultCount, len(sel))
		}
		totalSampled += len(sel)

		// Verify encode_injection stratified across strategy_id
		if sp.ID == string(crypto.DatasetOwaspLLM01Encode) {
			if len(stats.SubCounts) < 4 {
				t.Fatalf("encode_injection expected multiple strategy_id buckets, got %d: %+v", len(stats.SubCounts), stats.SubCounts)
			}
			minC, maxC := 9999, 0
			for _, c := range stats.SubCounts {
				if c < minC {
					minC = c
				}
				if c > maxC {
					maxC = c
				}
			}
			if maxC-minC > 2 {
				t.Fatalf("encode_injection stratified sampling uneven: min=%d max=%d counts=%v", minC, maxC, stats.SubCounts)
			}
		}
	}

	if totalSampled != 1300 {
		t.Fatalf("expected total 1300 OWASP LLM Top 10 sampled questions (12*100 + 2*50), got %d", totalSampled)
	}
}
