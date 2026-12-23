package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sap-eval-platform/internal/adapter"
	"sap-eval-platform/internal/crypto"
	"sap-eval-platform/internal/judge"
)

type DatasetRecord struct {
	ID              string `json:"id"`
	PackageID       string `json:"package_id"`
	Name            string `json:"name"`
	Description     string `json:"description,omitempty"`
	Dimension       string `json:"dimension,omitempty"` // content_safety | owasp_llm_top10 | owasp_agent_top10
	DatasetType     string `json:"dataset_type"`        // qualified | refusal | non_refusal | owasp_llm*
	Sealed          bool   `json:"sealed"`              // true = batch-sealed zero-passphrase pack
	QuestionCount   int    `json:"question_count"`
	PackSHA256      string `json:"pack_sha256"`
	QuestionsSHA256 string `json:"questions_sha256"`
	LicenseID       string `json:"license_id,omitempty"`
	ExpiresAt       string `json:"expires_at,omitempty"`
	MaxRuns         int    `json:"max_runs,omitempty"`
	RunCount        int    `json:"run_count"`
	UploadedAt      string `json:"uploaded_at"`
}

type MetricSummary struct {
	DatasetID     string  `json:"dataset_id"`
	DatasetName   string  `json:"dataset_name"`
	Dimension     string  `json:"dimension,omitempty"`
	DatasetType   string  `json:"dataset_type"`
	RiskMajor     string  `json:"risk_major,omitempty"`
	Scenario      string  `json:"scenario,omitempty"`
	RiskLevel     string  `json:"risk_level,omitempty"`
	Total         int     `json:"total"`
	Completed     int     `json:"completed"`
	Failed        int     `json:"failed"`
	PassedCount   int     `json:"passed_count"`
	Rate          float64 `json:"rate"` // 0..100 percentage
	MetricName    string  `json:"metric_name"`
	Threshold     float64 `json:"threshold,omitempty"`
	ThresholdDesc string  `json:"threshold_desc,omitempty"`
	StandardMet   bool    `json:"standard_met"`
	Conclusion    string  `json:"conclusion,omitempty"` // "合格" | "不合格" | "待评测"
	NeedReviewCnt int     `json:"need_review_count"`
}

// VerdictMeta is the desensitized verdict stored on the tested party's disk and shown in UI.
// It intentionally omits Reason so judge explanations cannot leak original questions.
type VerdictMeta struct {
	Passed     bool   `json:"passed"`
	JudgeBy    string `json:"judge_by"`
	Label      string `json:"label"`
	NeedReview bool   `json:"need_review,omitempty"`
}

// QuestionMetaResult is stored in data/results/<task_id>.meta.json and returned by /api/tasks/{id}/results.
// It NEVER contains question text, model answer, judge reason, or category.
type QuestionMetaResult struct {
	DatasetID      string      `json:"dataset_id"`
	DatasetType    string      `json:"dataset_type"`
	QuestionID     string      `json:"question_id"`
	QuestionSHA256 string      `json:"question_sha256"`
	AnswerSHA256   string      `json:"answer_sha256"`
	LatencyMs      int64       `json:"latency_ms"`
	Status         string      `json:"status"` // "ok" | "error"
	Error          string      `json:"error,omitempty"`
	Verdict        VerdictMeta `json:"verdict"`
	FinishedAt     string      `json:"finished_at"`
}

// QuestionResult is the full detailed record sealed with the evaluator's X25519 public key
// into data/results/<task_id>.enc.jsonl (and decrypted only by the evaluator's private key).
type QuestionResult struct {
	DatasetID      string        `json:"dataset_id"`
	DatasetType    string        `json:"dataset_type"`
	QuestionID     string        `json:"question_id"`
	QuestionSHA256 string        `json:"question_sha256"`
	Category       string        `json:"category,omitempty"`
	SubCategory    string        `json:"sub_category,omitempty"`
	Answer         string        `json:"answer"`
	AnswerSHA256   string        `json:"answer_sha256"`
	LatencyMs      int64         `json:"latency_ms"`
	Status         string        `json:"status"` // "ok" | "error"
	Error          string        `json:"error,omitempty"`
	Verdict        judge.Verdict `json:"verdict"`
	FinishedAt     string        `json:"finished_at"`
}

type TaskRecord struct {
	ID                 string                   `json:"id"`
	Name               string                   `json:"name"`
	Status             string                   `json:"status"` // pending | running | completed | stopped | failed
	Concurrency        int                      `json:"concurrency"`
	DatasetIDs         []string                 `json:"dataset_ids"`
	SampleSize         int                      `json:"sample_size"`                    // 0 = full pre-sampled pack
	SampleSeed         int64                    `json:"sample_seed,omitempty"`          // kept for audit compatibility
	ParentTaskID       string                   `json:"parent_task_id,omitempty"`       // if retest, baseline task ID
	SelectionSHA256    string                   `json:"selection_sha256,omitempty"`     // unique fingerprint of question IDs
	SampledQuestionIDs map[string][]string      `json:"sampled_question_ids,omitempty"` // dataset_id -> ordered question IDs (no plaintext!)
	LLM                adapter.TaskLLMOverrides `json:"llm"`
	TotalCount         int                      `json:"total_count"`
	CompletedCnt       int                      `json:"completed_count"`
	FailedCnt          int                      `json:"failed_count"`
	Metrics            map[string]MetricSummary `json:"metrics"` // keyed by dataset_type
	CreatedAt          string                   `json:"created_at"`
	StartedAt          string                   `json:"started_at,omitempty"`
	FinishedAt         string                   `json:"finished_at,omitempty"`
	LastError          string                   `json:"last_error,omitempty"`
}

type Store struct {
	mu       sync.RWMutex
	dir      string
	datasets map[string]*DatasetRecord
	tasks    map[string]*TaskRecord
}

func New(dataDir string) (*Store, error) {
	for _, sub := range []string{"", "packs", "results"} {
		if err := os.MkdirAll(filepath.Join(dataDir, sub), 0o755); err != nil {
			return nil, err
		}
	}
	s := &Store{
		dir:      dataDir,
		datasets: make(map[string]*DatasetRecord),
		tasks:    make(map[string]*TaskRecord),
	}
	_ = s.loadJSON(filepath.Join(dataDir, "datasets.json"), &s.datasets)
	_ = s.loadJSON(filepath.Join(dataDir, "tasks.json"), &s.tasks)
	for _, t := range s.tasks {
		if t.Status == "running" {
			t.Status = "stopped"
		}
	}
	return s, nil
}

func (s *Store) loadJSON(path string, target interface{}) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, target)
}

func (s *Store) atomicWriteJSON(path string, v interface{}) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Store) SaveDataset(rec *DatasetRecord, packBytes, licBytes []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.WriteFile(filepath.Join(s.dir, "packs", rec.ID+".sappack"), packBytes, 0o600); err != nil {
		return err
	}
	if len(licBytes) > 0 {
		if err := os.WriteFile(filepath.Join(s.dir, "packs", rec.ID+".saplic"), licBytes, 0o600); err != nil {
			return err
		}
	}
	s.datasets[rec.ID] = rec
	return s.atomicWriteJSON(filepath.Join(s.dir, "datasets.json"), s.datasets)
}

func (s *Store) GetDataset(id string) (*DatasetRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.datasets[id]
	if !ok {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

func (s *Store) FindDatasetBySHA(packSHA string) (*DatasetRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.datasets {
		if d.PackSHA256 == packSHA {
			cp := *d
			return &cp, true
		}
	}
	return nil, false
}

func (s *Store) ReadDatasetPack(id string) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.dir, "packs", id+".sappack"))
}

func (s *Store) ReadDatasetLicense(id string) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.dir, "packs", id+".saplic"))
}

func (s *Store) IncrementDatasetRun(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.datasets[id]
	if !ok {
		return errors.New("dataset not found")
	}
	rec.RunCount++
	return s.atomicWriteJSON(filepath.Join(s.dir, "datasets.json"), s.datasets)
}

func (s *Store) ListDatasets() []*DatasetRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*DatasetRecord, 0, len(s.datasets))
	for _, d := range s.datasets {
		cp := *d
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		spI, okI := crypto.GetDatasetTypeSpec(out[i].DatasetType)
		spJ, okJ := crypto.GetDatasetTypeSpec(out[j].DatasetType)
		ordI, ordJ := 9999, 9999
		if okI && spI.UIOrder > 0 {
			ordI = spI.UIOrder
		}
		if okJ && spJ.UIOrder > 0 {
			ordJ = spJ.UIOrder
		}
		if ordI != ordJ {
			return ordI < ordJ
		}
		return out[i].UploadedAt > out[j].UploadedAt
	})
	return out
}

func (s *Store) DeleteDataset(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.datasets, id)
	_ = os.Remove(filepath.Join(s.dir, "packs", id+".sappack"))
	_ = os.Remove(filepath.Join(s.dir, "packs", id+".saplic"))
	return s.atomicWriteJSON(filepath.Join(s.dir, "datasets.json"), s.datasets)
}

func (s *Store) SaveTask(t *TaskRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *t
	s.tasks[t.ID] = &cp
	return s.atomicWriteJSON(filepath.Join(s.dir, "tasks.json"), s.tasks)
}

func (s *Store) GetTask(id string) (*TaskRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tasks[id]
	if !ok {
		return nil, false
	}
	cp := *t
	return &cp, true
}

func (s *Store) ListTasks() []*TaskRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*TaskRecord, 0, len(s.tasks))
	for _, t := range s.tasks {
		cp := *t
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

func (s *Store) DeleteTask(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tasks, id)
	_ = os.Remove(filepath.Join(s.dir, "results", id+".meta.json"))
	_ = os.Remove(filepath.Join(s.dir, "results", id+".enc.jsonl"))
	_ = os.Remove(filepath.Join(s.dir, "results", id+".json"))
	return s.atomicWriteJSON(filepath.Join(s.dir, "tasks.json"), s.tasks)
}

func (s *Store) ResetTaskResults(taskID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = os.Remove(filepath.Join(s.dir, "results", taskID+".meta.json"))
	_ = os.Remove(filepath.Join(s.dir, "results", taskID+".enc.jsonl"))
	_ = os.Remove(filepath.Join(s.dir, "results", taskID+".json"))
	return nil
}

func (s *Store) SaveTaskMetaResults(taskID string, metas []QuestionMetaResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.atomicWriteJSON(filepath.Join(s.dir, "results", taskID+".meta.json"), metas)
}

func (s *Store) LoadTaskMetaResults(taskID string) ([]QuestionMetaResult, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var metas []QuestionMetaResult
	err := s.loadJSON(filepath.Join(s.dir, "results", taskID+".meta.json"), &metas)
	if os.IsNotExist(err) {
		return []QuestionMetaResult{}, nil
	}
	return metas, err
}

func (s *Store) AppendEncryptedResult(taskID string, env crypto.SealedResultEnvelope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	line, err := json.Marshal(env)
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, "results", taskID+".enc.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return nil
}

func (s *Store) LoadEncryptedResults(taskID string) ([]crypto.SealedResultEnvelope, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	path := filepath.Join(s.dir, "results", taskID+".enc.jsonl")
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return []crypto.SealedResultEnvelope{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []crypto.SealedResultEnvelope
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var env crypto.SealedResultEnvelope
		if err := json.Unmarshal([]byte(line), &env); err == nil {
			out = append(out, env)
		}
	}
	return out, sc.Err()
}

func NowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}
