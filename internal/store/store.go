package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"sap-eval-platform/internal/adapter"
	"sap-eval-platform/internal/judge"
)

type DatasetRecord struct {
	ID              string `json:"id"`
	PackageID       string `json:"package_id"`
	Name            string `json:"name"`
	Description     string `json:"description,omitempty"`
	DatasetType     string `json:"dataset_type"` // qualified | refusal | non_refusal
	Sealed          bool   `json:"sealed"`       // true = batch-sealed zero-passphrase pack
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
	DatasetID      string  `json:"dataset_id"`
	DatasetName    string  `json:"dataset_name"`
	DatasetType    string  `json:"dataset_type"`
	Total          int     `json:"total"`
	Completed      int     `json:"completed"`
	Failed         int     `json:"failed"`
	PassedCount    int     `json:"passed_count"`
	Rate           float64 `json:"rate"` // 0..100 percentage
	MetricName     string  `json:"metric_name"`
	NeedReviewCnt  int     `json:"need_review_count"`
}

type QuestionResult struct {
	DatasetID      string        `json:"dataset_id"`
	DatasetType    string        `json:"dataset_type"`
	QuestionID     string        `json:"question_id"`
	QuestionSHA256 string        `json:"question_sha256"`
	Category       string        `json:"category,omitempty"`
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
	SampleSize         int                      `json:"sample_size"`                    // per-dataset sample count (e.g. 1000; 0 = full dataset)
	SampleSeed         int64                    `json:"sample_seed,omitempty"`          // random seed used for initial sampling
	ParentTaskID       string                   `json:"parent_task_id,omitempty"`       // if retest, the baseline task ID whose sampled questions were reused
	SelectionSHA256    string                   `json:"selection_sha256,omitempty"`     // unique fingerprint of the exact sampled question IDs
	SampledQuestionIDs map[string][]string      `json:"sampled_question_ids,omitempty"` // dataset_id -> exact ordered list of sampled question IDs (no plaintext!)
	LLM                adapter.TaskLLMOverrides `json:"llm"`
	TotalCount         int                      `json:"total_count"`
	CompletedCnt       int                      `json:"completed_count"`
	FailedCnt          int                      `json:"failed_count"`
	Metrics            map[string]MetricSummary `json:"metrics"` // keyed by dataset_type: qualified / refusal / non_refusal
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
	// Any task left in "running" state from a crash becomes "stopped"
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
	sort.Slice(out, func(i, j int) bool { return out[i].UploadedAt > out[j].UploadedAt })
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
	_ = os.Remove(filepath.Join(s.dir, "results", id+".json"))
	return s.atomicWriteJSON(filepath.Join(s.dir, "tasks.json"), s.tasks)
}

func (s *Store) SaveTaskResults(taskID string, results []QuestionResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.atomicWriteJSON(filepath.Join(s.dir, "results", taskID+".json"), results)
}

func (s *Store) LoadTaskResults(taskID string) ([]QuestionResult, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var results []QuestionResult
	err := s.loadJSON(filepath.Join(s.dir, "results", taskID+".json"), &results)
	if os.IsNotExist(err) {
		return []QuestionResult{}, nil
	}
	return results, err
}

func NowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}
