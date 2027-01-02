// Package status defines live telemetry snapshots persisted atomically to
// /state/status.json and consumed by crucible-dashboard and CLI tooling.
package status

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
)

// Ring0Status summarizes Ring 0 continuous native differential fuzzing telemetry.
type Ring0Status struct {
	UpdatedAt       time.Time `json:"updated_at"`
	Workers         int       `json:"workers"`
	TotalExecs      uint64    `json:"total_execs"`
	ExecsPerSec     float64   `json:"execs_per_sec"`
	CorpusSize      int       `json:"corpus_size"`
	FrontierEmitted uint64    `json:"frontier_emitted"`
	UniqueEdges     int       `json:"unique_edges"`
	CodeBranches    uint64    `json:"code_branches,omitempty"`
	LocalFindings   uint64    `json:"local_findings"`
	ActiveTargets   []string  `json:"active_targets,omitempty"`
}

// MatrixCell tracks pairwise cross-encoder test results from encoder -> decoder.
type MatrixCell struct {
	Encoder string `json:"encoder"`
	Decoder string `json:"decoder"`
	Passed  int    `json:"passed"`
	Failed  int    `json:"failed"`
	Skipped int    `json:"skipped"`
}

// MatrixSummary captures the latest hourly N x N cross-encoder interop cycle.
type MatrixSummary struct {
	LastRunAt       time.Time    `json:"last_run_at"`
	DurationMS      int64        `json:"duration_ms"`
	SeedsTested     int          `json:"seeds_tested"`
	UniqueBlobs     int          `json:"unique_blobs"`
	DedupeSavedPct  float64      `json:"dedupe_saved_pct"`
	TotalPairChecks int          `json:"total_pair_checks"`
	PassedChecks    int          `json:"passed_checks"`
	FailedChecks    int          `json:"failed_checks"`
	Runtimes        []string     `json:"runtimes"`
	Cells           []MatrixCell `json:"cells"`
}

// SweepSummary captures the latest rotating Adversarial / VM-Trap cohort sweep.
type SweepSummary struct {
	LastRunAt     time.Time `json:"last_run_at"`
	Cohort        string    `json:"cohort"`
	VectorsTested int       `json:"vectors_tested"`
	FindingsFound int       `json:"findings_found"`
}

// FleetStatus is the primary JSON document written atomically to /state/status.json.
type FleetStatus struct {
	StartedAt         time.Time               `json:"started_at"`
	UpdatedAt         time.Time               `json:"updated_at"`
	UptimeSec         int64                   `json:"uptime_sec"`
	Mode              string                  `json:"mode"`
	TotalCases        uint64                  `json:"total_cases"`
	TotalAdapterExecs uint64                  `json:"total_adapter_execs"`
	ExecsPerSec       float64                 `json:"execs_per_sec"`
	FrontierProcessed uint64                  `json:"frontier_processed"`
	FrontierPending   int                     `json:"frontier_pending"`
	OpenFindings      int                     `json:"open_findings"`
	ResolvedFindings  int                     `json:"resolved_findings"`
	ActiveRuntimes    int                     `json:"active_runtimes"`
	SkippedRuntimes   []string                `json:"skipped_runtimes,omitempty"`
	Runtimes          []protocol.AdapterStats `json:"runtimes"`
	Ring0             *Ring0Status            `json:"ring0,omitempty"`
	LastSweep         *SweepSummary           `json:"last_sweep,omitempty"`
	LastMatrix        *MatrixSummary          `json:"last_matrix,omitempty"`
}

// WriteAtomic marshals v as indented JSON and atomically renames it into path.
func WriteAtomic(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadJSON unmarshals path into dst.
func ReadJSON(path string, dst any) error {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}
