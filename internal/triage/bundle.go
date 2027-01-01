package triage

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/oracle"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
)

// Manifest is written to state/findings/<fingerprint>/manifest.json.
type Manifest struct {
	Fingerprint      string                       `json:"fingerprint"`
	DiscoveredAt     time.Time                    `json:"discovered_at"`
	Kind             oracle.DisagreementKind      `json:"kind"`
	Category         string                       `json:"category"`
	TestName         string                       `json:"test_name"`
	MessageType      string                       `json:"message_type"`
	Tier             string                       `json:"tier"`
	TierID           uint32                       `json:"tier_id"`
	Detail           string                       `json:"detail"`
	FirstDiffPath    string                       `json:"first_diff_path,omitempty"`
	DisagreePair     [2]string                    `json:"disagree_pair,omitempty"`
	Accepting        []string                     `json:"accepting,omitempty"`
	Rejecting        []string                     `json:"rejecting,omitempty"`
	Crashing         []string                     `json:"crashing,omitempty"`
	OriginalBytes    int                          `json:"original_bytes"`
	MinimizedBytes   int                          `json:"minimized_bytes"`
	InputHex         string                       `json:"input_hex"`
	Request          *protocol.ConformanceRequest `json:"request"`
	JSONDiffs        map[string]string            `json:"json_diffs,omitempty"`
	RepoSHAs         map[string]string            `json:"repo_shas,omitempty"`
	ResolvedAt       *time.Time                   `json:"resolved_at,omitempty"`
	ResolvedReason   string                       `json:"resolved_reason,omitempty"`
	ResolvedRepoSHAs map[string]string            `json:"resolved_repo_shas,omitempty"`
}

// MatrixEntry is a per-runtime row in state/findings/<fingerprint>/matrix.json.
type MatrixEntry struct {
	Runtime        string `json:"runtime"`
	Cohort         string `json:"cohort,omitempty"`
	Status         string `json:"status"` // accept, reject, skip, crash, timeout, runtime_error
	DurationUS     int64  `json:"duration_us"`
	ExitCode       int    `json:"exit_code,omitempty"`
	Signal         string `json:"signal,omitempty"`
	ParseError     string `json:"parse_error,omitempty"`
	SerializeError string `json:"serialize_error,omitempty"`
	RuntimeError   string `json:"runtime_error,omitempty"`
	Skipped        string `json:"skipped,omitempty"`
	JSONPayload    string `json:"json_payload,omitempty"`
	WireOutputHex  string `json:"wire_output_hex,omitempty"`
	Stderr         string `json:"stderr,omitempty"`
}

// FindingBundle bundles a finding's manifest and runtime matrix for API responses.
type FindingBundle struct {
	Manifest Manifest      `json:"manifest"`
	Matrix   []MatrixEntry `json:"matrix"`
	ReproSH  string        `json:"repro_sh,omitempty"`
}

// Bundle is an alias for FindingBundle.
type Bundle = FindingBundle

// Store persists deduplicated findings under <stateDir>/findings/<fingerprint>/
// and moves verified-fixed findings to <stateDir>/resolved/<fingerprint>/.
type Store struct {
	stateDir    string
	findingsDir string
	resolvedDir string
	reposDir    string
	notifier    *Notifier

	mu       sync.Mutex
	seen     map[string]bool
	resolved map[string]bool
}

// NewStore initializes a finding store and loads any existing fingerprints on disk
// so restarts never re-alert on already-triaged issues.
func NewStore(stateDir, reposDir string, notifier *Notifier) (*Store, error) {
	fdir := filepath.Join(stateDir, "findings")
	rdir := filepath.Join(stateDir, "resolved")
	if err := os.MkdirAll(fdir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		stateDir:    stateDir,
		findingsDir: fdir,
		resolvedDir: rdir,
		reposDir:    reposDir,
		notifier:    notifier,
		seen:        make(map[string]bool),
		resolved:    make(map[string]bool),
	}
	if entries, err := os.ReadDir(fdir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				s.seen[e.Name()] = true
			}
		}
	}
	if entries, err := os.ReadDir(rdir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				s.resolved[e.Name()] = true
			}
		}
	}
	return s, nil
}

// Has reports whether fingerprint has already been recorded as an open finding.
func (s *Store) Has(fingerprint string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[fingerprint]
}

// Count returns the number of unique open findings.
func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seen)
}

// ResolvedCount returns the number of unique resolved findings.
func (s *Store) ResolvedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.resolved)
}

// ListOpen loads all open finding bundles from disk sorted newest first.
func (s *Store) ListOpen() ([]*Bundle, error) {
	s.mu.Lock()
	fps := make([]string, 0, len(s.seen))
	for fp := range s.seen {
		fps = append(fps, fp)
	}
	s.mu.Unlock()

	bundles := make([]*Bundle, 0, len(fps))
	for _, fp := range fps {
		b, err := LoadFinding(s.stateDir, fp)
		if err != nil {
			continue
		}
		bundles = append(bundles, b)
	}
	sort.Slice(bundles, func(i, j int) bool {
		if bundles[i].Manifest.DiscoveredAt.Equal(bundles[j].Manifest.DiscoveredAt) {
			return bundles[i].Manifest.Fingerprint < bundles[j].Manifest.Fingerprint
		}
		return bundles[i].Manifest.DiscoveredAt.After(bundles[j].Manifest.DiscoveredAt)
	})
	return bundles, nil
}

// Resolve marks an open finding as resolved, updates its manifest.json with
// resolution metadata and current repo SHAs, moves its bundle directory from
// state/findings/<fp>/ to state/resolved/<fp>/, and updates in-memory counters.
func (s *Store) Resolve(fingerprint string, reason string) error {
	if fingerprint == "" || strings.ContainsAny(fingerprint, "/\\.") {
		return fmt.Errorf("invalid fingerprint %q", fingerprint)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	srcDir := filepath.Join(s.findingsDir, fingerprint)
	manifestPath := filepath.Join(srcDir, "manifest.json")
	rawM, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read open finding %s: %w", fingerprint, err)
	}
	var m Manifest
	if err := json.Unmarshal(rawM, &m); err != nil {
		return fmt.Errorf("parse manifest %s: %w", fingerprint, err)
	}

	now := time.Now().UTC()
	m.ResolvedAt = &now
	m.ResolvedReason = reason
	m.ResolvedRepoSHAs = CollectRepoSHAs(s.reposDir)

	if err := writeJSONFile(manifestPath, m); err != nil {
		return fmt.Errorf("update manifest %s: %w", fingerprint, err)
	}
	if err := os.MkdirAll(s.resolvedDir, 0o755); err != nil {
		return fmt.Errorf("mkdir resolved dir: %w", err)
	}
	dstDir := filepath.Join(s.resolvedDir, fingerprint)
	if err := os.RemoveAll(dstDir); err != nil {
		return fmt.Errorf("prepare resolved dir %s: %w", fingerprint, err)
	}
	if err := os.Rename(srcDir, dstDir); err != nil {
		return fmt.Errorf("move finding %s to resolved: %w", fingerprint, err)
	}

	delete(s.seen, fingerprint)
	s.resolved[fingerprint] = true
	return nil
}

// Save writes a brand-new finding bundle to disk and fires webhook notifications.
// Returns (fingerprint, isNew, error). Duplicate fingerprints are ignored cleanly.
func (s *Store) Save(cand *oracle.FindingCandidate, minimized []byte) (string, bool, error) {
	fp := ComputeFingerprint(cand)

	s.mu.Lock()
	if s.seen[fp] {
		s.mu.Unlock()
		return fp, false, nil
	}
	s.seen[fp] = true
	s.mu.Unlock()

	if minimized == nil {
		minimized = cand.Input
	}
	hexStr := hex.EncodeToString(minimized)

	dir := filepath.Join(s.findingsDir, fp)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fp, false, err
	}

	reqSnapshot := &protocol.ConformanceRequest{
		TestName:               cand.TestName,
		MessageType:            cand.MessageType,
		Tier:                   uint32(cand.Tier),
		RequestedOutputFormat:  uint32(protocol.WireFormatOmniBuf),
		OmniBufPayload:         minimized,
		SelfDescribing:         cand.SelfDescrib,
		TestOpaqueSplice:       cand.SpliceGrow,
		TestOpaqueSpliceShrink: cand.SpliceShrink,
	}
	if cand.Tier == protocol.TestTierBlind {
		reqSnapshot.RequestedOutputFormat = uint32(protocol.WireFormatJSON)
	}

	manifest := Manifest{
		Fingerprint:    fp,
		DiscoveredAt:   time.Now().UTC(),
		Kind:           cand.Kind,
		Category:       cand.Category,
		TestName:       cand.TestName,
		MessageType:    cand.MessageType,
		Tier:           cand.Tier.String(),
		TierID:         uint32(cand.Tier),
		Detail:         cand.Detail,
		FirstDiffPath:  cand.FirstDiffPath,
		DisagreePair:   cand.DisagreePair,
		Accepting:      cand.Accepting,
		Rejecting:      cand.Rejecting,
		Crashing:       cand.Crashing,
		OriginalBytes:  len(cand.Input),
		MinimizedBytes: len(minimized),
		InputHex:       hexStr,
		Request:        reqSnapshot,
		JSONDiffs:      cand.JSONDiffs,
		RepoSHAs:       CollectRepoSHAs(s.reposDir),
	}

	matrixEntries := buildMatrixEntries(cand.Results)
	reproScript := buildReproScript(fp, &manifest)

	if err := os.WriteFile(filepath.Join(dir, "input.bin"), minimized, 0o644); err != nil {
		return fp, false, err
	}
	if err := os.WriteFile(filepath.Join(dir, "input.hex"), []byte(hexStr+"\n"), 0o644); err != nil {
		return fp, false, err
	}
	if err := writeJSONFile(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		return fp, false, err
	}
	if err := writeJSONFile(filepath.Join(dir, "matrix.json"), matrixEntries); err != nil {
		return fp, false, err
	}
	if err := os.WriteFile(filepath.Join(dir, "repro.sh"), []byte(reproScript), 0o755); err != nil {
		return fp, false, err
	}

	if s.notifier != nil {
		go s.notifier.Notify(&manifest)
	}
	return fp, true, nil
}

// ListFindings loads all persisted open finding manifests sorted newest first.
func ListFindings(stateDir string) ([]Manifest, error) {
	return listManifestsInDir(filepath.Join(stateDir, "findings"))
}

// ListResolved loads all resolved finding manifests sorted newest first.
func ListResolved(stateDir string) ([]Manifest, error) {
	return listManifestsInDir(filepath.Join(stateDir, "resolved"))
}

func listManifestsInDir(dir string) ([]Manifest, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Manifest{}, nil
		}
		return nil, err
	}
	out := make([]Manifest, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name(), "manifest.json"))
		if err != nil {
			continue
		}
		var m Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].DiscoveredAt.After(out[j].DiscoveredAt)
	})
	return out, nil
}

// LoadFinding loads a single finding's full manifest, matrix, and repro.sh script.
func LoadFinding(stateDir, fingerprint string) (*FindingBundle, error) {
	if strings.ContainsAny(fingerprint, "/\\.") {
		return nil, fmt.Errorf("invalid fingerprint %q", fingerprint)
	}
	dir := filepath.Join(stateDir, "findings", fingerprint)
	rawM, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var b FindingBundle
	if err := json.Unmarshal(rawM, &b.Manifest); err != nil {
		return nil, err
	}
	if rawMat, err := os.ReadFile(filepath.Join(dir, "matrix.json")); err == nil {
		_ = json.Unmarshal(rawMat, &b.Matrix)
	}
	if rawRepro, err := os.ReadFile(filepath.Join(dir, "repro.sh")); err == nil {
		b.ReproSH = string(rawRepro)
	}
	return &b, nil
}

func buildMatrixEntries(results []*protocol.ExecResult) []MatrixEntry {
	out := make([]MatrixEntry, 0, len(results))
	for _, r := range results {
		if r == nil {
			continue
		}
		e := MatrixEntry{
			Runtime:    r.Runtime,
			Cohort:     r.Cohort,
			DurationUS: r.Duration.Microseconds(),
			ExitCode:   r.ExitCode,
			Signal:     r.Signal,
			Stderr:     r.Stderr,
		}
		switch {
		case r.Crashed:
			e.Status = "crash"
		case r.TimedOut:
			e.Status = "timeout"
		case r.Response == nil:
			e.Status = "error"
		case r.Response.RuntimeError != "":
			e.Status = "runtime_error"
			e.RuntimeError = r.Response.RuntimeError
		case r.Response.Skipped != "":
			e.Status = "skip"
			e.Skipped = r.Response.Skipped
		case r.Response.ParseError != "" || r.Response.SerializeError != "":
			e.Status = "reject"
			e.ParseError = r.Response.ParseError
			e.SerializeError = r.Response.SerializeError
		default:
			e.Status = "accept"
			e.JSONPayload = r.Response.JSONPayload
			if len(r.Response.OmniBufPayload) > 0 {
				e.WireOutputHex = hex.EncodeToString(r.Response.OmniBufPayload)
			}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Runtime < out[j].Runtime })
	return out
}

func buildReproScript(fp string, m *Manifest) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
# Auto-generated OmniBuf Crucible reproducer for finding %s
# Kind: %s | Tier: %s | MessageType: %s
# Detail: %s

DIR="$(cd "$(dirname "$0")" && pwd)"
echo "Finding: %s (%s)"
echo "Payload (%d bytes): $(cat "$DIR/input.hex")"
if command -v crucible-promote >/dev/null 2>&1; then
  echo "Promote to corpus with:"
  echo "  crucible-promote --state \"$(dirname "$(dirname "$DIR")")\" --fingerprint %s --corpus ../omnibuf-go/internal/conformance/conformance_corpus.json"
fi
`, fp, m.Kind, m.Tier, m.MessageType, strings.ReplaceAll(m.Detail, "\n", " "), fp, m.Kind, m.MinimizedBytes, fp)
}

func writeJSONFile(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}

// CollectRepoSHAs returns a map of omnibuf-* repository directory names to their
// current short git HEAD SHA under reposDir.
func CollectRepoSHAs(reposDir string) map[string]string {
	if reposDir == "" {
		return nil
	}
	entries, err := os.ReadDir(reposDir)
	if err != nil {
		return nil
	}
	shas := make(map[string]string)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "omnibuf-") {
			continue
		}
		repoPath := filepath.Join(reposDir, e.Name())
		if _, err := os.Stat(filepath.Join(repoPath, ".git")); err != nil {
			continue
		}
		cmd := exec.Command("git", "-C", repoPath, "rev-parse", "--short=12", "HEAD")
		if out, err := cmd.Output(); err == nil {
			shas[e.Name()] = strings.TrimSpace(string(out))
		}
	}
	if len(shas) == 0 {
		return nil
	}
	return shas
}
