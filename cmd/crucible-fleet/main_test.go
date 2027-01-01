package main

import (
	"context"
	"sync"
	"testing"

	"github.com/omnibuf/omnibuf-crucible/internal/oracle"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
	"github.com/omnibuf/omnibuf-crucible/internal/triage"
)

type stubAdapter struct {
	name   string
	cohort string
	tiers  []protocol.TestTier

	mu   sync.Mutex
	resp *protocol.ConformanceResponse
}

func (s *stubAdapter) Name() string   { return s.name }
func (s *stubAdapter) Cohort() string { return s.cohort }
func (s *stubAdapter) Tiers() []protocol.TestTier {
	return append([]protocol.TestTier(nil), s.tiers...)
}
func (s *stubAdapter) SupportsTier(t protocol.TestTier) bool {
	for _, x := range s.tiers {
		if x == t {
			return true
		}
	}
	return false
}
func (s *stubAdapter) SetResponse(r *protocol.ConformanceResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resp = r
}
func (s *stubAdapter) Execute(_ context.Context, _ *protocol.ConformanceRequest) (*protocol.ExecResult, error) {
	s.mu.Lock()
	r := s.resp
	s.mu.Unlock()
	if r == nil {
		return nil, context.DeadlineExceeded
	}
	copyResp := *r
	return &protocol.ExecResult{
		Runtime:  s.name,
		Cohort:   s.cohort,
		Response: &copyResp,
	}, nil
}
func (s *stubAdapter) Stats() protocol.AdapterStats {
	return protocol.AdapterStats{Name: s.name, Cohort: s.cohort, Healthy: true}
}
func (s *stubAdapter) Close() error { return nil }

func TestReverifyOpenFindings(t *testing.T) {
	stateDir := t.TempDir()
	store, err := triage.NewStore(stateDir, "", nil)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	cand := &oracle.FindingCandidate{
		Kind:         oracle.KindAcceptRejectSplit,
		Category:     "Adversarial_Test",
		TestName:     "split_case",
		MessageType:  "TestAllTypes",
		Tier:         protocol.TestTierBlind,
		Input:        []byte{0x21, 0x08},
		Detail:       "accept/reject split on TIER_BLIND: accepted=[es] rejected=[go]",
		DisagreePair: [2]string{"es", "go"},
		Accepting:    []string{"es"},
		Rejecting:    []string{"go"},
		Results: []*protocol.ExecResult{
			{Runtime: "go", Response: &protocol.ConformanceResponse{ParseError: "bad varint"}},
			{Runtime: "es", Response: &protocol.ConformanceResponse{JSONPayload: `{"field_1":0}`}},
		},
	}
	fp, isNew, err := store.Save(cand, cand.Input)
	if err != nil || !isNew {
		t.Fatalf("Save: fp=%s isNew=%v err=%v", fp, isNew, err)
	}

	goAd := &stubAdapter{
		name:   "go",
		cohort: "native",
		tiers:  []protocol.TestTier{protocol.TestTierBlind},
		resp:   &protocol.ConformanceResponse{ParseError: "bad varint"},
	}
	esAd := &stubAdapter{
		name:   "es",
		cohort: "scripting",
		tiers:  []protocol.TestTier{protocol.TestTierBlind},
		resp:   &protocol.ConformanceResponse{JSONPayload: `{"field_1":0}`},
	}

	// 1. Still disagreeing -> must remain open.
	runner := &fleetRunner{
		adapters:    []protocol.Adapter{goAd, esAd},
		byName:      map[string]protocol.Adapter{"go": goAd, "es": esAd},
		stateDir:    stateDir,
		store:       store,
		concurrency: 2,
	}
	if n := runner.reverifyOpenFindings(context.Background()); n != 0 || store.Count() != 1 || store.ResolvedCount() != 0 {
		t.Fatalf("expected finding to stay open while still disagreeing: resolved=%d count=%d resCnt=%d", n, store.Count(), store.ResolvedCount())
	}

	// 2. Previously disagreeing runtime "es" is missing/offline -> must NOT falsely resolve!
	runnerMissing := &fleetRunner{
		adapters:    []protocol.Adapter{goAd},
		byName:      map[string]protocol.Adapter{"go": goAd},
		stateDir:    stateDir,
		store:       store,
		concurrency: 2,
	}
	if n := runnerMissing.reverifyOpenFindings(context.Background()); n != 0 || store.Count() != 1 || store.ResolvedCount() != 0 {
		t.Fatalf("offline runtime falsely resolved finding: resolved=%d count=%d resCnt=%d", n, store.Count(), store.ResolvedCount())
	}

	// 3. Previously disagreeing runtime "es" skips the test -> must NOT falsely resolve!
	esAd.SetResponse(&protocol.ConformanceResponse{Skipped: "temporarily skipped"})
	if n := runner.reverifyOpenFindings(context.Background()); n != 0 || store.Count() != 1 || store.ResolvedCount() != 0 {
		t.Fatalf("skipped runtime falsely resolved finding: resolved=%d count=%d resCnt=%d", n, store.Count(), store.ResolvedCount())
	}

	// 4. Both runtimes participate and agree (both reject) -> must resolve cleanly!
	esAd.SetResponse(&protocol.ConformanceResponse{ParseError: "bad varint"})
	if n := runner.reverifyOpenFindings(context.Background()); n != 1 || store.Count() != 0 || store.ResolvedCount() != 1 {
		t.Fatalf("expected finding to resolve once fixed: resolved=%d count=%d resCnt=%d", n, store.Count(), store.ResolvedCount())
	}
}

func TestRepoSHAsChanged(t *testing.T) {
	a := map[string]string{"omnibuf-go": "aaa", "omnibuf-es": "bbb"}
	b := map[string]string{"omnibuf-go": "aaa", "omnibuf-es": "bbb"}
	c := map[string]string{"omnibuf-go": "aaa", "omnibuf-es": "ccc"}
	d := map[string]string{"omnibuf-go": "aaa"}

	if repoSHAsChanged(a, b) {
		t.Fatalf("identical maps reported changed")
	}
	if !repoSHAsChanged(a, c) {
		t.Fatalf("updated SHA not detected")
	}
	if !repoSHAsChanged(a, d) {
		t.Fatalf("removed repo not detected")
	}
}
