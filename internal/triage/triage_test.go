package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/oracle"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
)

func TestDDMinShrinksToMinimalNeedle(t *testing.T) {
	// Hide a 4-byte trigger sequence inside 180 bytes of noise.
	needle := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	input := make([]byte, 180)
	for i := range input {
		input[i] = byte(i % 200)
	}
	copy(input[73:], needle)

	minBytes := Minimize(context.Background(), input, func(cand []byte) bool {
		return bytes.Contains(cand, needle)
	}, DDMinOptions{MaxEvals: 300, Timeout: 3 * time.Second})

	if !bytes.Equal(minBytes, needle) {
		t.Fatalf("ddmin shrunk to %x (%dB), want exact needle %x", minBytes, len(minBytes), needle)
	}
}

func TestFingerprintStabilityBundleAndSingleWebhook(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	notifier := NewNotifier(srv.URL, "", "")
	store, err := NewStore(stateDir, "", notifier)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	cand1 := &oracle.FindingCandidate{
		Kind:         oracle.KindAcceptRejectSplit,
		Category:     "Adversarial_ReservedVarint",
		TestName:     "reserved_0x08",
		MessageType:  "omnibuf.conformance.TestAllTypes",
		Tier:         protocol.TestTierBlind,
		Input:        []byte{0x21, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		Detail:       "accept/reject split on TIER_BLIND",
		DisagreePair: [2]string{"es", "go"},
		Accepting:    []string{"es"},
		Rejecting:    []string{"go"},
		Results: []*protocol.ExecResult{
			{Runtime: "go", Response: &protocol.ConformanceResponse{ParseError: "reserved varint"}},
			{Runtime: "es", Response: &protocol.ConformanceResponse{JSONPayload: `{"field_1":0}`}},
		},
	}

	fp1, isNew1, err := store.Save(cand1, []byte{0x21, 0x08})
	if err != nil || !isNew1 {
		t.Fatalf("Save first: fp=%s isNew=%v err=%v", fp1, isNew1, err)
	}

	// Duplicate finding with identical fingerprint must NOT create a new entry or fire webhook again.
	fp2, isNew2, err := store.Save(cand1, []byte{0x21, 0x08})
	if err != nil || isNew2 || fp2 != fp1 {
		t.Fatalf("Save duplicate: fp=%s isNew=%v err=%v", fp2, isNew2, err)
	}

	// Verify all 5 bundle artifacts exist.
	dir := filepath.Join(stateDir, "findings", fp1)
	for _, fname := range []string{"input.bin", "input.hex", "manifest.json", "matrix.json", "repro.sh"} {
		if _, err := os.Stat(filepath.Join(dir, fname)); err != nil {
			t.Fatalf("expected artifact %s: %v", fname, err)
		}
	}

	// Wait briefly for async webhook goroutine and verify strictly 1 call.
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected webhook to fire exactly once, got %d", hits.Load())
	}

	list, err := ListFindings(stateDir)
	if err != nil || len(list) != 1 || list[0].Fingerprint != fp1 {
		t.Fatalf("ListFindings mismatch: %+v err=%v", list, err)
	}
	loaded, err := LoadFinding(stateDir, fp1)
	if err != nil || len(loaded.Matrix) != 2 || loaded.ReproSH == "" {
		t.Fatalf("LoadFinding mismatch: %+v err=%v", loaded, err)
	}
}

func TestStoreListOpenAndResolve(t *testing.T) {
	stateDir := t.TempDir()
	reposDir := t.TempDir()

	// Create a tiny git repo under reposDir so CollectRepoSHAs captures real SHAs.
	repoPath := filepath.Join(reposDir, "omnibuf-go")
	if err := os.MkdirAll(repoPath, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoPath}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Crucible",
			"GIT_AUTHOR_EMAIL=crucible@example.com",
			"GIT_COMMITTER_NAME=Crucible",
			"GIT_COMMITTER_EMAIL=crucible@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	runGit("init", "-q")
	if err := os.WriteFile(filepath.Join(repoPath, "README.md"), []byte("v1\n"), 0o644); err != nil {
		t.Fatalf("write readme: %v", err)
	}
	runGit("add", "README.md")
	runGit("commit", "-q", "-m", "initial")

	store, err := NewStore(stateDir, reposDir, nil)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	cand := &oracle.FindingCandidate{
		Kind:         oracle.KindJSONMismatch,
		Category:     "Fuzz_WireAST",
		TestName:     "case_resolve",
		MessageType:  "TestAllTypes",
		Tier:         protocol.TestTierBlind,
		Input:        []byte{0x21, 0x05},
		Detail:       "blind JSON mismatch between go and es",
		DisagreePair: [2]string{"go", "es"},
		Accepting:    []string{"es", "go"},
		JSONDiffs:    map[string]string{"go": `{"1":5}`, "es": `{"1":6}`},
		Results: []*protocol.ExecResult{
			{Runtime: "go", Response: &protocol.ConformanceResponse{JSONPayload: `{"1":5}`}},
			{Runtime: "es", Response: &protocol.ConformanceResponse{JSONPayload: `{"1":6}`}},
		},
	}

	fp, isNew, err := store.Save(cand, cand.Input)
	if err != nil || !isNew {
		t.Fatalf("Save: fp=%s isNew=%v err=%v", fp, isNew, err)
	}
	if store.Count() != 1 || store.ResolvedCount() != 0 {
		t.Fatalf("expected Count=1 ResolvedCount=0, got %d / %d", store.Count(), store.ResolvedCount())
	}

	open, err := store.ListOpen()
	if err != nil || len(open) != 1 || open[0].Manifest.Fingerprint != fp {
		t.Fatalf("ListOpen mismatch: %+v err=%v", open, err)
	}
	if open[0].Manifest.Request == nil || !bytes.Equal(open[0].Manifest.Request.OmniBufPayload, cand.Input) {
		t.Fatalf("expected saved ConformanceRequest payload in open bundle: %+v", open[0].Manifest.Request)
	}

	// Commit a fix so resolved_repo_shas differs from initial repo_shas.
	if err := os.WriteFile(filepath.Join(repoPath, "README.md"), []byte("v2-fixed\n"), 0o644); err != nil {
		t.Fatalf("write readme v2: %v", err)
	}
	runGit("add", "README.md")
	runGit("commit", "-q", "-m", "fix bug")

	if err := store.Resolve(fp, "verified fixed across live fleet"); err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if store.Count() != 0 || store.ResolvedCount() != 1 || store.Has(fp) {
		t.Fatalf("after Resolve expected Count=0 ResolvedCount=1 Has=false, got %d / %d / %v",
			store.Count(), store.ResolvedCount(), store.Has(fp))
	}

	openAfter, err := store.ListOpen()
	if err != nil || len(openAfter) != 0 {
		t.Fatalf("expected 0 open findings after Resolve, got %d err=%v", len(openAfter), err)
	}

	// Verify directory moved from state/findings/<fp> -> state/resolved/<fp>.
	if _, err := os.Stat(filepath.Join(stateDir, "findings", fp)); !os.IsNotExist(err) {
		t.Fatalf("expected findings/%s to be removed, err=%v", fp, err)
	}
	rawM, err := os.ReadFile(filepath.Join(stateDir, "resolved", fp, "manifest.json"))
	if err != nil {
		t.Fatalf("read resolved manifest: %v", err)
	}
	var resolvedM Manifest
	if err := json.Unmarshal(rawM, &resolvedM); err != nil {
		t.Fatalf("unmarshal resolved manifest: %v", err)
	}
	if resolvedM.ResolvedAt == nil || resolvedM.ResolvedReason != "verified fixed across live fleet" {
		t.Fatalf("missing resolution metadata in manifest: %+v", resolvedM)
	}
	if resolvedM.ResolvedRepoSHAs["omnibuf-go"] == "" || resolvedM.ResolvedRepoSHAs["omnibuf-go"] == resolvedM.RepoSHAs["omnibuf-go"] {
		t.Fatalf("expected updated resolved_repo_shas, got initial=%v resolved=%v", resolvedM.RepoSHAs, resolvedM.ResolvedRepoSHAs)
	}

	// Re-opening Store on the same stateDir must restore Count=0 and ResolvedCount=1.
	reopened, err := NewStore(stateDir, reposDir, nil)
	if err != nil {
		t.Fatalf("reopen NewStore: %v", err)
	}
	if reopened.Count() != 0 || reopened.ResolvedCount() != 1 {
		t.Fatalf("reopened store mismatch: Count=%d ResolvedCount=%d", reopened.Count(), reopened.ResolvedCount())
	}
}

func TestMatrixRuntimeErrorFingerprintCollapsesAcrossEncoders(t *testing.T) {
	candA := &oracle.FindingCandidate{
		Kind:         oracle.KindMatrixInteropFail,
		Tier:         protocol.TestTierProtobufTypes,
		MessageType:  "omnibuf.conformance.TestAllTypes",
		DisagreePair: [2]string{"go", "php-pure"},
		Results: []*protocol.ExecResult{
			{Runtime: "php-pure", Response: &protocol.ConformanceResponse{RuntimeError: "Call to undefined function mb_strlen() at /app/foo.php:42"}},
		},
	}
	candB := &oracle.FindingCandidate{
		Kind:         oracle.KindMatrixInteropFail,
		Tier:         protocol.TestTierProtobufTypes,
		MessageType:  "omnibuf.bench.PeerUpdate",
		DisagreePair: [2]string{"rs", "php-pure"},
		Results: []*protocol.ExecResult{
			{Runtime: "php-pure", Response: &protocol.ConformanceResponse{RuntimeError: "Call to undefined function mb_strlen() at /app/foo.php:99"}},
		},
	}
	fpA := ComputeFingerprint(candA)
	fpB := ComputeFingerprint(candB)
	if fpA != fpB {
		t.Fatalf("expected identical fingerprint for same decoder runtime error across encoders/messages, got %s vs %s", fpA, fpB)
	}
}

func TestNotifierBurstRateLimit(t *testing.T) {
	var hits atomic.Int32
	var mutedHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Title") == "OmniBuf Crucible: Alert Burst Muted" {
			mutedHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := NewNotifier("", srv.URL, "test-topic")
	for i := 0; i < 10; i++ {
		n.Notify(&Manifest{
			Fingerprint:    "fp" + string(rune('a'+i)),
			Kind:           "matrix_interop_fail",
			Tier:           "TIER_PROTOBUF_TYPES",
			MessageType:    "TestAllTypes",
			Detail:         "burst test",
			MinimizedBytes: 12,
		})
	}
	// Expect 4 regular alerts + 1 mute notice = 5 total requests.
	if got := hits.Load(); got != 5 {
		t.Fatalf("expected 5 ntfy requests (4 alerts + 1 mute notice), got %d", got)
	}
	if got := mutedHits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 mute notice, got %d", got)
	}
}
