package triage

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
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
