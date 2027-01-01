package oracle

import (
	"testing"

	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
)

func TestCanonicalJSONNormalizerAndDiffPath(t *testing.T) {
	_, c1, err := NormalizeJSON(`{"b": 1.0, "a": -0.0, "nested": {"y": 2, "x": "NaN"}}`)
	if err != nil {
		t.Fatalf("NormalizeJSON c1: %v", err)
	}
	_, c2, err := NormalizeJSON(`{"nested": {"x": "-NaN", "y": 2.0}, "a": -0, "b": 1}`)
	if err != nil {
		t.Fatalf("NormalizeJSON c2: %v", err)
	}
	if c1 != c2 {
		t.Fatalf("expected canonical equality:\nc1=%s\nc2=%s", c1, c2)
	}

	v1, _, _ := NormalizeJSON(`{"f1": 10, "map": {"alpha": 1, "beta": 2}}`)
	v2, _, _ := NormalizeJSON(`{"f1": 10, "map": {"alpha": 1, "beta": 99}}`)
	dp := FirstJSONDiffPath(v1, v2)
	if dp != "$.map.beta" {
		t.Fatalf("FirstJSONDiffPath = %q, want $.map.beta", dp)
	}
}

func TestCompareTierDetectsSplitJSONAndCrash(t *testing.T) {
	req := &protocol.ConformanceRequest{
		TestName:              "test_blind",
		MessageType:           "TestAllTypes",
		Tier:                  uint32(protocol.TestTierBlind),
		RequestedOutputFormat: uint32(protocol.WireFormatJSON),
		OmniBufPayload:        []byte{0x21, 0x05},
	}

	// Consensus match -> nil
	okResults := []*protocol.ExecResult{
		{Runtime: "go", Response: &protocol.ConformanceResponse{JSONPayload: `{"field_1":2}`}},
		{Runtime: "rs", Response: &protocol.ConformanceResponse{JSONPayload: `{"field_1":2.0}`}},
	}
	if cand := CompareTier(req, "test", okResults); cand != nil {
		t.Fatalf("expected nil on matching JSON, got %+v", cand)
	}

	// Accept/Reject split
	splitResults := []*protocol.ExecResult{
		{Runtime: "go", Response: &protocol.ConformanceResponse{JSONPayload: `{"field_1":2}`}},
		{Runtime: "cpp", Response: &protocol.ConformanceResponse{ParseError: "truncated"}},
	}
	cand := CompareTier(req, "test", splitResults)
	if cand == nil || cand.Kind != KindAcceptRejectSplit {
		t.Fatalf("expected KindAcceptRejectSplit, got %+v", cand)
	}

	// Blind JSON mismatch
	diffResults := []*protocol.ExecResult{
		{Runtime: "go", Response: &protocol.ConformanceResponse{JSONPayload: `{"field_1":2}`}},
		{Runtime: "es", Response: &protocol.ConformanceResponse{JSONPayload: `{"field_1":3}`}},
	}
	cand = CompareTier(req, "test", diffResults)
	if cand == nil || cand.Kind != KindJSONMismatch || cand.FirstDiffPath != "$.field_1" {
		t.Fatalf("expected KindJSONMismatch at $.field_1, got %+v", cand)
	}

	// Crash takes priority (P0)
	crashResults := []*protocol.ExecResult{
		{Runtime: "go", Response: &protocol.ConformanceResponse{JSONPayload: `{"field_1":2}`}},
		{Runtime: "cpp-asan", Crashed: true, ExitCode: 139, Signal: "SIGSEGV"},
	}
	cand = CompareTier(req, "test", crashResults)
	if cand == nil || cand.Kind != KindCrash {
		t.Fatalf("expected KindCrash, got %+v", cand)
	}
}
