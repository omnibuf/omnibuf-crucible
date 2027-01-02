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

func TestFloat32HalfwayTieEquivalence(t *testing.T) {
	// Valid IEEE-754 float32 halfway ties (2^-12 = 0.000244140625 and -1.00390625)
	// must be treated as equivalent across shortest-decimal formatters.
	validTies := [][2]string{
		{`{"field_17":0.00024414063}`, `{"field_17":0.00024414062}`},
		{`{"field_13":-1.0039062}`, `{"field_13":-1.0039063}`},
	}
	for _, pair := range validTies {
		a, _, err := NormalizeJSON(pair[0])
		if err != nil {
			t.Fatalf("normalize a: %v", err)
		}
		b, _, err := NormalizeJSON(pair[1])
		if err != nil {
			t.Fatalf("normalize b: %v", err)
		}
		if d := FirstJSONDiffPath(a, b); d != "" {
			t.Errorf("expected halfway tie %s == %s, got diff at %s", pair[0], pair[1], d)
		}
	}

	// Real float64-widening or numeric bugs must still be flagged.
	realBugs := [][2]string{
		{`{"field_13":-1160495500}`, `{"field_13":-1160495488}`},
		{`{"field_13":10000000000000000}`, `{"field_13":10000000272564224}`},
		{`{"field_13":1.23}`, `{"field_13":1.24}`},
	}
	for _, pair := range realBugs {
		a, _, err := NormalizeJSON(pair[0])
		if err != nil {
			t.Fatalf("normalize a: %v", err)
		}
		b, _, err := NormalizeJSON(pair[1])
		if err != nil {
			t.Fatalf("normalize b: %v", err)
		}
		if d := FirstJSONDiffPath(a, b); d == "" {
			t.Errorf("expected real bug diff for %s vs %s, got none", pair[0], pair[1])
		}
	}
}

func TestFloat32PowerOfTwoBoundaryEquivalence(t *testing.T) {
	// 2^-96 (0x0f800000): Ryu emits 1.2621775e-29 (7 digits) while %.Ng round-trip emits 1.26217745e-29 (8 digits).
	if d := FirstJSONDiffPath(1.2621775e-29, 1.26217745e-29); d != "" {
		t.Fatalf("expected power-of-2 float32 shortest variants to be equivalent, got diff %q", d)
	}
	// Full float64 widening (17 digits) must still be flagged as a real mismatch.
	if d := FirstJSONDiffPath(1.2621775e-29, 1.2621774483536189e-29); d == "" {
		t.Fatalf("expected 17-digit float64 widening to still be flagged as a diff")
	}
}
