package matrix

import (
	"context"
	"testing"

	"github.com/omnibuf/omnibuf-crucible/internal/corpus"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
)

type fakeAdapter struct {
	name      string
	cohort    string
	tiers     []protocol.TestTier
	emitBytes []byte
	rejectOn  byte
}

func (f *fakeAdapter) Name() string               { return f.name }
func (f *fakeAdapter) Cohort() string             { return f.cohort }
func (f *fakeAdapter) Tiers() []protocol.TestTier { return f.tiers }
func (f *fakeAdapter) SupportsTier(t protocol.TestTier) bool {
	for _, x := range f.tiers {
		if x == t {
			return true
		}
	}
	return false
}
func (f *fakeAdapter) Stats() protocol.AdapterStats {
	return protocol.AdapterStats{Name: f.name, Healthy: true}
}
func (f *fakeAdapter) Close() error { return nil }
func (f *fakeAdapter) Execute(_ context.Context, req *protocol.ConformanceRequest) (*protocol.ExecResult, error) {
	if protocol.TestTier(req.Tier) == protocol.TestTierBlind {
		return &protocol.ExecResult{
			Runtime:  f.name,
			Response: &protocol.ConformanceResponse{JSONPayload: `{"field_1":42}`},
		}, nil
	}
	if f.rejectOn != 0 && len(req.OmniBufPayload) > 0 && req.OmniBufPayload[0] == f.rejectOn {
		return &protocol.ExecResult{
			Runtime:  f.name,
			Response: &protocol.ConformanceResponse{ParseError: "rejected quirky encoding"},
		}, nil
	}
	out := req.OmniBufPayload
	if len(f.emitBytes) > 0 {
		out = f.emitBytes
	}
	return &protocol.ExecResult{
		Runtime:  f.name,
		Response: &protocol.ConformanceResponse{OmniBufPayload: out},
	}, nil
}

func TestMatrixDedupeAndInteropFailureDetection(t *testing.T) {
	all := []protocol.TestTier{protocol.TestTierBlind, protocol.TestTierAnnotatedStruct, protocol.TestTierPlugin}
	// go and rs emit identical wire bytes (deduplicated!); quirky emits a distinct blob starting with 0xAA
	// that cpp rejects.
	adapters := []protocol.Adapter{
		&fakeAdapter{name: "go", cohort: "native", tiers: all, emitBytes: []byte{0x21, 0x55}},
		&fakeAdapter{name: "rs", cohort: "native", tiers: all, emitBytes: []byte{0x21, 0x55}},
		&fakeAdapter{name: "quirky", cohort: "scripting", tiers: all, emitBytes: []byte{0xaa, 0x01}},
		&fakeAdapter{name: "cpp", cohort: "native", tiers: all, emitBytes: []byte{0x21, 0x55}, rejectOn: 0xaa},
	}

	seeds := []corpus.Seed{
		{
			Name:        "seed1",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       []protocol.TestTier{protocol.TestTierAnnotatedStruct},
			Valid:       true,
			Payload:     []byte{0x21, 0x55},
		},
	}

	summary, findings := Run(context.Background(), adapters, seeds, Options{
		MaxSeeds:          1,
		IncludeSelfDescri: false,
		Concurrency:       2,
	})

	if summary.UniqueBlobs != 2 {
		t.Fatalf("expected 2 deduplicated unique blobs (go/rs/cpp identical + quirky), got %d", summary.UniqueBlobs)
	}
	if summary.DedupeSavedPct <= 0 {
		t.Fatalf("expected positive dedupe savings, got %.2f%%", summary.DedupeSavedPct)
	}
	if summary.FailedChecks != 1 {
		t.Fatalf("expected exactly 1 failed cross-encoder check (quirky -> cpp), got %d", summary.FailedChecks)
	}
	if len(findings) != 1 || findings[0].DisagreePair != [2]string{"quirky", "cpp"} {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}
