package mutator

import (
	"testing"

	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

func TestGenerateOpaqueSpliceVectorsValidWire(t *testing.T) {
	vecs := GenerateOpaqueSpliceVectors()
	if len(vecs) < 16 {
		t.Fatalf("expected >= 16 opaque splice vectors, got %d", len(vecs))
	}

	categories := make(map[string]int)
	for _, v := range vecs {
		if v.Name == "" {
			t.Fatal("empty vector name")
		}
		if len(v.Payload) == 0 {
			t.Fatalf("vector %s has empty payload", v.Name)
		}
		if !v.ExpectValid {
			t.Fatalf("opaque splice vector %s should expect valid wire", v.Name)
		}
		if err := wire.ValidatePacket(v.Payload); err != nil {
			t.Errorf("vector %s failed wire.ValidatePacket: %v", v.Name, err)
		}
		if err := wire.VerifyCanonicalStringMapOrder(v.Payload); err != nil {
			t.Errorf("vector %s failed wire.VerifyCanonicalStringMapOrder: %v", v.Name, err)
		}
		categories[v.Category]++
	}

	for _, wantCat := range []string{
		"OpaqueSpliceBoundary",
		"OpaqueSpliceField0",
		"OpaqueSpliceLayout",
		"OpaqueSpliceMultiMut",
	} {
		if categories[wantCat] == 0 {
			t.Errorf("missing expected category %q", wantCat)
		}
	}
}

func TestSubMsgExactBodyLenBoundaries(t *testing.T) {
	boundaries := []struct {
		targetLen      int
		wantVarintSize int
	}{
		{63, 1},
		{64, 1},
		{127, 1},
		{128, 2},
		{16383, 2},
		{16384, 4},
	}

	for _, tc := range boundaries {
		pkt := buildSubMsgExactBodyLen(11, tc.targetLen)
		if err := wire.ValidatePacket(pkt); err != nil {
			t.Fatalf("targetLen=%d: ValidatePacket failed: %v", tc.targetLen, err)
		}

		// Parse root packet to find field 11 (WireSubMsg) and verify its exact body length.
		found := false
		pos := 0
		for pos < len(pkt) {
			fnum, wt, n := wire.DecodeTag(pkt[pos:])
			if n == 0 {
				t.Fatalf("targetLen=%d: failed to decode tag at offset %d", tc.targetLen, pos)
			}
			pos += n
			if fnum == 11 && wt == wire.WireSubMsg {
				bodyLen, ln := wire.DecodeVarint(pkt[pos:])
				if ln == 0 {
					t.Fatalf("targetLen=%d: failed to decode submsg length", tc.targetLen)
				}
				if int(bodyLen) != tc.targetLen {
					t.Errorf("targetLen=%d: got submsg bodyLen=%d", tc.targetLen, bodyLen)
				}
				if ln != tc.wantVarintSize {
					t.Errorf("targetLen=%d: got varint size %d, want %d", tc.targetLen, ln, tc.wantVarintSize)
				}
				found = true
				break
			}
			// Skip field value (field 1 is WireUint, field 6 is WireString)
			switch wt {
			case wire.WireUint:
				_, vn := wire.DecodeVarint(pkt[pos:])
				pos += vn
			case wire.WireString:
				slen, vn := wire.DecodeVarint(pkt[pos:])
				pos += vn + int(slen)
			default:
				t.Fatalf("unexpected wire type %d", wt)
			}
		}
		if !found {
			t.Fatalf("targetLen=%d: field 11 WireSubMsg not found", tc.targetLen)
		}
	}
}

func TestAdversarialSuiteIncludesOpaqueSpliceVectors(t *testing.T) {
	suite := GenerateAdversarialSuite()
	seen := make(map[string]bool, len(suite))
	spliceCount := 0
	for _, v := range suite {
		if seen[v.Name] {
			t.Errorf("duplicate adversarial vector name: %s", v.Name)
		}
		seen[v.Name] = true
		if v.Category == "OpaqueSpliceBoundary" ||
			v.Category == "OpaqueSpliceField0" ||
			v.Category == "OpaqueSpliceLayout" ||
			v.Category == "OpaqueSpliceMultiMut" {
			spliceCount++
		}
	}
	if spliceCount != len(GenerateOpaqueSpliceVectors()) {
		t.Fatalf("expected %d opaque splice vectors in GenerateAdversarialSuite(), got %d",
			len(GenerateOpaqueSpliceVectors()), spliceCount)
	}
}
