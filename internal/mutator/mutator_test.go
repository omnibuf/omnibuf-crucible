package mutator

import (
	"math/rand/v2"
	"path/filepath"
	"testing"

	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

func TestLoadDictionary(t *testing.T) {
	d := LoadDictionary(filepath.Join("..", "..", "dict", "omnibuf.dict"))
	if len(d.Tokens) < 25 {
		t.Fatalf("expected >= 25 dictionary tokens from omnibuf.dict, got %d", len(d.Tokens))
	}
}

func TestRawMutatorProducesBoundedVariations(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	m := NewRawMutator(DefaultDictionary())
	seed := []byte{0x21, 0x01, 0x35, 0x07, 'a', 'b', 'c'}
	peer := []byte{0x41, 0xff, 0x27}

	diffCount := 0
	for range 50 {
		out := m.Mutate(rng, seed, peer)
		if len(out) > m.MaxSize {
			t.Fatalf("mutated length %d exceeds MaxSize %d", len(out), m.MaxSize)
		}
		if string(out) != string(seed) {
			diffCount++
		}
	}
	if diffCount == 0 {
		t.Fatal("raw mutator produced no changes across 50 runs")
	}
}

func TestASTGeneratorValidAndMutations(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	g := NewASTGenerator()

	for _, schema := range []string{"TestAllTypes", "PeerUpdate"} {
		for range 25 {
			msg := g.GenerateValid(rng, schema, 0)
			raw := msg.Emit()
			if err := wire.ValidatePacket(raw); err != nil {
				t.Fatalf("valid AST (%s) failed wire.ValidatePacket: %v (hex=%x)", schema, err, raw)
			}
			if err := wire.VerifyCanonicalStringMapOrder(raw); err != nil {
				t.Fatalf("valid AST (%s) failed canonical map order: %v", schema, err)
			}

			// Valid-preserving AST mutation (allowInvalid=false) must stay valid wire!
			mut := g.MutateAST(rng, msg, false)
			if err := wire.ValidatePacket(mut.Emit()); err != nil {
				t.Fatalf("valid-preserving AST mutation failed validation: %v", err)
			}
		}

		concat := g.GenerateConcatenated(rng, schema)
		if err := wire.ValidatePacket(concat); err != nil {
			t.Fatalf("concatenated AST (%s) invalid: %v", schema, err)
		}
	}

	script := BuildSpliceScript(rng)
	if len(script) == 0 {
		t.Fatal("expected non-empty splice script")
	}
}

func TestAdversarialSuiteExpectations(t *testing.T) {
	suite := GenerateAdversarialSuite()
	if len(suite) < 25 {
		t.Fatalf("expected rich adversarial suite (>= 25 vectors), got %d", len(suite))
	}

	seenDepth31, seenDepth32, seenDepth33, seenAllocBomb, seenReserved := false, false, false, false, false
	for _, vec := range suite {
		err := wire.ValidatePacket(vec.Payload)
		if vec.ExpectValid && err != nil {
			t.Errorf("adversarial vector %s expected valid wire, got error: %v", vec.Name, err)
		}
		if !vec.ExpectValid && err == nil {
			t.Errorf("adversarial vector %s expected invalid wire, but ValidatePacket accepted it", vec.Name)
		}
		switch vec.Name {
		case "nesting_submsg_depth_31":
			seenDepth31 = true
		case "nesting_submsg_depth_32":
			seenDepth32 = true
		case "nesting_submsg_depth_33":
			seenDepth33 = true
		case "alloc_bomb_array_uint_2e30":
			seenAllocBomb = true
		case "reserved_varint_marker_0x08":
			seenReserved = true
		}
	}
	if !seenDepth31 || !seenDepth32 || !seenDepth33 || !seenAllocBomb || !seenReserved {
		t.Fatalf("missing key adversarial traps (31=%v 32=%v 33=%v bomb=%v res=%v)",
			seenDepth31, seenDepth32, seenDepth33, seenAllocBomb, seenReserved)
	}
}
