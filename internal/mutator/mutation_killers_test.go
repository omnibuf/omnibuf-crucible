package mutator

import (
	"testing"

	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

func TestGenerateMutationKillerVectors(t *testing.T) {
	vecs := GenerateMutationKillerVectors()
	if len(vecs) < 13 {
		t.Fatalf("expected >= 13 mutation-killer vectors, got %d", len(vecs))
	}

	seen := make(map[string]bool, len(vecs))
	for _, v := range vecs {
		if v.Name == "" {
			t.Fatal("empty vector name")
		}
		if seen[v.Name] {
			t.Errorf("duplicate vector name: %s", v.Name)
		}
		seen[v.Name] = true
		if len(v.Payload) == 0 {
			t.Fatalf("vector %s has empty payload", v.Name)
		}
		if len(v.Tiers) == 0 {
			t.Fatalf("vector %s has no tiers", v.Name)
		}

		err := wire.ValidatePacket(v.Payload)
		if v.ExpectValid && err != nil {
			t.Errorf("vector %s expected valid wire, but ValidatePacket failed: %v", v.Name, err)
		}
		if !v.ExpectValid && err == nil {
			t.Errorf("vector %s expected invalid wire, but ValidatePacket succeeded", v.Name)
		}
	}
}

func TestAdversarialSuiteIncludesMutationKillers(t *testing.T) {
	suite := GenerateAdversarialSuite()
	seen := make(map[string]bool, len(suite))
	mkCount := 0
	for _, v := range suite {
		if seen[v.Name] {
			t.Errorf("duplicate adversarial vector name: %s", v.Name)
		}
		seen[v.Name] = true
		if v.Category == "MutationKiller" {
			mkCount++
		}
	}
	want := len(GenerateMutationKillerVectors())
	if mkCount != want {
		t.Fatalf("expected %d MutationKiller vectors in GenerateAdversarialSuite(), got %d", want, mkCount)
	}
}
