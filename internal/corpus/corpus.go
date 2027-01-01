// Package corpus loads OmniBuf conformance_corpus.json seed vectors and provides
// built-in fallback seeds for standalone fuzzing and matrix cycles.
package corpus

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

// ConformanceVector matches the valid_vectors entries in conformance_corpus.json.
type ConformanceVector struct {
	Name          string         `json:"name"`
	Category      string         `json:"category"`
	SpecSection   string         `json:"spec_section"`
	SpecApprox    bool           `json:"spec_approx,omitempty"`
	Description   string         `json:"description"`
	Schema        string         `json:"schema"`
	SkipBlind     bool           `json:"skip_blind,omitempty"`
	WireHex       string         `json:"wire_hex"`
	WireByteLen   int            `json:"wire_byte_len"`
	PresentFields []uint32       `json:"present_fields"`
	ExpectedBlind map[string]any `json:"expected_blind,omitempty"`
}

// InvalidWireCase matches the invalid_cases entries in conformance_corpus.json.
type InvalidWireCase struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	SpecSection string `json:"spec_section"`
	SpecApprox  bool   `json:"spec_approx,omitempty"`
	Description string `json:"description"`
	Schema      string `json:"schema,omitempty"`
	BlindOnly   bool   `json:"blind_only,omitempty"`
	WireHex     string `json:"wire_hex"`
}

// File represents the complete conformance_corpus.json document.
type File struct {
	Version       string              `json:"version"`
	Specification string              `json:"specification"`
	ValidVectors  []ConformanceVector `json:"valid_vectors"`
	InvalidCases  []InvalidWireCase   `json:"invalid_cases"`
}

// Seed is a decoded binary seed with schema metadata ready for fuzzing or matrix testing.
type Seed struct {
	Name        string
	Schema      string
	MessageType string
	Tiers       []protocol.TestTier
	Valid       bool
	Payload     []byte
}

// Load reads conformance_corpus.json from path. If path is empty or missing, it falls
// back to a compact built-in seed corpus so Crucible can always run standalone.
func Load(path string) (*File, error) {
	if path != "" {
		if raw, err := os.ReadFile(filepath.Clean(path)); err == nil {
			var f File
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if err := dec.Decode(&f); err != nil {
				return nil, fmt.Errorf("parse corpus %s: %w", path, err)
			}
			return &f, nil
		}
	}
	return BuiltinFallback(), nil
}

// ToSeeds converts valid and invalid corpus vectors into ready-to-execute Seed entries.
func (f *File) ToSeeds() []Seed {
	out := make([]Seed, 0, len(f.ValidVectors)+len(f.InvalidCases))
	for _, v := range f.ValidVectors {
		raw, err := hex.DecodeString(v.WireHex)
		if err != nil {
			continue
		}
		out = append(out, Seed{
			Name:        v.Name,
			Schema:      v.Schema,
			MessageType: CanonicalMessageType(v.Schema),
			Tiers:       TiersForSchema(v.Schema),
			Valid:       true,
			Payload:     raw,
		})
	}
	for _, ic := range f.InvalidCases {
		raw, err := hex.DecodeString(ic.WireHex)
		if err != nil {
			continue
		}
		schema := ic.Schema
		if schema == "" {
			schema = "TestAllTypes"
		}
		out = append(out, Seed{
			Name:        "invalid/" + ic.Name,
			Schema:      schema,
			MessageType: CanonicalMessageType(schema),
			Tiers:       TiersForSchema(schema),
			Valid:       false,
			Payload:     raw,
		})
	}
	return out
}

// CanonicalMessageType maps a corpus schema short name to its fully qualified message name.
func CanonicalMessageType(schema string) string {
	switch schema {
	case "PeerUpdate":
		return "omnibuf.bench.PeerUpdate"
	case "TreeNode":
		return "omnibuf.conformance.TreeNode"
	case "NestedCluster":
		return "omnibuf.conformance.NestedCluster"
	case "TestEditions2023":
		return "omnibuf.conformance.TestEditions2023"
	case "TestEditions2024":
		return "omnibuf.conformance.TestEditions2024"
	case "TestEditions2026":
		return "omnibuf.conformance.TestEditions2026"
	default:
		return "omnibuf.conformance.TestAllTypes"
	}
}

// TiersForSchema returns the conformance tiers valid for a given schema name.
func TiersForSchema(schema string) []protocol.TestTier {
	switch schema {
	case "PeerUpdate", "TestAllTypes":
		return []protocol.TestTier{protocol.TestTierBlind, protocol.TestTierAnnotatedStruct, protocol.TestTierProtobufTypes, protocol.TestTierPlugin}
	case "TestEditions2023", "TestEditions2024", "TestEditions2026":
		return []protocol.TestTier{protocol.TestTierBlind, protocol.TestTierProtobufTypes, protocol.TestTierPlugin}
	default:
		return []protocol.TestTier{protocol.TestTierBlind, protocol.TestTierAnnotatedStruct}
	}
}

// BuiltinFallback synthesizes a small valid/invalid OmniBuf corpus when no external file exists.
func BuiltinFallback() *File {
	// Simple TestAllTypes packet: f1_uint32=42, f3_sint32=-7, f5_bool=true, f6_string="crucible"
	var p1 []byte
	p1 = wire.AppendTag(p1, 1, wire.WireUint)
	p1 = wire.AppendVarint(p1, 42)
	p1 = wire.AppendTag(p1, 3, wire.WireSint)
	p1 = wire.AppendVarint(p1, wire.EncodeZigZag(-7))
	p1 = wire.AppendTag(p1, 5, wire.WireBoolTrue)
	p1 = wire.AppendTag(p1, 6, wire.WireString)
	p1 = wire.AppendVarint(p1, 8)
	p1 = append(p1, "crucible"...)

	// Simple PeerUpdate packet: asn=64512, router_id="rtr-1", active=true, sequence=1
	var p2 []byte
	p2 = wire.AppendTag(p2, 1, wire.WireUint)
	p2 = wire.AppendVarint(p2, 64512)
	p2 = wire.AppendTag(p2, 2, wire.WireString)
	p2 = wire.AppendVarint(p2, 5)
	p2 = append(p2, "rtr-1"...)
	p2 = wire.AppendTag(p2, 3, wire.WireBoolTrue)
	p2 = wire.AppendTag(p2, 11, wire.WireUint)
	p2 = wire.AppendVarint(p2, 1)

	return &File{
		Version:       "2.1.0-fallback",
		Specification: "OmniBuf Wire Format v2.1",
		ValidVectors: []ConformanceVector{
			{
				Name:        "fallback_test_all_types",
				Category:    "Fallback",
				Schema:      "TestAllTypes",
				WireHex:     hex.EncodeToString(p1),
				WireByteLen: len(p1),
			},
			{
				Name:        "fallback_peer_update",
				Category:    "Fallback",
				Schema:      "PeerUpdate",
				WireHex:     hex.EncodeToString(p2),
				WireByteLen: len(p2),
			},
		},
		InvalidCases: []InvalidWireCase{
			{
				Name:     "fallback_reserved_9b_marker",
				Category: "ReservedVarint",
				Schema:   "TestAllTypes",
				WireHex:  "21080000000000000000",
			},
			{
				Name:     "fallback_lone_surrogate_utf8",
				Category: "InvalidUTF8",
				Schema:   "TestAllTypes",
				WireHex:  "d507eda080",
			},
		},
	}
}
