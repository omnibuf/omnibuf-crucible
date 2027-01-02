package mutator

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

// AdversarialVector describes a targeted Wycheproof-style wire trap.
type AdversarialVector struct {
	Name          string
	Category      string
	Schema        string
	MessageType   string
	Tiers         []protocol.TestTier
	ExpectValid   bool
	AllowNonFinit bool // NaN/Inf may be skipped or normalized in JSON-only blind mode
	Payload       []byte
}

// GenerateAdversarialSuite produces the full set of Wycheproof / VM-trap / hostile-wire
// test vectors covering allocation bombs, recursion depth boundaries, numeric precision traps,
// UTF-8/UTF-16 traps, reserved Prefix-Varint markers, and illegal container headers.
func GenerateAdversarialSuite() []AdversarialVector {
	allTiers := []protocol.TestTier{
		protocol.TestTierBlind,
		protocol.TestTierAnnotatedStruct,
		protocol.TestTierProtobufTypes,
		protocol.TestTierPlugin,
	}
	blindAndStruct := []protocol.TestTier{
		protocol.TestTierBlind,
		protocol.TestTierAnnotatedStruct,
	}

	var out []AdversarialVector

	// 1. Allocation bombs: tiny ByteLen container declaring huge element Count
	out = append(out,
		AdversarialVector{
			Name:        "alloc_bomb_array_uint_2e30",
			Category:    "AllocationBomb",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     buildArrayAllocBomb(10, wire.WireUint, 1<<30),
		},
		AdversarialVector{
			Name:        "alloc_bomb_array_str_2e30",
			Category:    "AllocationBomb",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     buildArrayAllocBomb(9, wire.WireString, 1<<30),
		},
		AdversarialVector{
			Name:        "alloc_bomb_array_fixed64_2e62",
			Category:    "AllocationBomb",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     buildArrayAllocBomb(10, wire.WireFixed64, 1<<62),
		},
		AdversarialVector{
			Name:        "alloc_bomb_map_str_uint_2e30",
			Category:    "AllocationBomb",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     buildMapAllocBomb(12, wire.WireString, wire.WireUint, 1<<30),
		},
		AdversarialVector{
			Name:        "alloc_bomb_string_len_2e30",
			Category:    "AllocationBomb",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     buildTruncatedStringBomb(6, 1<<30),
		},
	)

	// 2. Nesting depth traps: 31 (valid), 32 (boundary), 33 (reject), 128 (reject), 500 (stack guard)
	for _, depth := range []int{31, 32, 33, 128} {
		expectValid := depth <= wire.MaxNestingDepth
		out = append(out, AdversarialVector{
			Name:        fmt.Sprintf("nesting_submsg_depth_%d", depth),
			Category:    "NestingDepth",
			Schema:      "TreeNode",
			MessageType: "omnibuf.conformance.TreeNode",
			Tiers:       blindAndStruct,
			ExpectValid: expectValid,
			Payload:     buildNestedSubMsg(4, depth),
		})
	}
	out = append(out,
		AdversarialVector{
			Name:        "nesting_submsg_depth_500_stack_trap",
			Category:    "NestingDepth",
			Schema:      "TreeNode",
			MessageType: "omnibuf.conformance.TreeNode",
			Tiers:       blindAndStruct,
			ExpectValid: false,
			Payload:     buildNestedSubMsg(4, 500),
		},
		AdversarialVector{
			Name:        "nesting_array_depth_33",
			Category:    "NestingDepth",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       []protocol.TestTier{protocol.TestTierBlind},
			ExpectValid: false,
			Payload:     buildNestedArray(10, 33),
		},
		AdversarialVector{
			Name:        "nesting_field0_recursive_depth_34",
			Category:    "NestingDepth",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     buildNestedField0(18), // each level adds 2 depth (map + submsg) -> 36 > 32
		},
	)

	// 3. Numeric boundary traps (JS/Lua 2^53 +/- 1, uint64 max, int64 min/max, -0.0, NaN, Inf, subnormal)
	uintBoundaries := []struct {
		name string
		val  uint64
	}{
		{"js_safe_int_minus1", (1 << 53) - 1},
		{"js_safe_int_exact", 1 << 53},
		{"js_safe_int_plus1", (1 << 53) + 1},
		{"int64_max", math.MaxInt64},
		{"int64_max_plus1", (1 << 63)},
		{"uint64_max", math.MaxUint64},
	}
	for _, ub := range uintBoundaries {
		var p []byte
		p = wire.AppendTag(p, 2, wire.WireUint)
		p = wire.AppendVarint(p, ub.val)
		out = append(out, AdversarialVector{
			Name:        "numeric_u64_" + ub.name,
			Category:    "NumericBoundary",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     p,
		})
	}

	// Signed int64 min (-2^63) via WireSint
	{
		var p []byte
		p = wire.AppendTag(p, 4, wire.WireSint)
		p = wire.AppendVarint(p, wire.EncodeZigZag(math.MinInt64))
		out = append(out, AdversarialVector{
			Name:        "numeric_s64_min",
			Category:    "NumericBoundary",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     p,
		})
	}

	// IEEE-754 float64 traps: -0.0, subnormal, +Inf, -Inf, qNaN, sNaN
	floatTraps := []struct {
		name       string
		bits       uint64
		nonFinite  bool
		schemaTier bool
	}{
		{"neg_zero", math.Float64bits(math.Copysign(0, -1)), false, true},
		{"subnormal_min", 1, false, true},
		{"pos_inf", math.Float64bits(math.Inf(1)), true, true},
		{"neg_inf", math.Float64bits(math.Inf(-1)), true, true},
		{"qnan", 0x7ff8000000000000, true, true},
		{"snan", 0x7ff0000000000001, true, true},
	}
	for _, ft := range floatTraps {
		var p []byte
		p = wire.AppendTag(p, 14, wire.WireFloat64)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], ft.bits)
		p = append(p, b[:]...)
		tiers := allTiers
		if ft.nonFinite {
			tiers = []protocol.TestTier{protocol.TestTierAnnotatedStruct, protocol.TestTierProtobufTypes, protocol.TestTierPlugin}
		}
		out = append(out, AdversarialVector{
			Name:          "float64_" + ft.name,
			Category:      "FloatBoundary",
			Schema:        "TestAllTypes",
			MessageType:   "omnibuf.conformance.TestAllTypes",
			Tiers:         tiers,
			ExpectValid:   true,
			AllowNonFinit: ft.nonFinite,
			Payload:       p,
		})
	}

	// 4. UTF-8 / UTF-16 string & map-key traps
	utf8Invalid := []struct {
		name string
		raw  []byte
	}{
		{"lone_high_surrogate", []byte{0xed, 0xa0, 0x80}},
		{"lone_low_surrogate", []byte{0xed, 0xbf, 0xbf}},
		{"overlong_nul", []byte{0xc0, 0x80}},
		{"overlong_slash", []byte{0xc0, 0xaf}},
		{"truncated_4byte_emoji", []byte{0xf0, 0x9f, 0x9a}},
		{"invalid_continuation", []byte{0x80, 0xbf}},
		{"out_of_unicode_range", []byte{0xf4, 0x90, 0x80, 0x80}},
	}
	for _, tc := range utf8Invalid {
		var p []byte
		p = wire.AppendTag(p, 6, wire.WireString)
		p = wire.AppendVarint(p, uint64(len(tc.raw)))
		p = append(p, tc.raw...)
		out = append(out, AdversarialVector{
			Name:        "utf8_invalid_" + tc.name,
			Category:    "InvalidUTF8",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     p,
		})
	}

	// Valid string with embedded NUL byte
	{
		s := "hello\x00world"
		var p []byte
		p = wire.AppendTag(p, 6, wire.WireString)
		p = wire.AppendVarint(p, uint64(len(s)))
		p = append(p, s...)
		out = append(out, AdversarialVector{
			Name:        "utf8_valid_embedded_nul",
			Category:    "UTF8Edge",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     p,
		})
	}

	// Valid UTF-8 vs UTF-16 surrogate map sort trap (U+FF01 EF BC 81 < U+1F680 F0 9F 9A 80 in UTF-8, reversed in UTF-16)
	{
		msg := &ASTMessage{
			Fields: []ASTField{
				{
					FieldNum: 12,
					WireType: wire.WireMap,
					MapEntries: []ASTMapEntry{
						{Key: "\uff01_ff01", Val: 1},
						{Key: "\U0001f680_1f680", Val: 2},
					},
				},
			},
		}
		out = append(out, AdversarialVector{
			Name:        "utf8_vs_utf16_map_key_sort",
			Category:    "UTF8Edge",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     msg.Emit(),
		})
	}

	// Invalid UTF-8 inside Field #0 field name
	{
		var mapBody []byte
		mapBody = append(mapBody, wire.WireUint, wire.WireString)
		mapBody = wire.AppendVarint(mapBody, 1)
		mapBody = wire.AppendVarint(mapBody, 1)
		mapBody = wire.AppendVarint(mapBody, 3)
		mapBody = append(mapBody, 0xed, 0xa0, 0x80)

		var metaBody []byte
		metaBody = wire.AppendTag(metaBody, 2, wire.WireMap)
		metaBody = wire.AppendVarint(metaBody, uint64(len(mapBody)))
		metaBody = append(metaBody, mapBody...)

		var p []byte
		p = wire.AppendTag(p, 0, wire.WireSubMsg)
		p = wire.AppendVarint(p, uint64(len(metaBody)))
		p = append(p, metaBody...)
		out = append(out, AdversarialVector{
			Name:        "field0_invalid_utf8_name",
			Category:    "InvalidUTF8",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     p,
		})
	}

	// 5. Reserved 9-byte Prefix-Varint markers (0x08, 0x10, 0x18, 0x80, 0xF8)
	for _, marker := range []byte{0x08, 0x10, 0x18, 0x80, 0xf8} {
		var p []byte
		p = wire.AppendTag(p, 1, wire.WireUint)
		p = append(p, marker, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
		out = append(out, AdversarialVector{
			Name:        fmt.Sprintf("reserved_varint_marker_0x%02x", marker),
			Category:    "ReservedVarint",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     p,
		})
	}

	// 6. Non-zero upper 4 bits on WireArray / WireMap element types and illegal WireBoolTrue
	out = append(out,
		AdversarialVector{
			Name:        "array_illegal_upper_4bits_0x10",
			Category:    "IllegalContainerHeader",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     buildRawArrayHeader(10, 0x10, 0),
		},
		AdversarialVector{
			Name:        "array_illegal_elem_bool_true_0x03",
			Category:    "IllegalContainerHeader",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     buildRawArrayHeader(10, wire.WireBoolTrue, 0),
		},
		AdversarialVector{
			Name:        "map_illegal_key_upper_4bits_0x2a",
			Category:    "IllegalContainerHeader",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     buildRawMapHeader(12, 0x2a, wire.WireUint, 0),
		},
		AdversarialVector{
			Name:        "map_illegal_val_upper_4bits_0xf0",
			Category:    "IllegalContainerHeader",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     buildRawMapHeader(12, wire.WireString, 0xf0, 0),
		},
		AdversarialVector{
			Name:        "non_minimal_overlong_varint_valid",
			Category:    "NonMinimalVarint",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildOverlongVarintMessage(),
		},
		// 7. sfixed32 / sfixed64 boundary values (INT32_MIN/MAX, INT64_MIN/MAX, -1, 0)
		AdversarialVector{
			Name:        "sfixed32_sfixed64_boundaries",
			Category:    "SfixedBoundaries",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildSfixedBoundaryMessage(),
		},
		// 8. Non-string WireMap keys (uint, sint, bool, fixed64, sfixed32) & complex values (SubMsg, bytes, array)
		AdversarialVector{
			Name:        "map_non_string_keys_and_complex_values",
			Category:    "NonStringMapKeys",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildNonStringMapMessage(),
		},
		// 9. Numeric string map keys (PHP/JS/Lua integer key coercion trap)
		AdversarialVector{
			Name:        "map_numeric_string_keys_coercion",
			Category:    "NumericStringMapKeys",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildNumericStringMapMessage(),
		},
		// 10. Huge sparse field numbers (65535, 1_000_000, max 536_870_911) across 3..5-byte tags
		AdversarialVector{
			Name:        "sparse_field_numbers_up_to_max",
			Category:    "SparseFieldNumbers",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildSparseFieldNumbersMessage(),
		},
		AdversarialVector{
			Name:        "field_number_above_max_536870912_invalid",
			Category:    "SparseFieldNumbers",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     buildOutOfRangeFieldNumber(),
		},
		// 11. Protobuf Editions 2023/2024/2026 explicit zero/false/empty + closed enum unknown value
		AdversarialVector{
			Name:        "editions_2023_explicit_defaults_and_closed_enum",
			Category:    "Editions",
			Schema:      "TestEditions2023",
			MessageType: "omnibuf.conformance.TestEditions2023",
			Tiers:       []protocol.TestTier{protocol.TestTierBlind, protocol.TestTierPlugin, protocol.TestTierProtobufTypes},
			ExpectValid: true,
			Payload:     buildEditionsExplicitDefaults(),
		},
		AdversarialVector{
			Name:        "editions_2024_explicit_defaults_and_closed_enum",
			Category:    "Editions",
			Schema:      "TestEditions2024",
			MessageType: "omnibuf.conformance.TestEditions2024",
			Tiers:       []protocol.TestTier{protocol.TestTierBlind, protocol.TestTierPlugin, protocol.TestTierProtobufTypes},
			ExpectValid: true,
			Payload:     buildEditionsExplicitDefaults(),
		},
		AdversarialVector{
			Name:        "editions_2026_explicit_defaults_and_closed_enum",
			Category:    "Editions",
			Schema:      "TestEditions2026",
			MessageType: "omnibuf.conformance.TestEditions2026",
			Tiers:       []protocol.TestTier{protocol.TestTierBlind, protocol.TestTierPlugin, protocol.TestTierProtobufTypes},
			ExpectValid: true,
			Payload:     buildEditionsExplicitDefaults(),
		},
	)

	out = append(out, GenerateOpaqueSpliceVectors()...)
	out = append(out, GenerateMutationKillerVectors()...)

	return out
}

func zz64(v int64) uint64 {
	return uint64((v << 1) ^ (v >> 63))
}

func buildSfixedBoundaryMessage() []byte {
	var p []byte
	p = wire.AppendTag(p, 30, wire.WireSfixed32)
	p = binary.LittleEndian.AppendUint32(p, 0x80000000) // INT32_MIN
	p = wire.AppendTag(p, 31, wire.WireSfixed32)
	p = binary.LittleEndian.AppendUint32(p, 0x7fffffff) // INT32_MAX
	p = wire.AppendTag(p, 32, wire.WireSfixed32)
	p = binary.LittleEndian.AppendUint32(p, 0xffffffff) // -1
	p = wire.AppendTag(p, 33, wire.WireSfixed64)
	p = binary.LittleEndian.AppendUint64(p, 0x8000000000000000) // INT64_MIN
	p = wire.AppendTag(p, 34, wire.WireSfixed64)
	p = binary.LittleEndian.AppendUint64(p, 0x7fffffffffffffff) // INT64_MAX
	p = wire.AppendTag(p, 35, wire.WireSfixed64)
	p = binary.LittleEndian.AppendUint64(p, 0) // 0
	return p
}

func buildNonStringMapMessage() []byte {
	var p []byte
	// Field 40: WireMap<WireUint, WireString> with 2^53 and uint64 max keys
	var m1 []byte
	m1 = append(m1, wire.WireUint, wire.WireString)
	m1 = wire.AppendVarint(m1, 2)
	m1 = wire.AppendVarint(m1, 9007199254740993)
	m1 = wire.AppendVarint(m1, 2)
	m1 = append(m1, "hi"...)
	m1 = wire.AppendVarint(m1, ^uint64(0))
	m1 = wire.AppendVarint(m1, 3)
	m1 = append(m1, "max"...)
	p = wire.AppendTag(p, 40, wire.WireMap)
	p = wire.AppendVarint(p, uint64(len(m1)))
	p = append(p, m1...)

	// Field 41: WireMap<WireSint, WireBytes> with negative signed keys
	var m2 []byte
	m2 = append(m2, wire.WireSint, wire.WireBytes)
	m2 = wire.AppendVarint(m2, 2)
	m2 = wire.AppendVarint(m2, zz64(-1))
	m2 = wire.AppendVarint(m2, 2)
	m2 = append(m2, 0xde, 0xad)
	m2 = wire.AppendVarint(m2, zz64(-1000000))
	m2 = wire.AppendVarint(m2, 2)
	m2 = append(m2, 0xbe, 0xef)
	p = wire.AppendTag(p, 41, wire.WireMap)
	p = wire.AppendVarint(p, uint64(len(m2)))
	p = append(p, m2...)

	// Field 42: WireMap<WireBoolFalse, WireSubMsg>
	var sub []byte
	sub = wire.AppendTag(sub, 1, wire.WireUint)
	sub = wire.AppendVarint(sub, 42)
	var m3 []byte
	m3 = append(m3, wire.WireBoolFalse, wire.WireSubMsg)
	m3 = wire.AppendVarint(m3, 2)
	m3 = append(m3, 0)
	m3 = wire.AppendVarint(m3, uint64(len(sub)))
	m3 = append(m3, sub...)
	m3 = append(m3, 1)
	m3 = wire.AppendVarint(m3, uint64(len(sub)))
	m3 = append(m3, sub...)
	p = wire.AppendTag(p, 42, wire.WireMap)
	p = wire.AppendVarint(p, uint64(len(m3)))
	p = append(p, m3...)

	// Field 43: WireMap<WireSfixed32, WireSfixed64>
	var m4 []byte
	m4 = append(m4, wire.WireSfixed32, wire.WireSfixed64)
	m4 = wire.AppendVarint(m4, 1)
	m4 = binary.LittleEndian.AppendUint32(m4, 0xffffffff)         // -1
	m4 = binary.LittleEndian.AppendUint64(m4, 0x8000000000000000) // INT64_MIN
	p = wire.AppendTag(p, 43, wire.WireMap)
	p = wire.AppendVarint(p, uint64(len(m4)))
	p = append(p, m4...)
	return p
}

func buildNumericStringMapMessage() []byte {
	keys := []string{"-1", "0", "10", "5", "9223372036854775807"}
	var body []byte
	body = append(body, wire.WireString, wire.WireUint)
	body = wire.AppendVarint(body, uint64(len(keys)))
	for i, k := range keys {
		body = wire.AppendVarint(body, uint64(len(k)))
		body = append(body, k...)
		body = wire.AppendVarint(body, uint64(i+1))
	}
	var p []byte
	p = wire.AppendTag(p, 12, wire.WireMap)
	p = wire.AppendVarint(p, uint64(len(body)))
	p = append(p, body...)
	return p
}

func buildSparseFieldNumbersMessage() []byte {
	var p []byte
	for _, fnum := range []uint32{65535, 1000000, 536870911} {
		p = wire.AppendTag(p, fnum, wire.WireUint)
		p = wire.AppendVarint(p, uint64(fnum))
	}
	return p
}

func buildOutOfRangeFieldNumber() []byte {
	var p []byte
	// Field number 536870912 (2^29) exceeds the v1 spec maximum of 536,870,911.
	p = wire.AppendTag(p, 536870912, wire.WireUint)
	p = wire.AppendVarint(p, 1)
	return p
}

func buildEditionsExplicitDefaults() []byte {
	var p []byte
	p = wire.AppendTag(p, 1, wire.WireUint)
	p = wire.AppendVarint(p, 0)
	p = wire.AppendTag(p, 2, wire.WireBoolFalse)
	p = wire.AppendTag(p, 3, wire.WireString)
	p = wire.AppendVarint(p, 0)
	p = wire.AppendTag(p, 4, wire.WireSint)
	p = wire.AppendVarint(p, zz64(999)) // unknown enum value
	return p
}

func buildArrayAllocBomb(fieldNum uint32, elemWT uint8, count uint64) []byte {
	var body []byte
	body = append(body, elemWT)
	body = wire.AppendVarint(body, count)
	var p []byte
	p = wire.AppendTag(p, fieldNum, wire.WireArray)
	p = wire.AppendVarint(p, uint64(len(body)))
	p = append(p, body...)
	return p
}

func buildMapAllocBomb(fieldNum uint32, keyWT, valWT uint8, count uint64) []byte {
	var body []byte
	body = append(body, keyWT, valWT)
	body = wire.AppendVarint(body, count)
	var p []byte
	p = wire.AppendTag(p, fieldNum, wire.WireMap)
	p = wire.AppendVarint(p, uint64(len(body)))
	p = append(p, body...)
	return p
}

func buildTruncatedStringBomb(fieldNum uint32, declaredLen uint64) []byte {
	var p []byte
	p = wire.AppendTag(p, fieldNum, wire.WireString)
	p = wire.AppendVarint(p, declaredLen)
	p = append(p, 'A', 'B', 'C', 'D')
	return p
}

func buildNestedSubMsg(fieldNum uint32, depth int) []byte {
	// Leaf payload: field 1 = uint 1
	var inner []byte
	inner = wire.AppendTag(inner, 1, wire.WireUint)
	inner = wire.AppendVarint(inner, 1)
	for range depth {
		var next []byte
		next = wire.AppendTag(next, fieldNum, wire.WireSubMsg)
		next = wire.AppendVarint(next, uint64(len(inner)))
		next = append(next, inner...)
		inner = next
	}
	return inner
}

func buildNestedArray(fieldNum uint32, depth int) []byte {
	// Leaf: empty uint array body [WireUint, count=0]
	inner := []byte{wire.WireUint, 0x01}
	for range depth - 1 {
		var next []byte
		next = append(next, wire.WireArray)
		next = wire.AppendVarint(next, 1)
		next = wire.AppendVarint(next, uint64(len(inner)))
		next = append(next, inner...)
		inner = next
	}
	var p []byte
	p = wire.AppendTag(p, fieldNum, wire.WireArray)
	p = wire.AppendVarint(p, uint64(len(inner)))
	p = append(p, inner...)
	return p
}

func buildNestedField0(levels int) []byte {
	var inner []byte
	for range levels {
		// SchemaMeta field 3: map<uint, SchemaMeta> with 1 entry (key=1 -> inner)
		var mapBody []byte
		mapBody = append(mapBody, wire.WireUint, wire.WireSubMsg)
		mapBody = wire.AppendVarint(mapBody, 1)
		mapBody = wire.AppendVarint(mapBody, 1)
		mapBody = wire.AppendVarint(mapBody, uint64(len(inner)))
		mapBody = append(mapBody, inner...)

		var meta []byte
		meta = wire.AppendTag(meta, 3, wire.WireMap)
		meta = wire.AppendVarint(meta, uint64(len(mapBody)))
		meta = append(meta, mapBody...)
		inner = meta
	}
	var p []byte
	p = wire.AppendTag(p, 0, wire.WireSubMsg)
	p = wire.AppendVarint(p, uint64(len(inner)))
	p = append(p, inner...)
	return p
}

func buildRawArrayHeader(fieldNum uint32, elemByte uint8, count uint64) []byte {
	var body []byte
	body = append(body, elemByte)
	body = wire.AppendVarint(body, count)
	var p []byte
	p = wire.AppendTag(p, fieldNum, wire.WireArray)
	p = wire.AppendVarint(p, uint64(len(body)))
	p = append(p, body...)
	return p
}

func buildRawMapHeader(fieldNum uint32, keyByte, valByte uint8, count uint64) []byte {
	var body []byte
	body = append(body, keyByte, valByte)
	body = wire.AppendVarint(body, count)
	var p []byte
	p = wire.AppendTag(p, fieldNum, wire.WireMap)
	p = wire.AppendVarint(p, uint64(len(body)))
	p = append(p, body...)
	return p
}

func buildOverlongVarintMessage() []byte {
	var p []byte
	p = wire.AppendTag(p, 1, wire.WireUint)
	p = wire.AppendOverlongVarint(p, 42, 4) // 4-byte encoding of 42
	p = wire.AppendTag(p, 2, wire.WireUint)
	p = wire.AppendOverlongVarint(p, 7, 9) // 9-byte encoding of 7
	return p
}
