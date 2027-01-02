package mutator

import (
	"fmt"

	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

// GenerateMutationKillerVectors produces targeted adversarial wire vectors
// covering 13 surviving-mutant edge cases across all 21 Crucible runtimes:
//
//  1. Reserved 9-byte varint markers (0x08, 0x10, 0xF8 + 8 zero bytes) in scalar uint & WireArray Count
//  2. 29-bit MAX_FIELD_NUMBER overflow (field_num = 536_870_912, 9-byte varint tag with WIRE_BOOL_FALSE)
//  3. Concatenated WireSubMsg segment boundary violation (truncated tag in seg 1, value byte in seg 2)
//  4. Invalid bool byte (0x02, 0xFF) inside WireArray(WIRE_BOOL_FALSE) and WireMap(WIRE_BOOL_FALSE, WIRE_UINT)
//  5. WireMap header & trailing-byte violations (count=0 + trailing, count=2 + 3 bytes, count=1 + valid + trailing)
//  6. Exact MAX_NESTING_DEPTH boundary (32 valid vs 33 invalid) for empty WireArray and empty WireMap inside WireSubMsg chains
//  7. Multi-wire-type duplicate field and valid duplicate WireSubMsg merging
func GenerateMutationKillerVectors() []AdversarialVector {
	allTiers := []protocol.TestTier{
		protocol.TestTierBlind,
		protocol.TestTierAnnotatedStruct,
		protocol.TestTierProtobufTypes,
		protocol.TestTierPlugin,
	}
	blindOnly := []protocol.TestTier{
		protocol.TestTierBlind,
	}

	var out []AdversarialVector

	// 1. Reserved 9-byte varint markers (0x08, 0x10, 0xF8 followed by 8 zero bytes)
	// in a scalar uint field and as a WireArray Count.
	for _, marker := range []byte{0x08, 0x10, 0xf8} {
		// Scalar uint field #1
		var pScalar []byte
		pScalar = wire.AppendTag(pScalar, 1, wire.WireUint)
		pScalar = append(pScalar, marker, 0, 0, 0, 0, 0, 0, 0, 0)
		out = append(out, AdversarialVector{
			Name:        fmt.Sprintf("mk_reserved_varint_zero_scalar_0x%02x", marker),
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     pScalar,
		})

		// WireArray Count on field #10
		var body []byte
		body = append(body, wire.WireUint)
		body = append(body, marker, 0, 0, 0, 0, 0, 0, 0, 0)
		var pArr []byte
		pArr = wire.AppendTag(pArr, 10, wire.WireArray)
		pArr = wire.AppendVarint(pArr, uint64(len(body)))
		pArr = append(pArr, body...)
		out = append(out, AdversarialVector{
			Name:        fmt.Sprintf("mk_reserved_varint_zero_array_count_0x%02x", marker),
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     pArr,
		})
	}

	// 2. 29-bit MAX_FIELD_NUMBER overflow: field_num = 536_870_912,
	// 9-byte varint tag = (536_870_912 << 4) | WIRE_BOOL_FALSE.
	{
		tag := (uint64(536_870_912) << 4) | uint64(wire.WireBoolFalse)
		p := wire.AppendVarint(nil, tag)
		out = append(out, AdversarialVector{
			Name:        "mk_max_field_number_overflow_bool_false",
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     p,
		})
	}

	// 3. Concatenated WireSubMsg segment boundary violation:
	// two WIRE_SUB_MSG occurrences for the same field where segment 1 has a truncated
	// WIRE_UINT tag (no value byte) and segment 2 has the remaining byte.
	{
		seg1 := wire.AppendTag(nil, 1, wire.WireUint)
		seg2 := wire.AppendVarint(nil, 42)
		var p []byte
		p = wire.AppendTag(p, 11, wire.WireSubMsg)
		p = wire.AppendVarint(p, uint64(len(seg1)))
		p = append(p, seg1...)
		p = wire.AppendTag(p, 11, wire.WireSubMsg)
		p = wire.AppendVarint(p, uint64(len(seg2)))
		p = append(p, seg2...)
		out = append(out, AdversarialVector{
			Name:        "mk_submsg_segment_boundary_violation",
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     p,
		})
	}

	// 4. Invalid bool byte (0x02, 0xFF) inside WireArray(WIRE_BOOL_FALSE)
	// and inside WireMap(WIRE_BOOL_FALSE, WIRE_UINT).
	for _, badBool := range []byte{0x02, 0xff} {
		// WireArray(WIRE_BOOL_FALSE)
		var arrBody []byte
		arrBody = append(arrBody, wire.WireBoolFalse)
		arrBody = wire.AppendVarint(arrBody, 1)
		arrBody = append(arrBody, badBool)
		var pArr []byte
		pArr = wire.AppendTag(pArr, 10, wire.WireArray)
		pArr = wire.AppendVarint(pArr, uint64(len(arrBody)))
		pArr = append(pArr, arrBody...)
		out = append(out, AdversarialVector{
			Name:        fmt.Sprintf("mk_array_invalid_bool_0x%02x", badBool),
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     pArr,
		})

		// WireMap(WIRE_BOOL_FALSE, WIRE_UINT)
		var mapBody []byte
		mapBody = append(mapBody, wire.WireBoolFalse, wire.WireUint)
		mapBody = wire.AppendVarint(mapBody, 1)
		mapBody = append(mapBody, badBool)
		mapBody = wire.AppendVarint(mapBody, 1)
		var pMap []byte
		pMap = wire.AppendTag(pMap, 12, wire.WireMap)
		pMap = wire.AppendVarint(pMap, uint64(len(mapBody)))
		pMap = append(pMap, mapBody...)
		out = append(out, AdversarialVector{
			Name:        fmt.Sprintf("mk_map_invalid_bool_key_0x%02x", badBool),
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     pMap,
		})
	}

	// 5. WireMap header & trailing-byte violations.
	{
		// count = 0 with 1 trailing byte [0x01]
		var body0 []byte
		body0 = append(body0, wire.WireUint, wire.WireUint)
		body0 = wire.AppendVarint(body0, 0)
		body0 = append(body0, 0x01)
		out = append(out, AdversarialVector{
			Name:        "mk_map_count0_trailing_byte",
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     wrapFieldBytes(12, wire.WireMap, body0),
		})

		// count = 2 with only 3 remaining bytes [0x01, 0x01, 0x01]
		var body2 []byte
		body2 = append(body2, wire.WireUint, wire.WireUint)
		body2 = wire.AppendVarint(body2, 2)
		body2 = append(body2, 0x01, 0x01, 0x01)
		out = append(out, AdversarialVector{
			Name:        "mk_map_count2_truncated_3bytes",
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     wrapFieldBytes(12, wire.WireMap, body2),
		})

		// count = 1 with valid entry [0x01, 0x01] plus 1 trailing byte [0x00]
		var body1 []byte
		body1 = append(body1, wire.WireUint, wire.WireUint)
		body1 = wire.AppendVarint(body1, 1)
		body1 = append(body1, 0x01, 0x01, 0x00)
		out = append(out, AdversarialVector{
			Name:        "mk_map_count1_trailing_byte",
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: false,
			Payload:     wrapFieldBytes(12, wire.WireMap, body1),
		})
	}

	// 6. Exact MAX_NESTING_DEPTH boundary (depth 32 valid vs depth 33 invalid)
	// for empty WireArray and empty WireMap nested inside WireSubMsg chains.
	emptyArrLeaf := buildRawArrayHeader(10, wire.WireUint, 0)
	emptyMapLeaf := buildRawMapHeader(12, wire.WireUint, wire.WireUint, 0)
	for _, tc := range []struct {
		name        string
		leaf        []byte
		subMsgCount int // total depth = subMsgCount + 1 (for leaf container)
		expectValid bool
	}{
		{"mk_depth_32_valid_empty_array", emptyArrLeaf, wire.MaxNestingDepth - 1, true},
		{"mk_depth_33_invalid_empty_array", emptyArrLeaf, wire.MaxNestingDepth, false},
		{"mk_depth_32_valid_empty_map", emptyMapLeaf, wire.MaxNestingDepth - 1, true},
		{"mk_depth_33_invalid_empty_map", emptyMapLeaf, wire.MaxNestingDepth, false},
	} {
		out = append(out, AdversarialVector{
			Name:        tc.name,
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       blindOnly,
			ExpectValid: tc.expectValid,
			Payload:     wrapInSubMsgChain(4, tc.subMsgCount, tc.leaf),
		})
	}

	// 7. Multi-wire-type duplicate field and valid duplicate WIRE_SUB_MSG merging.
	{
		// Field #1 as WIRE_UINT(42) followed by field #1 as WIRE_STRING("hi")
		var pDup []byte
		pDup = wire.AppendTag(pDup, 1, wire.WireUint)
		pDup = wire.AppendVarint(pDup, 42)
		pDup = wire.AppendTag(pDup, 1, wire.WireString)
		pDup = wire.AppendVarint(pDup, 2)
		pDup = append(pDup, "hi"...)
		out = append(out, AdversarialVector{
			Name:        "mk_duplicate_field_multi_wire_type",
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       blindOnly,
			ExpectValid: true,
			Payload:     pDup,
		})

		// Two WIRE_SUB_MSG occurrences for field #1 setting sub-field #1 and sub-field #2
		var seg1 []byte
		seg1 = wire.AppendTag(seg1, 1, wire.WireUint)
		seg1 = wire.AppendVarint(seg1, 10)
		var seg2 []byte
		seg2 = wire.AppendTag(seg2, 2, wire.WireUint)
		seg2 = wire.AppendVarint(seg2, 20)
		var pMerge []byte
		pMerge = wire.AppendTag(pMerge, 1, wire.WireSubMsg)
		pMerge = wire.AppendVarint(pMerge, uint64(len(seg1)))
		pMerge = append(pMerge, seg1...)
		pMerge = wire.AppendTag(pMerge, 1, wire.WireSubMsg)
		pMerge = wire.AppendVarint(pMerge, uint64(len(seg2)))
		pMerge = append(pMerge, seg2...)
		out = append(out, AdversarialVector{
			Name:        "mk_duplicate_submsg_valid_merge",
			Category:    "MutationKiller",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       blindOnly,
			ExpectValid: true,
			Payload:     pMerge,
		})
	}

	return out
}

func wrapFieldBytes(fieldNum uint32, wt uint8, body []byte) []byte {
	var p []byte
	p = wire.AppendTag(p, fieldNum, wt)
	p = wire.AppendVarint(p, uint64(len(body)))
	p = append(p, body...)
	return p
}

func wrapInSubMsgChain(fieldNum uint32, count int, leaf []byte) []byte {
	inner := leaf
	for range count {
		inner = wrapFieldBytes(fieldNum, wire.WireSubMsg, inner)
	}
	return inner
}
