package mutator

import (
	"bytes"
	"encoding/binary"
	"math"

	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

// GenerateOpaqueSpliceVectors produces multi-step Opaque splice sequence vectors
// and edge-case wire payloads targeting:
//   - Prefix-Varint length-backpatching boundaries (63->64B, 127->128B, 16383->16384B)
//   - Cascading multi-level container length growth/shrink
//   - Field #0 (self-describing name table) preservation with sparse field numbers
//   - Out-of-order fields, duplicate field numbers (last-wins), and nested containers
//   - Multi-mutation payloads (scalar overwrite + string length change + presence flip)
func GenerateOpaqueSpliceVectors() []AdversarialVector {
	allTiers := []protocol.TestTier{
		protocol.TestTierBlind,
		protocol.TestTierAnnotatedStruct,
		protocol.TestTierProtobufTypes,
		protocol.TestTierPlugin,
	}
	blindAndPlugin := []protocol.TestTier{
		protocol.TestTierBlind,
		protocol.TestTierAnnotatedStruct,
		protocol.TestTierPlugin,
	}

	return []AdversarialVector{
		// 1. Length-backpatching boundary crossings (63/64B, 127/128B, 16383/16384B)
		{
			Name:        "splice_boundary_63b_submsg_grow",
			Category:    "OpaqueSpliceBoundary",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildSubMsgExactBodyLen(11, 63),
		},
		{
			Name:        "splice_boundary_64b_submsg_shrink",
			Category:    "OpaqueSpliceBoundary",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildSubMsgExactBodyLen(11, 64),
		},
		{
			Name:        "splice_boundary_127b_submsg_1to2_varint",
			Category:    "OpaqueSpliceBoundary",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildSubMsgExactBodyLen(11, 127),
		},
		{
			Name:        "splice_boundary_128b_submsg_2to1_varint",
			Category:    "OpaqueSpliceBoundary",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildSubMsgExactBodyLen(11, 128),
		},
		{
			Name:        "splice_boundary_16383b_submsg_2to4_varint",
			Category:    "OpaqueSpliceBoundary",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildSubMsgExactBodyLen(11, 16383),
		},
		{
			Name:        "splice_boundary_16384b_submsg_4to2_varint",
			Category:    "OpaqueSpliceBoundary",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildSubMsgExactBodyLen(11, 16384),
		},
		{
			Name:        "splice_boundary_nested_cascade_127b",
			Category:    "OpaqueSpliceBoundary",
			Schema:      "TreeNode",
			MessageType: "omnibuf.conformance.TreeNode",
			Tiers:       blindAndPlugin,
			ExpectValid: true,
			Payload:     buildCascadingBoundaryTree(3, 127),
		},

		// 2. Field #0 (self-describing name table) preservation & sparse field numbers
		{
			Name:        "splice_field0_before_and_after",
			Category:    "OpaqueSpliceField0",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildField0BeforeAfter(),
		},
		{
			Name:        "splice_field0_sparse_field_numbers",
			Category:    "OpaqueSpliceField0",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildField0WithSparseFields(),
		},
		{
			Name:        "splice_field0_nested_submsg",
			Category:    "OpaqueSpliceField0",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildNestedField0Splice(),
		},

		// 3. Out-of-order fields, duplicate field numbers (last-wins), nested containers
		{
			Name:        "splice_out_of_order_fields",
			Category:    "OpaqueSpliceLayout",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildOutOfOrderFields(),
		},
		{
			Name:        "splice_duplicate_fields_last_wins",
			Category:    "OpaqueSpliceLayout",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildDuplicateFieldsLastWins(),
		},
		{
			Name:        "splice_nested_submsg_array_map",
			Category:    "OpaqueSpliceLayout",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildNestedSubMsgArrayMap(),
		},

		// 4. Multi-mutation payloads (scalar overwrite + string length change + presence flip)
		{
			Name:        "splice_multi_mutation_present_to_absent",
			Category:    "OpaqueSpliceMultiMut",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildMultiMutationPresent(),
		},
		{
			Name:        "splice_multi_mutation_absent_to_present",
			Category:    "OpaqueSpliceMultiMut",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildMultiMutationAbsent(),
		},
		{
			Name:        "splice_multi_mutation_chained_3step",
			Category:    "OpaqueSpliceMultiMut",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
			Tiers:       allTiers,
			ExpectValid: true,
			Payload:     buildMultiMutationChained(),
		},
	}
}

// buildSubMsgExactBodyLen constructs a root message containing a WireSubMsg at fieldNum
// whose inner body is exactly targetBodyLen bytes, padded with a valid UTF-8 WireString
// at inner field 6 so the outer length prefix sits directly on the target varint boundary.
func buildSubMsgExactBodyLen(fieldNum uint32, targetBodyLen int) []byte {
	// Inner prefix: field 1 = uint 42 (tag 1 byte + varint 1 byte = 2 bytes)
	var prefix []byte
	prefix = wire.AppendTag(prefix, 1, wire.WireUint)
	prefix = wire.AppendVarint(prefix, 42)

	// Inner field 6: WireString tag (1 byte) + varint(strLen) + strLen bytes
	// Solve for strLen such that len(prefix) + 1 + VarintSize(strLen) + strLen == targetBodyLen.
	rem := targetBodyLen - len(prefix) - 1
	strLen := rem - 1
	for strLen > 0 && len(prefix)+1+wire.VarintSize(uint64(strLen))+strLen != targetBodyLen {
		strLen = rem - wire.VarintSize(uint64(strLen))
	}

	var body []byte
	body = append(body, prefix...)
	body = wire.AppendTag(body, 6, wire.WireString)
	body = wire.AppendVarint(body, uint64(strLen))
	body = append(body, bytes.Repeat([]byte{'x'}, strLen)...)

	var root []byte
	root = wire.AppendTag(root, 1, wire.WireUint)
	root = wire.AppendVarint(root, 7)
	root = wire.AppendTag(root, fieldNum, wire.WireSubMsg)
	root = wire.AppendVarint(root, uint64(len(body)))
	root = append(root, body...)
	root = wire.AppendTag(root, 6, wire.WireString)
	root = wire.AppendVarint(root, 4)
	root = append(root, "tail"...)
	return root
}

// buildCascadingBoundaryTree builds a depth-level nested TreeNode where the innermost
// submessage body is exactly leafBodyLen bytes (e.g. 127B), so growing the leaf
// cascades length-prefix expansion through ancestor containers.
func buildCascadingBoundaryTree(depth int, leafBodyLen int) []byte {
	// Innermost node: field 1 = uint 1, field 2 = string padded to leafBodyLen
	var prefix []byte
	prefix = wire.AppendTag(prefix, 1, wire.WireUint)
	prefix = wire.AppendVarint(prefix, 1)

	rem := leafBodyLen - len(prefix) - 1
	strLen := rem - 1
	for strLen > 0 && len(prefix)+1+wire.VarintSize(uint64(strLen))+strLen != leafBodyLen {
		strLen = rem - wire.VarintSize(uint64(strLen))
	}

	var inner []byte
	inner = append(inner, prefix...)
	inner = wire.AppendTag(inner, 2, wire.WireString)
	inner = wire.AppendVarint(inner, uint64(strLen))
	inner = append(inner, bytes.Repeat([]byte{'a'}, strLen)...)

	for level := 1; level < depth; level++ {
		var parent []byte
		parent = wire.AppendTag(parent, 1, wire.WireUint)
		parent = wire.AppendVarint(parent, uint64(level+1))
		parent = wire.AppendTag(parent, 4, wire.WireSubMsg)
		parent = wire.AppendVarint(parent, uint64(len(inner)))
		parent = append(parent, inner...)
		inner = parent
	}
	return inner
}

// buildField0Meta builds a valid Field #0 SchemaMeta submessage mapping field numbers to names.
func buildField0Meta(entries []struct {
	num  uint64
	name string
}) []byte {
	var mapBody []byte
	mapBody = append(mapBody, wire.WireUint, wire.WireString)
	mapBody = wire.AppendVarint(mapBody, uint64(len(entries)))
	for _, e := range entries {
		mapBody = wire.AppendVarint(mapBody, e.num)
		mapBody = wire.AppendVarint(mapBody, uint64(len(e.name)))
		mapBody = append(mapBody, e.name...)
	}

	var metaBody []byte
	metaBody = wire.AppendTag(metaBody, 2, wire.WireMap)
	metaBody = wire.AppendVarint(metaBody, uint64(len(mapBody)))
	metaBody = append(metaBody, mapBody...)

	var p []byte
	p = wire.AppendTag(p, 0, wire.WireSubMsg)
	p = wire.AppendVarint(p, uint64(len(metaBody)))
	p = append(p, metaBody...)
	return p
}

func buildField0BeforeAfter() []byte {
	var p []byte
	// Fields before Field #0
	p = wire.AppendTag(p, 1, wire.WireUint)
	p = wire.AppendVarint(p, 100)
	p = wire.AppendTag(p, 2, wire.WireUint)
	p = wire.AppendVarint(p, 200)

	// Field #0 in the middle of the message
	p = append(p, buildField0Meta([]struct {
		num  uint64
		name string
	}{
		{1, "id"},
		{2, "count"},
		{6, "label"},
		{11, "nested"},
	})...)

	// Fields after Field #0
	p = wire.AppendTag(p, 6, wire.WireString)
	p = wire.AppendVarint(p, 11)
	p = append(p, "before_mut1"...)

	var sub []byte
	sub = wire.AppendTag(sub, 1, wire.WireUint)
	sub = wire.AppendVarint(sub, 99)
	p = wire.AppendTag(p, 11, wire.WireSubMsg)
	p = wire.AppendVarint(p, uint64(len(sub)))
	p = append(p, sub...)
	return p
}

func buildField0WithSparseFields() []byte {
	var p []byte
	p = append(p, buildField0Meta([]struct {
		num  uint64
		name string
	}{
		{1, "id"},
		{6, "name"},
		{500, "sparse_500"},
		{65535, "sparse_65535"},
		{1000000, "sparse_1m"},
	})...)

	p = wire.AppendTag(p, 1, wire.WireUint)
	p = wire.AppendVarint(p, 1)
	p = wire.AppendTag(p, 500, wire.WireString)
	p = wire.AppendVarint(p, 5)
	p = append(p, "f500!"...)
	p = wire.AppendTag(p, 6, wire.WireString)
	p = wire.AppendVarint(p, 4)
	p = append(p, "core"...)
	p = wire.AppendTag(p, 65535, wire.WireUint)
	p = wire.AppendVarint(p, 65535)
	p = wire.AppendTag(p, 1000000, wire.WireSint)
	p = wire.AppendVarint(p, wire.EncodeZigZag(-42))
	return p
}

func buildNestedField0Splice() []byte {
	var inner []byte
	inner = append(inner, buildField0Meta([]struct {
		num  uint64
		name string
	}{
		{1, "inner_id"},
		{6, "inner_str"},
	})...)
	inner = wire.AppendTag(inner, 1, wire.WireUint)
	inner = wire.AppendVarint(inner, 123)
	inner = wire.AppendTag(inner, 6, wire.WireString)
	inner = wire.AppendVarint(inner, 5)
	inner = append(inner, "hello"...)

	var p []byte
	p = append(p, buildField0Meta([]struct {
		num  uint64
		name string
	}{
		{1, "outer_id"},
		{11, "child"},
	})...)
	p = wire.AppendTag(p, 1, wire.WireUint)
	p = wire.AppendVarint(p, 1)
	p = wire.AppendTag(p, 11, wire.WireSubMsg)
	p = wire.AppendVarint(p, uint64(len(inner)))
	p = append(p, inner...)
	return p
}

func buildOutOfOrderFields() []byte {
	var p []byte
	p = wire.AppendTag(p, 14, wire.WireFloat64)
	p = binary.LittleEndian.AppendUint64(p, math.Float64bits(3.14159))

	var m []byte
	m = append(m, wire.WireString, wire.WireUint)
	m = wire.AppendVarint(m, 2)
	m = wire.AppendVarint(m, 1)
	m = append(m, 'a')
	m = wire.AppendVarint(m, 10)
	m = wire.AppendVarint(m, 1)
	m = append(m, 'b')
	m = wire.AppendVarint(m, 20)
	p = wire.AppendTag(p, 12, wire.WireMap)
	p = wire.AppendVarint(p, uint64(len(m)))
	p = append(p, m...)

	var arr []byte
	arr = append(arr, wire.WireUint)
	arr = wire.AppendVarint(arr, 3)
	arr = wire.AppendVarint(arr, 1)
	arr = wire.AppendVarint(arr, 2)
	arr = wire.AppendVarint(arr, 3)
	p = wire.AppendTag(p, 10, wire.WireArray)
	p = wire.AppendVarint(p, uint64(len(arr)))
	p = append(p, arr...)

	p = wire.AppendTag(p, 6, wire.WireString)
	p = wire.AppendVarint(p, 9)
	p = append(p, "scrambled"...)

	p = wire.AppendTag(p, 4, wire.WireSint)
	p = wire.AppendVarint(p, wire.EncodeZigZag(-999))

	p = wire.AppendTag(p, 2, wire.WireUint)
	p = wire.AppendVarint(p, 42)

	p = wire.AppendTag(p, 1, wire.WireUint)
	p = wire.AppendVarint(p, 1)
	return p
}

func buildDuplicateFieldsLastWins() []byte {
	var p []byte
	// Duplicate uint field 1: 10 -> 20 -> 30
	for _, v := range []uint64{10, 20, 30} {
		p = wire.AppendTag(p, 1, wire.WireUint)
		p = wire.AppendVarint(p, v)
	}
	// Duplicate string field 6 with varying lengths (short -> long -> medium)
	for _, s := range []string{"a", string(bytes.Repeat([]byte{'z'}, 130)), "final"} {
		p = wire.AppendTag(p, 6, wire.WireString)
		p = wire.AppendVarint(p, uint64(len(s)))
		p = append(p, s...)
	}
	// Duplicate submessage field 11
	for _, v := range []uint64{1, 2} {
		var sub []byte
		sub = wire.AppendTag(sub, 1, wire.WireUint)
		sub = wire.AppendVarint(sub, v)
		p = wire.AppendTag(p, 11, wire.WireSubMsg)
		p = wire.AppendVarint(p, uint64(len(sub)))
		p = append(p, sub...)
	}
	return p
}

func buildNestedSubMsgArrayMap() []byte {
	var p []byte
	// Field 9: WireArray<WireString>
	var strArr []byte
	strArr = append(strArr, wire.WireString)
	strArr = wire.AppendVarint(strArr, 2)
	strArr = wire.AppendVarint(strArr, 3)
	strArr = append(strArr, "foo"...)
	strArr = wire.AppendVarint(strArr, 3)
	strArr = append(strArr, "bar"...)
	p = wire.AppendTag(p, 9, wire.WireArray)
	p = wire.AppendVarint(p, uint64(len(strArr)))
	p = append(p, strArr...)

	// Field 10: WireArray<WireUint>
	var uArr []byte
	uArr = append(uArr, wire.WireUint)
	uArr = wire.AppendVarint(uArr, 3)
	uArr = wire.AppendVarint(uArr, 127)
	uArr = wire.AppendVarint(uArr, 128)
	uArr = wire.AppendVarint(uArr, 16384)
	p = wire.AppendTag(p, 10, wire.WireArray)
	p = wire.AppendVarint(p, uint64(len(uArr)))
	p = append(p, uArr...)

	// Field 11: WireSubMsg containing a nested WireMap
	var innerMap []byte
	innerMap = append(innerMap, wire.WireString, wire.WireUint)
	innerMap = wire.AppendVarint(innerMap, 2)
	innerMap = wire.AppendVarint(innerMap, 2)
	innerMap = append(innerMap, "k1"...)
	innerMap = wire.AppendVarint(innerMap, 1)
	innerMap = wire.AppendVarint(innerMap, 2)
	innerMap = append(innerMap, "k2"...)
	innerMap = wire.AppendVarint(innerMap, 2)

	var sub []byte
	sub = wire.AppendTag(sub, 1, wire.WireUint)
	sub = wire.AppendVarint(sub, 55)
	sub = wire.AppendTag(sub, 12, wire.WireMap)
	sub = wire.AppendVarint(sub, uint64(len(innerMap)))
	sub = append(sub, innerMap...)

	p = wire.AppendTag(p, 11, wire.WireSubMsg)
	p = wire.AppendVarint(p, uint64(len(sub)))
	p = append(p, sub...)

	// Field 12: root WireMap<WireString, WireUint>
	p = wire.AppendTag(p, 12, wire.WireMap)
	p = wire.AppendVarint(p, uint64(len(innerMap)))
	p = append(p, innerMap...)
	return p
}

func buildMultiMutationPresent() []byte {
	var p []byte
	p = wire.AppendTag(p, 1, wire.WireUint)
	p = wire.AppendVarint(p, 42)
	p = wire.AppendTag(p, 2, wire.WireUint)
	p = wire.AppendVarint(p, 1000)
	p = wire.AppendTag(p, 3, wire.WireBoolTrue)
	p = wire.AppendTag(p, 4, wire.WireSint)
	p = wire.AppendVarint(p, wire.EncodeZigZag(-7))
	p = wire.AppendTag(p, 6, wire.WireString)
	p = wire.AppendVarint(p, 5)
	p = append(p, "short"...)

	var sub []byte
	sub = wire.AppendTag(sub, 1, wire.WireUint)
	sub = wire.AppendVarint(sub, 77)
	sub = wire.AppendTag(sub, 6, wire.WireString)
	sub = wire.AppendVarint(sub, 6)
	sub = append(sub, "nested"...)
	p = wire.AppendTag(p, 11, wire.WireSubMsg)
	p = wire.AppendVarint(p, uint64(len(sub)))
	p = append(p, sub...)

	p = wire.AppendTag(p, 14, wire.WireFloat64)
	p = binary.LittleEndian.AppendUint64(p, math.Float64bits(2.71828))
	return p
}

func buildMultiMutationAbsent() []byte {
	var p []byte
	p = wire.AppendTag(p, 1, wire.WireUint)
	p = wire.AppendVarint(p, 999999)
	p = wire.AppendTag(p, 3, wire.WireBoolFalse)
	longStr := bytes.Repeat([]byte{'m'}, 130)
	p = wire.AppendTag(p, 6, wire.WireString)
	p = wire.AppendVarint(p, uint64(len(longStr)))
	p = append(p, longStr...)
	// Field 11 intentionally absent to test presence flip during splice
	return p
}

func buildMultiMutationChained() []byte {
	var p []byte
	// Step 1 context: Field #0 + out-of-order scalar + sparse field
	p = append(p, buildField0Meta([]struct {
		num  uint64
		name string
	}{
		{1, "id"},
		{6, "text"},
		{11, "sub"},
		{65535, "ext"},
	})...)
	p = wire.AppendTag(p, 65535, wire.WireUint)
	p = wire.AppendVarint(p, 12345)
	p = wire.AppendTag(p, 1, wire.WireUint)
	p = wire.AppendVarint(p, 127)

	// Step 2 context: 127-byte string at boundary
	s127 := bytes.Repeat([]byte{'s'}, 127)
	p = wire.AppendTag(p, 6, wire.WireString)
	p = wire.AppendVarint(p, uint64(len(s127)))
	p = append(p, s127...)

	// Step 3 context: 127-byte nested submessage at boundary
	p = append(p, buildSubMsgExactBodyLen(11, 127)...)
	return p
}
