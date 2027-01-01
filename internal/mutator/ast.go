package mutator

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"sort"

	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

// ASTMessage models a structure-aware OmniBuf wire message that can be mutated
// cleanly and emitted as valid or intentionally near-valid wire bytes.
type ASTMessage struct {
	SchemaMeta map[uint32]string // Optional Field #0 field names
	Fields     []ASTField
}

// ASTField represents a single OmniBuf wire field with optional encoding quirks.
type ASTField struct {
	FieldNum      uint32
	WireType      uint8
	VarintWidth   int // 0 = minimal; 2/4/9 = non-minimal overlong Prefix-Varint
	LenDelta      int // 0 = exact; +/-1 = intentional off-by-1 ByteLen corruption
	UintVal       uint64
	SintVal       int64
	BoolVal       bool
	Fixed32Val    uint32
	Fixed64Val    uint64
	Float32Val    float32
	Float64Val    float64
	StrVal        string
	BytesVal      []byte
	SubMsg        *ASTMessage
	ArrayElemWT   uint8
	ArrayUints    []uint64
	ArrayStrings  []string
	MapEntries    []ASTMapEntry
	ExtID         uint8
	ExtBody       []byte
	CorruptTagRaw []byte
}

// ASTMapEntry represents one key/value entry inside a WireMap AST node.
type ASTMapEntry struct {
	Key string
	Val uint64
}

// ASTGenerator synthesizes and mutates structured OmniBuf messages targeting
// TestAllTypes, PeerUpdate, and arbitrary schema-less packets.
type ASTGenerator struct{}

// NewASTGenerator returns a new structure-aware OmniBuf AST generator.
func NewASTGenerator() *ASTGenerator {
	return &ASTGenerator{}
}

// GenerateValid builds a valid structured OmniBuf packet matching TestAllTypes or PeerUpdate.
func (g *ASTGenerator) GenerateValid(rng *rand.Rand, schema string, depth int) *ASTMessage {
	msg := &ASTMessage{}
	if rng.IntN(4) == 0 && depth == 0 {
		msg.SchemaMeta = schemaMetaFor(schema)
	}

	fieldCount := 2 + rng.IntN(7)
	for range fieldCount {
		msg.Fields = append(msg.Fields, g.randomFieldForSchema(rng, schema, depth))
	}
	return msg
}

// MutateAST applies structural mutations to msg: non-minimal varints, duplicate keys,
// out-of-order fields, Field #0 injection, WireExtended injection, or off-by-1 container lengths.
func (g *ASTGenerator) MutateAST(rng *rand.Rand, msg *ASTMessage, allowInvalid bool) *ASTMessage {
	clone := cloneMessage(msg)
	if len(clone.Fields) == 0 {
		clone.Fields = append(clone.Fields, g.randomFieldForSchema(rng, "TestAllTypes", 0))
	}

	switch rng.IntN(8) {
	case 0: // Non-minimal Prefix-Varint encoding (spec-valid, stresses fast-path decoders!)
		idx := rng.IntN(len(clone.Fields))
		widths := []int{2, 4, 9}
		clone.Fields[idx].VarintWidth = widths[rng.IntN(len(widths))]
	case 1: // Duplicate field key (tests last-write-wins / concatenation semantics)
		idx := rng.IntN(len(clone.Fields))
		dup := clone.Fields[idx]
		dup.UintVal += 1
		dup.StrVal = dup.StrVal + "_dup"
		clone.Fields = append(clone.Fields, dup)
	case 2: // Shuffle fields out-of-order
		rng.Shuffle(len(clone.Fields), func(i, j int) {
			clone.Fields[i], clone.Fields[j] = clone.Fields[j], clone.Fields[i]
		})
	case 3: // Inject Field #0 metadata
		if clone.SchemaMeta == nil {
			clone.SchemaMeta = map[uint32]string{
				1:  "f1_uint32",
				6:  "f6_string",
				12: "f12_map_str_uint",
				20: "f20_overflow_str",
			}
		} else {
			clone.SchemaMeta[uint32(1+rng.IntN(20))] = randomEdgeString(rng)
		}
	case 4: // Append unknown WireExtended field (valid unknown extension skipping)
		clone.Fields = append(clone.Fields, ASTField{
			FieldNum: uint32(100 + rng.IntN(500)),
			WireType: wire.WireExtended,
			ExtID:    uint8(1 + rng.IntN(120)),
			ExtBody:  []byte{0xde, 0xad, 0xbe, 0xef},
		})
	case 5: // Append high overflow field number (16..536870911)
		highIDs := []uint32{16, 20, 127, 128, 2048, 65535, wire.MaxFieldNumber}
		clone.Fields = append(clone.Fields, ASTField{
			FieldNum: highIDs[rng.IntN(len(highIDs))],
			WireType: wire.WireString,
			StrVal:   randomEdgeString(rng),
		})
	case 6: // Mutate scalar edge values
		idx := rng.IntN(len(clone.Fields))
		f := &clone.Fields[idx]
		f.UintVal = boundaryVarints[rng.IntN(len(boundaryVarints))]
		f.SintVal = randomEdgeSint(rng)
		f.Float64Val = randomEdgeFloat64(rng)
		f.StrVal = randomEdgeString(rng)
	case 7: // Near-valid off-by-1 ByteLen corruption (only when allowInvalid is true)
		if allowInvalid {
			idx := rng.IntN(len(clone.Fields))
			if rng.IntN(2) == 0 {
				clone.Fields[idx].LenDelta = 1
			} else {
				clone.Fields[idx].LenDelta = -1
			}
		}
	}
	return clone
}

// Emit serializes an ASTMessage into OmniBuf wire bytes.
func (m *ASTMessage) Emit() []byte {
	var buf []byte
	if len(m.SchemaMeta) > 0 {
		buf = appendField0(buf, m.SchemaMeta)
	}
	for _, f := range m.Fields {
		buf = emitField(buf, f)
	}
	return buf
}

// GenerateConcatenated builds two independent messages concatenated back-to-back,
// exercising OmniBuf's zero-copy concatenation & last-write-wins behavior.
func (g *ASTGenerator) GenerateConcatenated(rng *rand.Rand, schema string) []byte {
	a := g.GenerateValid(rng, schema, 0)
	b := g.GenerateValid(rng, schema, 0)
	out := a.Emit()
	out = append(out, b.Emit()...)
	return out
}

// BuildSpliceScript encodes a compact Phase 2 field-10 splice_script payload describing
// a sequence of (field_number, op, payload) mutations for Opaque splice fuzzing.
func BuildSpliceScript(rng *rand.Rand) []byte {
	ops := 1 + rng.IntN(6)
	var script []byte
	script = wire.AppendVarint(script, uint64(ops))
	for range ops {
		fnum := uint32(1 + rng.IntN(16))
		op := uint8(rng.IntN(3)) // 0=set_uint, 1=set_string_grow, 2=set_string_shrink
		script = wire.AppendVarint(script, uint64(fnum))
		script = append(script, op)
		switch op {
		case 0:
			script = wire.AppendVarint(script, boundaryVarints[rng.IntN(len(boundaryVarints))])
		case 1:
			// Cross 1B -> 2B -> 3B varint length boundaries (127, 128, 300 bytes)
			sizes := []int{0, 1, 127, 128, 260}
			sz := sizes[rng.IntN(len(sizes))]
			script = wire.AppendVarint(script, uint64(sz))
			for i := 0; i < sz; i++ {
				script = append(script, byte('a'+(i%26)))
			}
		case 2:
			script = wire.AppendVarint(script, 1)
			script = append(script, 'z')
		}
	}
	return script
}

func (g *ASTGenerator) randomFieldForSchema(rng *rand.Rand, schema string, depth int) ASTField {
	if schema == "PeerUpdate" {
		return g.randomPeerUpdateField(rng, depth)
	}
	return g.randomTestAllTypesField(rng, depth)
}

func (g *ASTGenerator) randomTestAllTypesField(rng *rand.Rand, depth int) ASTField {
	switch rng.IntN(15) {
	case 0:
		return ASTField{FieldNum: 1, WireType: wire.WireUint, UintVal: uint64(rng.Uint32())}
	case 1:
		return ASTField{FieldNum: 2, WireType: wire.WireUint, UintVal: boundaryVarints[rng.IntN(len(boundaryVarints))]}
	case 2:
		return ASTField{FieldNum: 3, WireType: wire.WireSint, SintVal: int64(int32(randomEdgeSint(rng)))}
	case 3:
		return ASTField{FieldNum: 4, WireType: wire.WireSint, SintVal: randomEdgeSint(rng)}
	case 4:
		b := rng.IntN(2) == 1
		wt := wire.WireBoolFalse
		if b {
			wt = wire.WireBoolTrue
		}
		return ASTField{FieldNum: 5, WireType: wt, BoolVal: b}
	case 5:
		return ASTField{FieldNum: 6, WireType: wire.WireString, StrVal: randomEdgeString(rng)}
	case 6:
		n := rng.IntN(16)
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.IntN(256))
		}
		return ASTField{FieldNum: 7, WireType: wire.WireBytes, BytesVal: b}
	case 7:
		if depth < 2 {
			sub := &ASTMessage{
				Fields: []ASTField{
					{FieldNum: 1, WireType: wire.WireUint, UintVal: uint64(rng.IntN(1000))},
					{FieldNum: 2, WireType: wire.WireString, StrVal: randomEdgeString(rng)},
					{FieldNum: 3, WireType: wire.WireBoolTrue, BoolVal: true},
					{FieldNum: 4, WireType: wire.WireSint, SintVal: randomEdgeSint(rng)},
				},
			}
			return ASTField{FieldNum: 8, WireType: wire.WireSubMsg, SubMsg: sub}
		}
		return ASTField{FieldNum: 1, WireType: wire.WireUint, UintVal: 7}
	case 8:
		n := rng.IntN(4)
		arr := make([]string, n)
		for i := range arr {
			arr[i] = randomEdgeString(rng)
		}
		return ASTField{FieldNum: 9, WireType: wire.WireArray, ArrayElemWT: wire.WireString, ArrayStrings: arr}
	case 9:
		n := rng.IntN(5)
		arr := make([]uint64, n)
		for i := range arr {
			arr[i] = uint64(rng.Uint32())
		}
		return ASTField{FieldNum: 10, WireType: wire.WireArray, ArrayElemWT: wire.WireUint, ArrayUints: arr}
	case 10:
		entries := []ASTMapEntry{
			{Key: "alpha", Val: uint64(rng.IntN(1000))},
			{Key: "zeta", Val: boundaryVarints[rng.IntN(len(boundaryVarints))]},
		}
		if rng.IntN(2) == 0 {
			entries = append(entries, ASTMapEntry{Key: "beta_🚀", Val: 42})
		}
		return ASTField{FieldNum: 12, WireType: wire.WireMap, MapEntries: entries}
	case 11:
		return ASTField{FieldNum: 13, WireType: wire.WireFloat32, Float32Val: float32(randomEdgeFloat64(rng))}
	case 12:
		return ASTField{FieldNum: 14, WireType: wire.WireFloat64, Float64Val: randomEdgeFloat64(rng)}
	case 13:
		return ASTField{FieldNum: 15, WireType: wire.WireFixed32, Fixed32Val: rng.Uint32()}
	default:
		return ASTField{FieldNum: 20, WireType: wire.WireString, StrVal: randomEdgeString(rng)}
	}
}

func (g *ASTGenerator) randomPeerUpdateField(rng *rand.Rand, depth int) ASTField {
	switch rng.IntN(8) {
	case 0:
		return ASTField{FieldNum: 1, WireType: wire.WireUint, UintVal: uint64(64512 + rng.IntN(1000))}
	case 1:
		return ASTField{FieldNum: 2, WireType: wire.WireString, StrVal: randomEdgeString(rng)}
	case 2:
		if rng.IntN(2) == 0 {
			return ASTField{FieldNum: 3, WireType: wire.WireBoolFalse}
		}
		return ASTField{FieldNum: 3, WireType: wire.WireBoolTrue, BoolVal: true}
	case 3:
		return ASTField{FieldNum: 4, WireType: wire.WireUint, UintVal: boundaryVarints[rng.IntN(len(boundaryVarints))]}
	case 4:
		return ASTField{FieldNum: 5, WireType: wire.WireSint, SintVal: int64(-120 + rng.IntN(140))}
	case 5:
		return ASTField{FieldNum: 6, WireType: wire.WireFloat64, Float64Val: randomEdgeFloat64(rng)}
	case 6:
		return ASTField{FieldNum: 7, WireType: wire.WireArray, ArrayElemWT: wire.WireString, ArrayStrings: []string{"edge", randomEdgeString(rng)}}
	default:
		if depth < 1 {
			loc := &ASTMessage{
				Fields: []ASTField{
					{FieldNum: 1, WireType: wire.WireString, StrVal: "eu-central"},
					{FieldNum: 4, WireType: wire.WireUint, UintVal: uint64(rng.IntN(100))},
				},
			}
			return ASTField{FieldNum: 9, WireType: wire.WireSubMsg, SubMsg: loc}
		}
		return ASTField{FieldNum: 11, WireType: wire.WireUint, UintVal: uint64(1 + rng.IntN(999999))}
	}
}

func emitField(buf []byte, f ASTField) []byte {
	if len(f.CorruptTagRaw) > 0 {
		return append(buf, f.CorruptTagRaw...)
	}
	tag := (uint64(f.FieldNum) << 4) | uint64(f.WireType&0x0F)
	buf = appendVarintWidth(buf, tag, f.VarintWidth)

	switch f.WireType {
	case wire.WireUint:
		buf = appendVarintWidth(buf, f.UintVal, f.VarintWidth)
	case wire.WireSint:
		buf = appendVarintWidth(buf, wire.EncodeZigZag(f.SintVal), f.VarintWidth)
	case wire.WireBoolFalse, wire.WireBoolTrue:
		// zero payload bytes
	case wire.WireFixed32, wire.WireSfixed32:
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], f.Fixed32Val)
		buf = append(buf, b[:]...)
	case wire.WireFixed64, wire.WireSfixed64:
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], f.Fixed64Val)
		buf = append(buf, b[:]...)
	case wire.WireFloat32:
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], math.Float32bits(f.Float32Val))
		buf = append(buf, b[:]...)
	case wire.WireFloat64:
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(f.Float64Val))
		buf = append(buf, b[:]...)
	case wire.WireString:
		declLen := adjustedLen(len(f.StrVal), f.LenDelta)
		buf = appendVarintWidth(buf, uint64(declLen), f.VarintWidth)
		buf = append(buf, f.StrVal...)
	case wire.WireBytes:
		declLen := adjustedLen(len(f.BytesVal), f.LenDelta)
		buf = appendVarintWidth(buf, uint64(declLen), f.VarintWidth)
		buf = append(buf, f.BytesVal...)
	case wire.WireSubMsg:
		var body []byte
		if f.SubMsg != nil {
			body = f.SubMsg.Emit()
		}
		declLen := adjustedLen(len(body), f.LenDelta)
		buf = appendVarintWidth(buf, uint64(declLen), f.VarintWidth)
		buf = append(buf, body...)
	case wire.WireArray:
		var body []byte
		body = append(body, f.ArrayElemWT)
		if f.ArrayElemWT == wire.WireString {
			body = wire.AppendVarint(body, uint64(len(f.ArrayStrings)))
			for _, s := range f.ArrayStrings {
				body = wire.AppendVarint(body, uint64(len(s)))
				body = append(body, s...)
			}
		} else {
			body = wire.AppendVarint(body, uint64(len(f.ArrayUints)))
			for _, u := range f.ArrayUints {
				body = wire.AppendVarint(body, u)
			}
		}
		declLen := adjustedLen(len(body), f.LenDelta)
		buf = appendVarintWidth(buf, uint64(declLen), f.VarintWidth)
		buf = append(buf, body...)
	case wire.WireMap:
		entries := append([]ASTMapEntry(nil), f.MapEntries...)
		sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })
		var body []byte
		body = append(body, wire.WireString, wire.WireUint)
		body = wire.AppendVarint(body, uint64(len(entries)))
		for _, e := range entries {
			body = wire.AppendVarint(body, uint64(len(e.Key)))
			body = append(body, e.Key...)
			body = wire.AppendVarint(body, e.Val)
		}
		declLen := adjustedLen(len(body), f.LenDelta)
		buf = appendVarintWidth(buf, uint64(declLen), f.VarintWidth)
		buf = append(buf, body...)
	case wire.WireExtended:
		var body []byte
		body = append(body, f.ExtID)
		body = append(body, f.ExtBody...)
		declLen := adjustedLen(len(body), f.LenDelta)
		buf = appendVarintWidth(buf, uint64(declLen), f.VarintWidth)
		buf = append(buf, body...)
	}
	return buf
}

func appendField0(dst []byte, fields map[uint32]string) []byte {
	keys := make([]uint32, 0, len(fields))
	for k := range fields {
		if k > 0 && k <= wire.MaxFieldNumber {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	if len(keys) == 0 {
		return dst
	}

	var mapBody []byte
	mapBody = append(mapBody, wire.WireUint, wire.WireString)
	mapBody = wire.AppendVarint(mapBody, uint64(len(keys)))
	for _, k := range keys {
		name := fields[k]
		mapBody = wire.AppendVarint(mapBody, uint64(k))
		mapBody = wire.AppendVarint(mapBody, uint64(len(name)))
		mapBody = append(mapBody, name...)
	}

	var metaBody []byte
	metaBody = wire.AppendTag(metaBody, 2, wire.WireMap)
	metaBody = wire.AppendVarint(metaBody, uint64(len(mapBody)))
	metaBody = append(metaBody, mapBody...)

	dst = wire.AppendTag(dst, 0, wire.WireSubMsg)
	dst = wire.AppendVarint(dst, uint64(len(metaBody)))
	dst = append(dst, metaBody...)
	return dst
}

func appendVarintWidth(dst []byte, v uint64, width int) []byte {
	if width > 0 {
		return wire.AppendOverlongVarint(dst, v, width)
	}
	return wire.AppendVarint(dst, v)
}

func adjustedLen(actual, delta int) int {
	v := actual + delta
	if v < 0 {
		return 0
	}
	return v
}

func cloneMessage(m *ASTMessage) *ASTMessage {
	if m == nil {
		return &ASTMessage{}
	}
	out := &ASTMessage{
		Fields: make([]ASTField, len(m.Fields)),
	}
	if m.SchemaMeta != nil {
		out.SchemaMeta = make(map[uint32]string, len(m.SchemaMeta))
		for k, v := range m.SchemaMeta {
			out.SchemaMeta[k] = v
		}
	}
	for i, f := range m.Fields {
		out.Fields[i] = f
		if f.SubMsg != nil {
			out.Fields[i].SubMsg = cloneMessage(f.SubMsg)
		}
	}
	return out
}

func schemaMetaFor(schema string) map[uint32]string {
	if schema == "PeerUpdate" {
		return map[uint32]string{
			1: "asn", 2: "router_id", 3: "active", 4: "uptime_sec",
			5: "rssi_dbm", 6: "cpu_load", 7: "tags", 9: "location", 11: "sequence",
		}
	}
	return map[uint32]string{
		1: "f1_uint32", 2: "f2_uint64", 3: "f3_sint32", 4: "f4_sint64",
		5: "f5_bool", 6: "f6_string", 7: "f7_bytes", 8: "f8_sub_msg",
		12: "f12_map_str_uint", 14: "f14_float64", 20: "f20_overflow_str",
	}
}

func randomEdgeSint(rng *rand.Rand) int64 {
	vals := []int64{0, 1, -1, 63, -64, 64, -65, 16383, -16384, math.MaxInt32, math.MinInt32, math.MaxInt64, math.MinInt64}
	return vals[rng.IntN(len(vals))]
}

func randomEdgeFloat64(rng *rand.Rand) float64 {
	vals := []float64{0.0, math.Copysign(0, -1), 1.0, -1.0, 0.000125, 1e-5, 1e-7, 1.5e7, 1e16, 3.141592653589793, math.SmallestNonzeroFloat64, math.MaxFloat64}
	return vals[rng.IntN(len(vals))]
}

func randomEdgeString(rng *rand.Rand) string {
	vals := []string{
		"",
		"a",
		"omnibuf",
		"a\x00b",
		"🚀_astral",
		"！_fullwidth",
		"café",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	return vals[rng.IntN(len(vals))]
}
