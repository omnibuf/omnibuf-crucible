// Package schemafuzz generates random valid Protobuf schemas (.proto) covering
// proto3 and Editions 2023/2024/2026, all 16 OmniBuf wire types, open/closed enums,
// oneofs, sparse field numbers up to 536,870,911, and nested maps/arrays to fuzz
// protoc-gen-omnibuf-* codegen plugins.
package schemafuzz

import (
	"fmt"
	"math/rand/v2"
	"strings"
)

// Options controls random schema generation.
type Options struct {
	Edition      string // "", "proto3", "2023", "2024", "2026"
	NumMessages  int
	MaxFields    int
	IncludeMaps  bool
	IncludeOneof bool
}

var scalarTypes = []string{
	"uint32", "uint64", "sint32", "sint64", "int32", "int64",
	"fixed32", "fixed64", "sfixed32", "sfixed64",
	"float", "double", "bool", "string", "bytes",
}

var mapKeyTypes = []string{
	"string", "uint32", "uint64", "sint32", "sint64", "int32", "int64",
	"fixed32", "fixed64", "sfixed32", "sfixed64", "bool",
}

// GenerateProto emits a random syntactically valid .proto file for the given seed.
func GenerateProto(seed uint64, opts Options) string {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	ed := opts.Edition
	if ed == "" {
		editions := []string{"proto3", "2023", "2024", "2026"}
		ed = editions[rng.IntN(len(editions))]
	}
	numMsgs := opts.NumMessages
	if numMsgs <= 0 {
		numMsgs = 2 + rng.IntN(3)
	}
	maxFields := opts.MaxFields
	if maxFields <= 0 {
		maxFields = 10
	}

	var b strings.Builder
	if ed == "proto3" {
		b.WriteString("syntax = \"proto3\";\n")
	} else {
		fmt.Fprintf(&b, "edition = %q;\n", ed)
	}
	fmt.Fprintf(&b, "package omnibuf.fuzz.s%d;\n\n", seed%100000)

	// Emit an enum (closed on editions when randomly chosen)
	b.WriteString("enum FuzzStatus {\n")
	if ed != "proto3" && rng.IntN(2) == 0 {
		b.WriteString("  option features.enum_type = CLOSED;\n")
	}
	b.WriteString("  FUZZ_STATUS_UNSPECIFIED = 0;\n")
	b.WriteString("  FUZZ_STATUS_OK = 1;\n")
	b.WriteString("  FUZZ_STATUS_ERR = 2;\n")
	b.WriteString("}\n\n")

	for mIdx := range numMsgs {
		msgName := fmt.Sprintf("FuzzMsg%d", mIdx)
		fmt.Fprintf(&b, "message %s {\n", msgName)
		used := make(map[uint32]bool)
		fieldCount := 3 + rng.IntN(maxFields-2)

		nextFieldNum := func() uint32 {
			for {
				var n uint32
				switch rng.IntN(5) {
				case 0:
					n = uint32(1 + rng.IntN(15)) // 1-byte tag
				case 1:
					n = uint32(16 + rng.IntN(240)) // 2-byte tag
				case 2:
					n = uint32(256 + rng.IntN(16000)) // 2..3-byte tag
				case 3:
					n = uint32(20000 + rng.IntN(500000)) // 3..4-byte tag
				default:
					// Sparse high field numbers up to 536,870,911
					n = uint32(20000 + rng.IntN(536850911))
				}
				if n >= 19000 && n <= 19999 {
					continue // Protobuf reserved range
				}
				if !used[n] {
					used[n] = true
					return n
				}
			}
		}

		for fIdx := range fieldCount {
			fnum := nextFieldNum()
			fname := fmt.Sprintf("field%d", fIdx)
			kind := rng.IntN(10)
			switch {
			case kind == 0 && opts.IncludeMaps:
				kt := mapKeyTypes[rng.IntN(len(mapKeyTypes))]
				vt := scalarTypes[rng.IntN(len(scalarTypes))]
				if mIdx > 0 && rng.IntN(3) == 0 {
					vt = fmt.Sprintf("FuzzMsg%d", rng.IntN(mIdx))
				}
				fmt.Fprintf(&b, "  map<%s, %s> %s = %d;\n", kt, vt, fname, fnum)
			case kind == 1:
				et := scalarTypes[rng.IntN(len(scalarTypes))]
				if mIdx > 0 && rng.IntN(3) == 0 {
					et = fmt.Sprintf("FuzzMsg%d", rng.IntN(mIdx))
				}
				fmt.Fprintf(&b, "  repeated %s %s = %d;\n", et, fname, fnum)
			case kind == 2 && mIdx > 0:
				sub := fmt.Sprintf("FuzzMsg%d", rng.IntN(mIdx))
				fmt.Fprintf(&b, "  %s %s = %d;\n", sub, fname, fnum)
			case kind == 3:
				fmt.Fprintf(&b, "  FuzzStatus %s = %d;\n", fname, fnum)
			default:
				st := scalarTypes[rng.IntN(len(scalarTypes))]
				fmt.Fprintf(&b, "  %s %s = %d;\n", st, fname, fnum)
			}
		}

		if opts.IncludeOneof {
			n1 := nextFieldNum()
			n2 := nextFieldNum()
			b.WriteString("  oneof choice {\n")
			fmt.Fprintf(&b, "    string choice_str = %d;\n", n1)
			fmt.Fprintf(&b, "    sfixed64 choice_sf64 = %d;\n", n2)
			b.WriteString("  }\n")
		}

		b.WriteString("}\n\n")
	}

	return b.String()
}
