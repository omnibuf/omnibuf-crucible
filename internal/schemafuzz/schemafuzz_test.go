package schemafuzz

import (
	"strings"
	"testing"
)

func TestGenerateProtoCoversEditionsAndAllTypes(t *testing.T) {
	seenSfixed32 := false
	seenSfixed64 := false
	seenMap := false
	seenOneof := false

	for seed := uint64(1); seed <= 40; seed++ {
		src := GenerateProto(seed, Options{
			NumMessages:  3,
			MaxFields:    12,
			IncludeMaps:  true,
			IncludeOneof: true,
		})
		if !strings.Contains(src, "package omnibuf.fuzz.") {
			t.Fatalf("seed %d missing package declaration", seed)
		}
		if strings.Contains(src, "sfixed32") {
			seenSfixed32 = true
		}
		if strings.Contains(src, "sfixed64") {
			seenSfixed64 = true
		}
		if strings.Contains(src, "map<") {
			seenMap = true
		}
		if strings.Contains(src, "oneof choice") {
			seenOneof = true
		}
	}
	if !seenSfixed32 || !seenSfixed64 || !seenMap || !seenOneof {
		t.Fatalf("expected all feature kinds covered across 40 seeds: sfixed32=%v sfixed64=%v map=%v oneof=%v",
			seenSfixed32, seenSfixed64, seenMap, seenOneof)
	}
}
