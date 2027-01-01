package wire

import (
	"bytes"
	"math"
	"testing"
)

func TestVarintRoundTripAndOverlong(t *testing.T) {
	values := []uint64{
		0, 1, 127, 128, 16383, 16384, 536870911, 536870912,
		(1 << 53) - 1, 1 << 53, (1 << 53) + 1, math.MaxInt64, math.MaxUint64,
	}
	for _, v := range values {
		enc := AppendVarint(nil, v)
		got, n := DecodeVarint(enc)
		if n != len(enc) || got != v {
			t.Fatalf("DecodeVarint(%x) = (%d, %d), want (%d, %d)", enc, got, n, v, len(enc))
		}
	}

	// Non-minimal overlong encodings must decode to exact value.
	for _, width := range []int{2, 4, 9} {
		enc := AppendOverlongVarint(nil, 42, width)
		if len(enc) != width {
			t.Fatalf("AppendOverlongVarint(42, %d) len = %d", width, len(enc))
		}
		got, n := DecodeVarint(enc)
		if got != 42 || n != width {
			t.Fatalf("overlong decode width=%d got=(%d,%d)", width, got, n)
		}
	}
}

func TestReservedNineByteMarkersRejected(t *testing.T) {
	for _, b0 := range []byte{0x08, 0x10, 0x18, 0x80, 0xf8} {
		raw := []byte{b0, 1, 2, 3, 4, 5, 6, 7, 8}
		if _, n := DecodeVarint(raw); n != 0 {
			t.Fatalf("expected reserved marker 0x%02x to fail, decoded n=%d", b0, n)
		}
	}
}

func TestValidatePacketInvariants(t *testing.T) {
	// Valid packet with string + array + map + Field #0
	var p []byte
	p = AppendTag(p, 1, WireUint)
	p = AppendVarint(p, 12345)
	p = AppendTag(p, 6, WireString)
	p = AppendVarint(p, 5)
	p = append(p, "hello"...)
	if err := ValidatePacket(p); err != nil {
		t.Fatalf("valid packet failed: %v", err)
	}

	// Invalid UTF-8 lone surrogate must be rejected
	var badUTF8 []byte
	badUTF8 = AppendTag(badUTF8, 6, WireString)
	badUTF8 = AppendVarint(badUTF8, 3)
	badUTF8 = append(badUTF8, 0xed, 0xa0, 0x80)
	if err := ValidatePacket(badUTF8); err != ErrInvalidUTF8 {
		t.Fatalf("expected ErrInvalidUTF8, got %v", err)
	}

	// Non-zero upper 4 bits on WireArray element type must be rejected
	var badArr []byte
	badArr = AppendTag(badArr, 10, WireArray)
	badArr = AppendVarint(badArr, 2)
	badArr = append(badArr, 0x10, 0x01)
	if err := ValidatePacket(badArr); err == nil {
		t.Fatal("expected error on WireArray with upper 4 bits set")
	}

	// Canonical map key ordering check
	var unorderedMap []byte
	unorderedMap = AppendTag(unorderedMap, 12, WireMap)
	var body []byte
	body = append(body, WireString, WireUint)
	body = AppendVarint(body, 2)
	body = AppendVarint(body, 1)
	body = append(body, 'z')
	body = AppendVarint(body, 1)
	body = AppendVarint(body, 1)
	body = append(body, 'a')
	body = AppendVarint(body, 2)
	unorderedMap = AppendVarint(unorderedMap, uint64(len(body)))
	unorderedMap = append(unorderedMap, body...)
	if err := ValidatePacket(unorderedMap); err != nil {
		t.Fatalf("unordered map is structurally valid wire, got %v", err)
	}
	if err := VerifyCanonicalStringMapOrder(unorderedMap); err == nil {
		t.Fatal("expected VerifyCanonicalStringMapOrder to fail on 'z' before 'a'")
	}
}

func TestZigZagRoundTrip(t *testing.T) {
	for _, n := range []int64{0, -1, 1, -2, 2, math.MinInt32, math.MaxInt32, math.MinInt64, math.MaxInt64} {
		if got := DecodeZigZag(EncodeZigZag(n)); got != n {
			t.Fatalf("zigzag(%d) -> %d", n, got)
		}
	}
	if !bytes.Equal(AppendVarint(nil, 0), []byte{0x01}) {
		t.Fatal("expected 0 -> 0x01")
	}
}
