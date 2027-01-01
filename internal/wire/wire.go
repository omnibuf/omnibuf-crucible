// Package wire implements OmniBuf v2.1 binary wire format primitives,
// Prefix-Varint codecs, container header validation, and structural verification.
package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// Explicit 4-bit Wire Types (0..15).
const (
	WireUint      uint8 = 0
	WireSint      uint8 = 1
	WireBoolFalse uint8 = 2
	WireBoolTrue  uint8 = 3
	WireFixed32   uint8 = 4
	WireFixed64   uint8 = 5
	WireSfixed32  uint8 = 6
	WireSfixed64  uint8 = 7
	WireFloat32   uint8 = 8
	WireFloat64   uint8 = 9
	WireString    uint8 = 10
	WireBytes     uint8 = 11
	WireSubMsg    uint8 = 12
	WireArray     uint8 = 13
	WireMap       uint8 = 14
	WireExtended  uint8 = 15
)

const (
	// MaxNestingDepth is the canonical OmniBuf container recursion limit.
	MaxNestingDepth = 32
	// MaxFieldNumber is the maximum valid Protobuf/OmniBuf field number (2^29 - 1).
	MaxFieldNumber = 536870911
)

var (
	ErrCorruptWire = errors.New("omnibuf: corrupt wire packet")
	ErrMaxDepth    = errors.New("omnibuf: nesting depth limit exceeded")
	ErrInvalidUTF8 = errors.New("omnibuf: invalid UTF-8 in WireString")
)

// EncodeZigZag maps signed integers to unsigned integers so small negative values stay compact.
func EncodeZigZag(n int64) uint64 {
	return uint64((n << 1) ^ (n >> 63))
}

// DecodeZigZag maps a ZigZag-encoded unsigned integer back to int64.
func DecodeZigZag(u uint64) int64 {
	return int64(u>>1) ^ -int64(u&1)
}

// VarintSize returns the minimal encoded byte width (1, 2, 4, or 9) of a Prefix-Varint.
func VarintSize(v uint64) int {
	if v <= 127 {
		return 1
	}
	if v <= 16383 {
		return 2
	}
	if v <= 536870911 {
		return 4
	}
	return 9
}

// AppendVarint appends a minimal Prefix-Varint encoding of v to dst.
func AppendVarint(dst []byte, v uint64) []byte {
	if v <= 127 {
		return append(dst, byte(v<<1)|1)
	}
	if v <= 16383 {
		u := uint16(v<<2) | 2
		return append(dst, byte(u), byte(u>>8))
	}
	if v <= 536870911 {
		u := uint32(v<<3) | 4
		return append(dst, byte(u), byte(u>>8), byte(u>>16), byte(u>>24))
	}
	return append(dst,
		0x00,
		byte(v), byte(v>>8), byte(v>>16), byte(v>>24),
		byte(v>>32), byte(v>>40), byte(v>>48), byte(v>>56),
	)
}

// AppendOverlongVarint encodes v using an explicit Prefix-Varint width (1, 2, 4, or 9)
// when v fits in that width, falling back to minimal encoding otherwise.
func AppendOverlongVarint(dst []byte, v uint64, width int) []byte {
	switch width {
	case 1:
		if v <= 127 {
			return append(dst, byte(v<<1)|1)
		}
	case 2:
		if v <= 16383 {
			u := uint16(v<<2) | 2
			return append(dst, byte(u), byte(u>>8))
		}
	case 4:
		if v <= 536870911 {
			u := uint32(v<<3) | 4
			return append(dst, byte(u), byte(u>>8), byte(u>>16), byte(u>>24))
		}
	case 9:
		return append(dst,
			0x00,
			byte(v), byte(v>>8), byte(v>>16), byte(v>>24),
			byte(v>>32), byte(v>>40), byte(v>>48), byte(v>>56),
		)
	}
	return AppendVarint(dst, v)
}

// DecodeVarint decodes a Prefix-Varint from b and returns (value, bytesRead).
// Returns (0, 0) on truncated input or reserved 9-byte prefix bytes (b0&0x07 == 0 && b0 != 0).
func DecodeVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	b0 := b[0]
	if b0&1 != 0 {
		return uint64(b0 >> 1), 1
	}
	if b0&2 != 0 {
		if len(b) < 2 {
			return 0, 0
		}
		return uint64(binary.LittleEndian.Uint16(b[:2]) >> 2), 2
	}
	if b0&4 != 0 {
		if len(b) < 4 {
			return 0, 0
		}
		return uint64(binary.LittleEndian.Uint32(b[:4]) >> 3), 4
	}
	if b0 == 0 && len(b) >= 9 {
		return binary.LittleEndian.Uint64(b[1:9]), 9
	}
	return 0, 0
}

// AppendTag appends a field tag (fieldNum << 4 | wireType) as a Prefix-Varint.
func AppendTag(dst []byte, fieldNum uint32, wt uint8) []byte {
	tag := (uint64(fieldNum) << 4) | uint64(wt&0x0F)
	return AppendVarint(dst, tag)
}

// DecodeTag decodes a field tag into (fieldNum, wireType, bytesRead).
func DecodeTag(b []byte) (uint32, uint8, int) {
	tag, n := DecodeVarint(b)
	if n == 0 {
		return 0, 0, 0
	}
	fnum := tag >> 4
	if fnum > MaxFieldNumber {
		return 0, 0, 0
	}
	return uint32(fnum), uint8(tag & 0x0F), n
}

// IsValidMapKeyWireType reports whether wt is permitted as a WireMap key type.
func IsValidMapKeyWireType(wt uint8) bool {
	switch wt {
	case WireUint, WireSint, WireBoolFalse, WireFixed32, WireFixed64, WireSfixed32, WireSfixed64, WireString:
		return true
	default:
		return false
	}
}

// IsValidMapValWireType reports whether wt is permitted as a WireMap value type.
func IsValidMapValWireType(wt uint8) bool {
	return wt <= WireExtended && wt != WireBoolTrue
}

// ParseArrayHeader validates [ElemType:1B][Count:Prefix-Varint] and bounds count before allocation.
func ParseArrayHeader(body []byte) (elem uint8, count, pos int, ok bool) {
	if len(body) < 2 {
		return 0, 0, 0, false
	}
	elem = body[0]
	if elem > WireExtended || elem == WireBoolTrue {
		return 0, 0, 0, false
	}
	c, n := DecodeVarint(body[1:])
	if n == 0 {
		return 0, 0, 0, false
	}
	pos = 1 + n
	remaining := len(body) - pos
	width := 0
	switch elem {
	case WireBoolFalse:
		width = 1
	case WireFixed32, WireFloat32, WireSfixed32:
		width = 4
	case WireFixed64, WireFloat64, WireSfixed64:
		width = 8
	}
	if width > 0 {
		if remaining%width != 0 || c != uint64(remaining/width) {
			return 0, 0, 0, false
		}
	} else if (c == 0 && remaining != 0) || c > uint64(remaining) {
		return 0, 0, 0, false
	}
	return elem, int(c), pos, true
}

// ParseMapHeader validates [KeyType:1B][ValType:1B][Count:Prefix-Varint] and bounds count before allocation.
func ParseMapHeader(body []byte) (keyWT, valWT uint8, count, pos int, ok bool) {
	if len(body) < 3 {
		return 0, 0, 0, 0, false
	}
	keyWT = body[0]
	valWT = body[1]
	if !IsValidMapKeyWireType(keyWT) || !IsValidMapValWireType(valWT) {
		return 0, 0, 0, 0, false
	}
	c, n := DecodeVarint(body[2:])
	if n == 0 {
		return 0, 0, 0, 0, false
	}
	pos = 2 + n
	remaining := len(body) - pos
	if (c == 0 && remaining != 0) || c > uint64(remaining)/2 {
		return 0, 0, 0, 0, false
	}
	return keyWT, valWT, int(c), pos, true
}

// SkipValue advances pos past a single value of wireType wt.
func SkipValue(b []byte, pos int, wt uint8) (int, error) {
	if pos < 0 || pos > len(b) {
		return 0, ErrCorruptWire
	}
	switch wt {
	case WireUint, WireSint:
		_, n := DecodeVarint(b[pos:])
		if n == 0 {
			return 0, ErrCorruptWire
		}
		return pos + n, nil
	case WireBoolFalse, WireBoolTrue:
		return pos, nil
	case WireFixed32, WireSfixed32, WireFloat32:
		if len(b)-pos < 4 {
			return 0, ErrCorruptWire
		}
		return pos + 4, nil
	case WireFixed64, WireSfixed64, WireFloat64:
		if len(b)-pos < 8 {
			return 0, ErrCorruptWire
		}
		return pos + 8, nil
	case WireString, WireBytes, WireSubMsg:
		length, n := DecodeVarint(b[pos:])
		if n == 0 || length > uint64(len(b)-pos-n) {
			return 0, ErrCorruptWire
		}
		return pos + n + int(length), nil
	case WireArray, WireMap, WireExtended:
		length, n := DecodeVarint(b[pos:])
		if n == 0 || length < 1 || length > uint64(len(b)-pos-n) {
			return 0, ErrCorruptWire
		}
		end := pos + n + int(length)
		body := b[pos+n : end]
		switch wt {
		case WireArray:
			if _, _, _, ok := ParseArrayHeader(body); !ok {
				return 0, ErrCorruptWire
			}
		case WireMap:
			if _, _, _, _, ok := ParseMapHeader(body); !ok {
				return 0, ErrCorruptWire
			}
		}
		return end, nil
	default:
		return 0, ErrCorruptWire
	}
}

// ValidatePacket checks full OmniBuf wire invariants: framing, varint markers,
// nesting depth (<= 32), strict UTF-8 on strings, container counts, and Field #0.
func ValidatePacket(packet []byte) error {
	return validateMessage(packet, 0)
}

func validateMessage(data []byte, depth int) error {
	if depth > MaxNestingDepth {
		return ErrMaxDepth
	}
	pos := 0
	for pos < len(data) {
		fnum, wt, tn := DecodeTag(data[pos:])
		if tn == 0 {
			return ErrCorruptWire
		}
		pos += tn
		if fnum == 0 {
			next, err := validateField0At(data, pos, wt, depth)
			if err != nil {
				return err
			}
			pos = next
			continue
		}
		next, err := validateValue(data, pos, wt, depth)
		if err != nil {
			return err
		}
		pos = next
	}
	return nil
}

func validateField0At(data []byte, pos int, wt uint8, depth int) (int, error) {
	if wt != WireSubMsg || pos >= len(data) {
		return 0, ErrCorruptWire
	}
	bLen, bn := DecodeVarint(data[pos:])
	if bn == 0 || bLen > uint64(len(data)-(pos+bn)) {
		return 0, ErrCorruptWire
	}
	start := pos + bn
	end := start + int(bLen)
	if err := validateSchemaMeta(data[start:end], depth+1); err != nil {
		return 0, err
	}
	return end, nil
}

func validateSchemaMeta(data []byte, depth int) error {
	if depth > MaxNestingDepth {
		return ErrMaxDepth
	}
	pos := 0
	for pos < len(data) {
		fnum, wt, tn := DecodeTag(data[pos:])
		if tn == 0 || fnum == 0 {
			return ErrCorruptWire
		}
		pos += tn
		switch fnum {
		case 1:
			if wt != WireString {
				return ErrCorruptWire
			}
			sLen, sn := DecodeVarint(data[pos:])
			if sn == 0 || sLen > uint64(len(data)-(pos+sn)) {
				return ErrCorruptWire
			}
			pos += sn
			if !utf8.Valid(data[pos : pos+int(sLen)]) {
				return ErrInvalidUTF8
			}
			pos += int(sLen)
		case 2:
			if wt != WireMap {
				return ErrCorruptWire
			}
			if depth+1 > MaxNestingDepth {
				return ErrMaxDepth
			}
			bLen, bn := DecodeVarint(data[pos:])
			if bn == 0 || bLen < 3 || bLen > uint64(len(data)-(pos+bn)) {
				return ErrCorruptWire
			}
			body := data[pos+bn : pos+bn+int(bLen)]
			pos += bn + int(bLen)
			keyWT, valWT, count, p, ok := ParseMapHeader(body)
			if !ok || keyWT != WireUint || valWT != WireString {
				return ErrCorruptWire
			}
			for range count {
				k64, kn := DecodeVarint(body[p:])
				if kn == 0 || k64 == 0 || k64 > MaxFieldNumber {
					return ErrCorruptWire
				}
				p += kn
				sLen, sn := DecodeVarint(body[p:])
				if sn == 0 || sLen > uint64(len(body)-(p+sn)) {
					return ErrCorruptWire
				}
				p += sn
				if !utf8.Valid(body[p : p+int(sLen)]) {
					return ErrInvalidUTF8
				}
				p += int(sLen)
			}
			if p != len(body) {
				return ErrCorruptWire
			}
		case 3:
			if wt != WireMap {
				return ErrCorruptWire
			}
			if depth+1 > MaxNestingDepth {
				return ErrMaxDepth
			}
			bLen, bn := DecodeVarint(data[pos:])
			if bn == 0 || bLen < 3 || bLen > uint64(len(data)-(pos+bn)) {
				return ErrCorruptWire
			}
			body := data[pos+bn : pos+bn+int(bLen)]
			pos += bn + int(bLen)
			keyWT, valWT, count, p, ok := ParseMapHeader(body)
			if !ok || keyWT != WireUint || valWT != WireSubMsg {
				return ErrCorruptWire
			}
			for range count {
				k64, kn := DecodeVarint(body[p:])
				if kn == 0 || k64 == 0 || k64 > MaxFieldNumber {
					return ErrCorruptWire
				}
				p += kn
				cLen, cn := DecodeVarint(body[p:])
				if cn == 0 || cLen > uint64(len(body)-(p+cn)) {
					return ErrCorruptWire
				}
				p += cn
				if err := validateSchemaMeta(body[p:p+int(cLen)], depth+2); err != nil {
					return err
				}
				p += int(cLen)
			}
			if p != len(body) {
				return ErrCorruptWire
			}
		default:
			next, err := validateValue(data, pos, wt, depth)
			if err != nil {
				return err
			}
			pos = next
		}
	}
	return nil
}

func validateValue(b []byte, pos int, wt uint8, depth int) (int, error) {
	if depth > MaxNestingDepth {
		return 0, ErrMaxDepth
	}
	switch wt {
	case WireUint, WireSint:
		_, n := DecodeVarint(b[pos:])
		if n == 0 {
			return 0, ErrCorruptWire
		}
		return pos + n, nil
	case WireBoolFalse, WireBoolTrue:
		return pos, nil
	case WireFixed32, WireSfixed32, WireFloat32:
		if len(b)-pos < 4 {
			return 0, ErrCorruptWire
		}
		return pos + 4, nil
	case WireFixed64, WireSfixed64, WireFloat64:
		if len(b)-pos < 8 {
			return 0, ErrCorruptWire
		}
		return pos + 8, nil
	case WireString:
		sLen, sn := DecodeVarint(b[pos:])
		if sn == 0 || sLen > uint64(len(b)-(pos+sn)) {
			return 0, ErrCorruptWire
		}
		start := pos + sn
		end := start + int(sLen)
		if !utf8.Valid(b[start:end]) {
			return 0, ErrInvalidUTF8
		}
		return end, nil
	case WireBytes:
		bLen, bn := DecodeVarint(b[pos:])
		if bn == 0 || bLen > uint64(len(b)-(pos+bn)) {
			return 0, ErrCorruptWire
		}
		return pos + bn + int(bLen), nil
	case WireSubMsg:
		bLen, bn := DecodeVarint(b[pos:])
		if bn == 0 || bLen > uint64(len(b)-(pos+bn)) {
			return 0, ErrCorruptWire
		}
		start := pos + bn
		end := start + int(bLen)
		if err := validateMessage(b[start:end], depth+1); err != nil {
			return 0, err
		}
		return end, nil
	case WireArray:
		if depth+1 > MaxNestingDepth {
			return 0, ErrMaxDepth
		}
		bLen, bn := DecodeVarint(b[pos:])
		if bn == 0 || bLen < 2 || bLen > uint64(len(b)-(pos+bn)) {
			return 0, ErrCorruptWire
		}
		body := b[pos+bn : pos+bn+int(bLen)]
		elemWT, count, p, ok := ParseArrayHeader(body)
		if !ok {
			return 0, ErrCorruptWire
		}
		for range count {
			nextP, err := validateContainerEntry(body, p, elemWT, depth+1)
			if err != nil {
				return 0, err
			}
			p = nextP
		}
		if p != len(body) {
			return 0, ErrCorruptWire
		}
		return pos + bn + int(bLen), nil
	case WireMap:
		if depth+1 > MaxNestingDepth {
			return 0, ErrMaxDepth
		}
		bLen, bn := DecodeVarint(b[pos:])
		if bn == 0 || bLen < 3 || bLen > uint64(len(b)-(pos+bn)) {
			return 0, ErrCorruptWire
		}
		body := b[pos+bn : pos+bn+int(bLen)]
		keyWT, valWT, count, p, ok := ParseMapHeader(body)
		if !ok {
			return 0, ErrCorruptWire
		}
		for range count {
			var err error
			p, err = validateContainerEntry(body, p, keyWT, depth+1)
			if err != nil {
				return 0, err
			}
			p, err = validateContainerEntry(body, p, valWT, depth+1)
			if err != nil {
				return 0, err
			}
		}
		if p != len(body) {
			return 0, ErrCorruptWire
		}
		return pos + bn + int(bLen), nil
	case WireExtended:
		bLen, bn := DecodeVarint(b[pos:])
		if bn == 0 || bLen < 1 || bLen > uint64(len(b)-(pos+bn)) {
			return 0, ErrCorruptWire
		}
		return pos + bn + int(bLen), nil
	default:
		return 0, ErrCorruptWire
	}
}

func validateContainerEntry(body []byte, p int, wt uint8, depth int) (int, error) {
	if wt == WireBoolFalse {
		if p >= len(body) || body[p] > 1 {
			return 0, ErrCorruptWire
		}
		return p + 1, nil
	}
	return validateValue(body, p, wt, depth)
}

// VerifyCanonicalStringMapOrder verifies that every WireMap with string keys in data
// emits keys in ascending UTF-8 byte order.
func VerifyCanonicalStringMapOrder(data []byte) error {
	return verifyMapOrder(data, nil, nil, 0)
}

// VerifyCanonicalStringMapOrderKnown checks canonical string map key ordering on all
// known fields while allowing top-level unknown fields preserved verbatim from origInput
// (e.g. Protobuf $unknown field pass-through) to retain their original raw bytes.
func VerifyCanonicalStringMapOrderKnown(data, origInput []byte, isKnownTopField func(uint64) bool) error {
	return verifyMapOrder(data, origInput, isKnownTopField, 0)
}

func verifyMapOrder(data, origInput []byte, isKnownTopField func(uint64) bool, depth int) error {
	if depth > MaxNestingDepth {
		return ErrMaxDepth
	}
	pos := 0
	for pos < len(data) {
		tagStart := pos
		fnum, wt, tn := DecodeTag(data[pos:])
		if tn == 0 {
			return fmt.Errorf("invalid tag varint at offset %d", pos)
		}
		pos += tn
		if fnum == 0 {
			next, err := SkipValue(data, pos, wt)
			if err != nil {
				return err
			}
			pos = next
			continue
		}
		if depth == 0 && isKnownTopField != nil && !isKnownTopField(uint64(fnum)) && len(origInput) > 0 {
			next, err := SkipValue(data, pos, wt)
			if err != nil {
				return err
			}
			if bytes.Contains(origInput, data[tagStart:next]) {
				pos = next
				continue
			}
		}
		switch wt {
		case WireSubMsg:
			bLen, bn := DecodeVarint(data[pos:])
			if bn == 0 || bLen > uint64(len(data)-pos-bn) {
				return fmt.Errorf("invalid submsg length at offset %d", pos)
			}
			if err := verifyMapOrder(data[pos+bn:pos+bn+int(bLen)], nil, nil, depth+1); err != nil {
				return err
			}
			pos += bn + int(bLen)
		case WireMap:
			bLen, bn := DecodeVarint(data[pos:])
			if bn == 0 || bLen > uint64(len(data)-pos-bn) {
				return fmt.Errorf("invalid map length at offset %d", pos)
			}
			body := data[pos+bn : pos+bn+int(bLen)]
			keyWT, valWT, count, p, ok := ParseMapHeader(body)
			if !ok {
				return fmt.Errorf("invalid map header at offset %d", pos)
			}
			if keyWT == WireString {
				var prev []byte
				hasPrev := false
				for range count {
					sLen, sn := DecodeVarint(body[p:])
					if sn == 0 || sLen > uint64(len(body)-p-sn) {
						return fmt.Errorf("invalid map string key length")
					}
					p += sn
					cur := body[p : p+int(sLen)]
					p += int(sLen)
					if hasPrev && bytes.Compare(prev, cur) > 0 {
						return fmt.Errorf("non-canonical map string key order: %q before %q", string(prev), string(cur))
					}
					prev = cur
					hasPrev = true
					nextP, err := skipContainerEntry(body, p, valWT)
					if err != nil {
						return err
					}
					p = nextP
				}
			}
			pos += bn + int(bLen)
		default:
			next, err := SkipValue(data, pos, wt)
			if err != nil {
				return err
			}
			pos = next
		}
	}
	return nil
}

func skipContainerEntry(body []byte, p int, wt uint8) (int, error) {
	if wt == WireBoolFalse {
		if p >= len(body) || body[p] > 1 {
			return 0, ErrCorruptWire
		}
		return p + 1, nil
	}
	return SkipValue(body, p, wt)
}

// HasField0 reports whether packet starts with or contains a Field #0 SchemaMeta header.
func HasField0(packet []byte) bool {
	pos := 0
	for pos < len(packet) {
		fnum, wt, tn := DecodeTag(packet[pos:])
		if tn == 0 {
			return false
		}
		pos += tn
		if fnum == 0 && wt == WireSubMsg {
			return true
		}
		next, err := SkipValue(packet, pos, wt)
		if err != nil {
			return false
		}
		pos = next
	}
	return false
}
