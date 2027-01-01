package mutator

import (
	"math/rand/v2"

	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

// RawMutator performs havoc-style binary mutations with OmniBuf dictionary tokens
// and Prefix-Varint length-field boundary tweaks.
type RawMutator struct {
	Dict    *Dictionary
	MaxSize int
}

// NewRawMutator constructs a RawMutator with a safe default payload size ceiling.
func NewRawMutator(dict *Dictionary) *RawMutator {
	if dict == nil {
		dict = DefaultDictionary()
	}
	return &RawMutator{
		Dict:    dict,
		MaxSize: 16 * 1024,
	}
}

var interestingBytes = []byte{
	0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x0f, 0x10,
	0x19, 0x7e, 0x7f, 0x80, 0x81, 0xed, 0xfe, 0xff,
}

var boundaryVarints = []uint64{
	0, 1, 127, 128, 16383, 16384, 536870911, 536870912,
	1 << 28, 1 << 30, (1 << 53) - 1, 1 << 53, (1 << 53) + 1,
	(1 << 63) - 1, 1 << 63, ^uint64(0),
}

// Mutate returns a newly allocated mutated copy of src (optionally splicing with peer).
func (m *RawMutator) Mutate(rng *rand.Rand, src []byte, peer []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	if len(out) == 0 {
		out = append(out, m.randomToken(rng)...)
	}

	steps := 1 + rng.IntN(4)
	for range steps {
		switch rng.IntN(10) {
		case 0: // single bit flip
			if len(out) > 0 {
				idx := rng.IntN(len(out))
				out[idx] ^= byte(1 << uint(rng.IntN(8)))
			}
		case 1: // byte flip or interesting byte overwrite
			if len(out) > 0 {
				idx := rng.IntN(len(out))
				if rng.IntN(2) == 0 {
					out[idx] ^= 0xFF
				} else {
					out[idx] = interestingBytes[rng.IntN(len(interestingBytes))]
				}
			}
		case 2: // arithmetic add/sub
			if len(out) > 0 {
				idx := rng.IntN(len(out))
				delta := byte(1 + rng.IntN(35))
				if rng.IntN(2) == 0 {
					out[idx] += delta
				} else {
					out[idx] -= delta
				}
			}
		case 3: // delete byte range
			if len(out) > 1 {
				start := rng.IntN(len(out))
				delLen := 1 + rng.IntN(min(16, len(out)-start))
				out = append(out[:start], out[start+delLen:]...)
			}
		case 4: // duplicate chunk
			if len(out) > 0 && len(out) < m.MaxSize {
				start := rng.IntN(len(out))
				chunkLen := 1 + rng.IntN(min(24, len(out)-start))
				chunk := append([]byte(nil), out[start:start+chunkLen]...)
				ins := rng.IntN(len(out) + 1)
				out = insertBytes(out, ins, chunk, m.MaxSize)
			}
		case 5: // insert dictionary token
			tok := m.randomToken(rng)
			ins := rng.IntN(len(out) + 1)
			out = insertBytes(out, ins, tok, m.MaxSize)
		case 6: // overwrite with dictionary token
			tok := m.randomToken(rng)
			if len(out) == 0 {
				out = append(out, tok...)
			} else {
				pos := rng.IntN(len(out))
				if pos+len(tok) > len(out) && len(out)+len(tok) <= m.MaxSize {
					out = append(out[:pos], tok...)
				} else {
					copy(out[pos:], tok)
				}
			}
		case 7: // crossover splice with peer
			if len(peer) > 1 && len(out) > 1 {
				cutA := rng.IntN(len(out))
				cutB := rng.IntN(len(peer))
				next := make([]byte, 0, cutA+(len(peer)-cutB))
				next = append(next, out[:cutA]...)
				next = append(next, peer[cutB:]...)
				if len(next) > m.MaxSize {
					next = next[:m.MaxSize]
				}
				out = next
			}
		case 8: // Prefix-Varint boundary replacement at random offset
			if len(out) > 0 {
				val := boundaryVarints[rng.IntN(len(boundaryVarints))]
				var encoded []byte
				if rng.IntN(3) == 0 {
					widths := []int{2, 4, 9}
					encoded = wire.AppendOverlongVarint(nil, val, widths[rng.IntN(len(widths))])
				} else {
					encoded = wire.AppendVarint(nil, val)
				}
				pos := rng.IntN(len(out))
				if pos+len(encoded) <= len(out) {
					copy(out[pos:], encoded)
				} else {
					out = insertBytes(out, pos, encoded, m.MaxSize)
				}
			}
		case 9: // Truncate tail by 1..4 bytes (hits off-by-1 container bounds)
			if len(out) > 1 {
				cut := 1 + rng.IntN(min(4, len(out)-1))
				out = out[:len(out)-cut]
			}
		}
	}
	return out
}

func (m *RawMutator) randomToken(rng *rand.Rand) []byte {
	if m.Dict == nil || len(m.Dict.Tokens) == 0 {
		return []byte{0x01}
	}
	return m.Dict.Tokens[rng.IntN(len(m.Dict.Tokens))]
}

func insertBytes(dst []byte, pos int, ins []byte, maxSize int) []byte {
	if len(dst)+len(ins) > maxSize {
		return dst
	}
	out := make([]byte, 0, len(dst)+len(ins))
	out = append(out, dst[:pos]...)
	out = append(out, ins...)
	out = append(out, dst[pos:]...)
	return out
}
