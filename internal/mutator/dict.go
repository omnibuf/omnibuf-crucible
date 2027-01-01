// Package mutator provides raw-byte, dictionary, structure-aware OmniBuf Wire AST,
// Opaque Splice, and Wycheproof-style adversarial generators for continuous fuzzing.
package mutator

import (
	"bufio"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// Dictionary holds parsed byte tokens loaded from dict/omnibuf.dict.
type Dictionary struct {
	Tokens [][]byte
}

// LoadDictionary reads a libFuzzer-compatible .dict file.
// Missing files return a built-in default dictionary rather than failing.
func LoadDictionary(path string) *Dictionary {
	if path != "" {
		if f, err := os.Open(filepath.Clean(path)); err == nil {
			defer f.Close()
			d := &Dictionary{}
			scanner := bufio.NewScanner(f)
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if tok, ok := parseDictLine(line); ok && len(tok) > 0 {
					d.Tokens = append(d.Tokens, tok)
				}
			}
			if len(d.Tokens) > 0 {
				return d
			}
		}
	}
	return DefaultDictionary()
}

// DefaultDictionary provides essential OmniBuf wire tokens when no dict file is supplied.
func DefaultDictionary() *Dictionary {
	return &Dictionary{
		Tokens: [][]byte{
			{0x01},
			{0xff},
			{0x02, 0x02},
			{0xfe, 0xff},
			{0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			{0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
			{0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
			{0x19, 0x01},
			{0x3b, 0x05, 0x10, 0x01},
			{0x3d, 0x07, 0x2a, 0x00, 0x01},
			{0x3f, 0x09, 0x7f, 0xde, 0xad, 0xbe},
			{0x35, 0x07, 0xed, 0xa0, 0x80},
			{0x3b, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00},
		},
	}
}

func parseDictLine(line string) ([]byte, bool) {
	start := strings.IndexByte(line, '"')
	end := strings.LastIndexByte(line, '"')
	if start < 0 || end <= start {
		return nil, false
	}
	raw := line[start+1 : end]
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			switch raw[i+1] {
			case 'x':
				if i+3 < len(raw) {
					b, err := hex.DecodeString(raw[i+2 : i+4])
					if err == nil && len(b) == 1 {
						out = append(out, b[0])
						i += 3
						continue
					}
				}
			case '\\':
				out = append(out, '\\')
				i++
				continue
			case '"':
				out = append(out, '"')
				i++
				continue
			case 'n':
				out = append(out, '\n')
				i++
				continue
			case 'r':
				out = append(out, '\r')
				i++
				continue
			case 't':
				out = append(out, '\t')
				i++
				continue
			}
		}
		out = append(out, raw[i])
	}
	return out, true
}
