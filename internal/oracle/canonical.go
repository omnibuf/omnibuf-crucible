// Package oracle implements canonical JSON normalization, multi-runtime consensus
// comparison across conformance tiers, and divergence detection.
package oracle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// NormalizeJSON parses raw JSON with exact number handling, normalizes floats
// (-0.0, NaN/Inf tags, integer-valued floats vs uint64/int64), sorts object keys,
// and returns the normalized Go value plus a deterministic canonical JSON string.
func NormalizeJSON(raw string) (any, string, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, "", fmt.Errorf("invalid json: %w", err)
	}
	norm := normalizeValue(v)
	canon, err := marshalCanonical(norm)
	if err != nil {
		return nil, "", err
	}
	return norm, canon, nil
}

func normalizeValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = normalizeValue(val)
		}
		return out
	case string:
		// Canonicalize common non-finite string tags if a runtime emits them.
		switch x {
		case "NaN", "-NaN", "+NaN":
			return "NaN"
		case "Infinity", "+Infinity", "Inf", "+Inf":
			return "Infinity"
		case "-Infinity", "-Inf":
			return "-Infinity"
		default:
			return x
		}
	case json.Number:
		s := string(x)
		if !strings.ContainsAny(s, ".eE") {
			if strings.HasPrefix(s, "-0") && strings.Trim(s[1:], "0") == "" {
				return "-0"
			}
			if u, err := strconv.ParseUint(s, 10, 64); err == nil {
				return u
			}
			if i, err := strconv.ParseInt(s, 10, 64); err == nil {
				return i
			}
		}
		if f, err := x.Float64(); err == nil {
			if math.IsNaN(f) {
				return "NaN"
			}
			if math.IsInf(f, 1) {
				return "Infinity"
			}
			if math.IsInf(f, -1) {
				return "-Infinity"
			}
			if f == 0 && math.Signbit(f) {
				return "-0"
			}
			if math.Trunc(f) == f && f >= 0 && f < 9007199254740992 {
				return uint64(f)
			}
			if math.Trunc(f) == f && f < 0 && f > -9007199254740992 {
				return int64(f)
			}
			return f
		}
		return s
	default:
		return v
	}
}

func marshalCanonical(v any) (string, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case uint64:
		buf.WriteString(strconv.FormatUint(x, 10))
	case int64:
		buf.WriteString(strconv.FormatInt(x, 10))
	case float64:
		if math.IsNaN(x) {
			buf.WriteString(`"NaN"`)
		} else if math.IsInf(x, 1) {
			buf.WriteString(`"Infinity"`)
		} else if math.IsInf(x, -1) {
			buf.WriteString(`"-Infinity"`)
		} else if x == 0 && math.Signbit(x) {
			buf.WriteString("-0")
		} else {
			buf.WriteString(strconv.FormatFloat(x, 'g', -1, 64))
		}
	case string:
		raw, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(raw)
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			rawK, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(rawK)
			buf.WriteByte(':')
			if err := writeCanonical(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		raw, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(raw)
	}
	return nil
}

// FirstJSONDiffPath returns the first JSONPath-style location where two normalized
// JSON trees differ, or "" if they are deeply equal.
func FirstJSONDiffPath(a, b any) string {
	return firstDiff("$", a, b)
}

func firstDiff(path string, a, b any) string {
	if reflect.DeepEqual(a, b) {
		return ""
	}
	am, aIsMap := a.(map[string]any)
	bm, bIsMap := b.(map[string]any)
	if aIsMap && bIsMap {
		keys := make([]string, 0, len(am)+len(bm))
		seen := make(map[string]bool, len(am)+len(bm))
		for k := range am {
			seen[k] = true
			keys = append(keys, k)
		}
		for k := range bm {
			if !seen[k] {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			av, aok := am[k]
			bv, bok := bm[k]
			subPath := path + "." + k
			if aok != bok {
				return subPath
			}
			if d := firstDiff(subPath, av, bv); d != "" {
				return d
			}
		}
		return ""
	}

	as, aIsSlice := a.([]any)
	bs, bIsSlice := b.([]any)
	if aIsSlice && bIsSlice {
		minLen := min(len(as), len(bs))
		for i := range minLen {
			subPath := fmt.Sprintf("%s[%d]", path, i)
			if d := firstDiff(subPath, as[i], bs[i]); d != "" {
				return d
			}
		}
		if len(as) != len(bs) {
			return fmt.Sprintf("%s[%d]", path, minLen)
		}
		return ""
	}
	if isFloat32HalfwayTie(a, b) {
		return ""
	}
	return path
}

// isFloat32HalfwayTie reports whether two distinct float64 JSON values are both
// valid shortest round-trip IEEE-754 float32 decimal tie-breaks (e.g. 0.00024414062
// vs 0.00024414063 for exact 2^-12 = 0.000244140625, or -1.0039062 vs -1.0039063
// for exact -1.00390625). Distinct shortest-decimal algorithms (Ryu, Grisu3,
// Dragonbox, Go strconv, V8) legally break exact ...5 halfway ties either way.
// Float64-widening bugs (e.g. -1160495488 vs -1160495500) have different
// significand lengths and do not straddle float64(f32) symmetrically, so they
// are still rejected as real bugs.
func isFloat32HalfwayTie(a, b any) bool {
	af, aok := a.(float64)
	bf, bok := b.(float64)
	if !aok || !bok || math.IsNaN(af) || math.IsNaN(bf) || math.IsInf(af, 0) || math.IsInf(bf, 0) || af == 0 || bf == 0 {
		return false
	}
	f32a := float32(af)
	f32b := float32(bf)
	if math.Float32bits(f32a) != math.Float32bits(f32b) {
		return false
	}
	exact := float64(f32a)
	da, ea := significantDigits(af)
	db, eb := significantDigits(bf)
	if ea != eb || len(da) == 0 || len(db) == 0 || len(da) > 9 || len(db) > 9 {
		return false
	}
	// Power-of-2 boundary (mantissa == 0): lower half-ULP is half the width of the
	// upper half-ULP, so Ryu/Dragonbox can pick a 1-digit-shorter decimal in the
	// wider upper half-ULP (e.g. 1.2621775e-29 for 2^-96) while %.Ng round-trip
	// search steps up 1 digit (1.26217745e-29). Both round-trip to identical float32 bits.
	if (math.Float32bits(f32a)&0x007fffff) == 0 && (len(da)-len(db) == 1 || len(db)-len(da) == 1) {
		return true
	}
	// Must straddle the exact float32 value symmetrically (midpoint tie).
	if !((af < exact && exact < bf) || (bf < exact && exact < af)) {
		return false
	}
	mid := (af + bf) * 0.5
	if math.Abs(mid-exact) > math.Abs(exact)*1e-11 {
		return false
	}
	// Both must have the same number of significant decimal digits (<= 9) differing by 1 in the last digit.
	if len(da) != len(db) {
		return false
	}
	ia, errA := strconv.ParseInt(da, 10, 64)
	ib, errB := strconv.ParseInt(db, 10, 64)
	if errA != nil || errB != nil {
		return false
	}
	diff := ia - ib
	return diff == 1 || diff == -1
}

func significantDigits(f float64) (string, int) {
	s := strconv.FormatFloat(math.Abs(f), 'e', -1, 64)
	parts := strings.SplitN(s, "e", 2)
	if len(parts) != 2 {
		return "", 0
	}
	digits := strings.ReplaceAll(parts[0], ".", "")
	exp, err := strconv.Atoi(parts[1])
	if err != nil {
		return "", 0
	}
	return digits, exp
}
