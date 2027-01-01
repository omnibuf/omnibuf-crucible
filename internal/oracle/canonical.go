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
	return path
}
