// Package protocol implements the OmniBuf 4-byte little-endian conformance
// framing protocol (ConformanceRequest / ConformanceResponse), persistent local
// subprocess management, and HTTP-framed remote cohort agent RPC.
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

// MaxFrameBytes caps a single conformance IPC frame at 16 MiB.
const MaxFrameBytes = 16 * 1024 * 1024

// WireFormat identifies the requested serialization output format.
type WireFormat uint32

const (
	WireFormatUnspecified WireFormat = 0
	WireFormatOmniBuf     WireFormat = 1
	WireFormatJSON        WireFormat = 2
)

// TestTier identifies the implementation tier exercised by a conformance request.
type TestTier uint32

const (
	TestTierUnspecified     TestTier = 0
	TestTierPlugin          TestTier = 1
	TestTierProtobufTypes   TestTier = 2
	TestTierAnnotatedStruct TestTier = 3
	TestTierBlind           TestTier = 4
)

// String returns the canonical OmniBuf conformance tier constant name.
func (t TestTier) String() string {
	switch t {
	case TestTierPlugin:
		return "TIER_PLUGIN"
	case TestTierProtobufTypes:
		return "TIER_PROTOBUF_TYPES"
	case TestTierAnnotatedStruct:
		return "TIER_ANNOTATED_STRUCT"
	case TestTierBlind:
		return "TIER_BLIND"
	default:
		return "TIER_UNSPECIFIED"
	}
}

// ShortName returns a lowercase shorthand label ("plugin", "proto", "struct", "blind").
func (t TestTier) ShortName() string {
	switch t {
	case TestTierPlugin:
		return "plugin"
	case TestTierProtobufTypes:
		return "proto"
	case TestTierAnnotatedStruct:
		return "struct"
	case TestTierBlind:
		return "blind"
	default:
		return "unspecified"
	}
}

// ParseTier parses a tier token such as "blind", "struct", "proto", "plugin", or "1".."4".
func ParseTier(token string) (TestTier, error) {
	switch strings.ToLower(strings.TrimSpace(token)) {
	case "1", "plugin", "tier_plugin":
		return TestTierPlugin, nil
	case "2", "proto", "protobuf", "protobuf_types", "tier_protobuf_types":
		return TestTierProtobufTypes, nil
	case "3", "struct", "annotated", "annotated_struct", "tier_annotated_struct":
		return TestTierAnnotatedStruct, nil
	case "4", "blind", "tier_blind":
		return TestTierBlind, nil
	default:
		return TestTierUnspecified, fmt.Errorf("unknown tier %q", token)
	}
}

// ParseTierList parses a slice of tier names into deduplicated TestTier values.
func ParseTierList(tokens []string) ([]TestTier, error) {
	seen := make(map[TestTier]bool, len(tokens))
	out := make([]TestTier, 0, len(tokens))
	for _, tok := range tokens {
		t, err := ParseTier(tok)
		if err != nil {
			return nil, err
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out, nil
}

// ConformanceRequest matches omnibuf.conformance.ConformanceRequest fields 1..9
// plus backward-compatible Crucible extensions 10 (splice_script) and 11 (poison_check).
type ConformanceRequest struct {
	TestName               string `json:"test_name"`
	MessageType            string `json:"message_type"`
	Tier                   uint32 `json:"tier"`
	RequestedOutputFormat  uint32 `json:"requested_output_format"`
	OmniBufPayload         []byte `json:"omnibuf_payload,omitempty"`
	JSONPayload            string `json:"json_payload,omitempty"`
	SelfDescribing         bool   `json:"self_describing,omitempty"`
	TestOpaqueSplice       bool   `json:"test_opaque_splice,omitempty"`
	TestOpaqueSpliceShrink bool   `json:"test_opaque_splice_shrink,omitempty"`
	SpliceScript           []byte `json:"splice_script,omitempty"`
	PoisonCheck            bool   `json:"poison_check,omitempty"`
}

// ConformanceResponse matches omnibuf.conformance.ConformanceResponse fields 1..6.
type ConformanceResponse struct {
	ParseError     string `json:"parse_error,omitempty"`
	SerializeError string `json:"serialize_error,omitempty"`
	RuntimeError   string `json:"runtime_error,omitempty"`
	Skipped        string `json:"skipped,omitempty"`
	OmniBufPayload []byte `json:"omnibuf_payload,omitempty"`
	JSONPayload    string `json:"json_payload,omitempty"`
}

// MarshalRequest encodes req into exact OmniBuf v2.1 wire bytes.
func MarshalRequest(req *ConformanceRequest) []byte {
	capHint := 32 + len(req.TestName) + len(req.MessageType) + len(req.OmniBufPayload) + len(req.JSONPayload) + len(req.SpliceScript)
	buf := make([]byte, 0, capHint)

	if req.TestName != "" {
		buf = wire.AppendTag(buf, 1, wire.WireString)
		buf = wire.AppendVarint(buf, uint64(len(req.TestName)))
		buf = append(buf, req.TestName...)
	}
	if req.MessageType != "" {
		buf = wire.AppendTag(buf, 2, wire.WireString)
		buf = wire.AppendVarint(buf, uint64(len(req.MessageType)))
		buf = append(buf, req.MessageType...)
	}
	if req.Tier != 0 {
		buf = wire.AppendTag(buf, 3, wire.WireUint)
		buf = wire.AppendVarint(buf, uint64(req.Tier))
	}
	if req.RequestedOutputFormat != 0 {
		buf = wire.AppendTag(buf, 4, wire.WireUint)
		buf = wire.AppendVarint(buf, uint64(req.RequestedOutputFormat))
	}
	if len(req.OmniBufPayload) > 0 {
		buf = wire.AppendTag(buf, 5, wire.WireBytes)
		buf = wire.AppendVarint(buf, uint64(len(req.OmniBufPayload)))
		buf = append(buf, req.OmniBufPayload...)
	}
	if req.JSONPayload != "" {
		buf = wire.AppendTag(buf, 6, wire.WireString)
		buf = wire.AppendVarint(buf, uint64(len(req.JSONPayload)))
		buf = append(buf, req.JSONPayload...)
	}
	if req.SelfDescribing {
		buf = wire.AppendTag(buf, 7, wire.WireBoolTrue)
	}
	if req.TestOpaqueSplice {
		buf = wire.AppendTag(buf, 8, wire.WireBoolTrue)
	}
	if req.TestOpaqueSpliceShrink {
		buf = wire.AppendTag(buf, 9, wire.WireBoolTrue)
	}
	if len(req.SpliceScript) > 0 {
		buf = wire.AppendTag(buf, 10, wire.WireBytes)
		buf = wire.AppendVarint(buf, uint64(len(req.SpliceScript)))
		buf = append(buf, req.SpliceScript...)
	}
	if req.PoisonCheck {
		buf = wire.AppendTag(buf, 11, wire.WireBoolTrue)
	}
	return buf
}

// UnmarshalRequest decodes OmniBuf wire bytes into dst.
func UnmarshalRequest(data []byte, dst *ConformanceRequest) error {
	*dst = ConformanceRequest{}
	pos := 0
	for pos < len(data) {
		fnum, wt, tn := wire.DecodeTag(data[pos:])
		if tn == 0 {
			return fmt.Errorf("request: invalid tag at offset %d", pos)
		}
		pos += tn
		switch fnum {
		case 1:
			s, next, err := readStringField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("request.test_name: %w", err)
			}
			dst.TestName = s
			pos = next
		case 2:
			s, next, err := readStringField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("request.message_type: %w", err)
			}
			dst.MessageType = s
			pos = next
		case 3:
			v, next, err := readUintField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("request.tier: %w", err)
			}
			dst.Tier = uint32(v)
			pos = next
		case 4:
			v, next, err := readUintField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("request.requested_output_format: %w", err)
			}
			dst.RequestedOutputFormat = uint32(v)
			pos = next
		case 5:
			b, next, err := readBytesField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("request.omnibuf_payload: %w", err)
			}
			dst.OmniBufPayload = b
			pos = next
		case 6:
			s, next, err := readStringField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("request.json_payload: %w", err)
			}
			dst.JSONPayload = s
			pos = next
		case 7:
			b, err := readBoolField(wt)
			if err != nil {
				return fmt.Errorf("request.self_describing: %w", err)
			}
			dst.SelfDescribing = b
		case 8:
			b, err := readBoolField(wt)
			if err != nil {
				return fmt.Errorf("request.test_opaque_splice: %w", err)
			}
			dst.TestOpaqueSplice = b
		case 9:
			b, err := readBoolField(wt)
			if err != nil {
				return fmt.Errorf("request.test_opaque_splice_shrink: %w", err)
			}
			dst.TestOpaqueSpliceShrink = b
		case 10:
			b, next, err := readBytesField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("request.splice_script: %w", err)
			}
			dst.SpliceScript = b
			pos = next
		case 11:
			b, err := readBoolField(wt)
			if err != nil {
				return fmt.Errorf("request.poison_check: %w", err)
			}
			dst.PoisonCheck = b
		default:
			next, err := wire.SkipValue(data, pos, wt)
			if err != nil {
				return fmt.Errorf("request: skip field %d: %w", fnum, err)
			}
			pos = next
		}
	}
	return nil
}

// MarshalResponse encodes resp into exact OmniBuf v2.1 wire bytes.
func MarshalResponse(resp *ConformanceResponse) []byte {
	capHint := 32 + len(resp.ParseError) + len(resp.SerializeError) + len(resp.RuntimeError) + len(resp.Skipped) + len(resp.OmniBufPayload) + len(resp.JSONPayload)
	buf := make([]byte, 0, capHint)

	if resp.ParseError != "" {
		buf = wire.AppendTag(buf, 1, wire.WireString)
		buf = wire.AppendVarint(buf, uint64(len(resp.ParseError)))
		buf = append(buf, resp.ParseError...)
	}
	if resp.SerializeError != "" {
		buf = wire.AppendTag(buf, 2, wire.WireString)
		buf = wire.AppendVarint(buf, uint64(len(resp.SerializeError)))
		buf = append(buf, resp.SerializeError...)
	}
	if resp.RuntimeError != "" {
		buf = wire.AppendTag(buf, 3, wire.WireString)
		buf = wire.AppendVarint(buf, uint64(len(resp.RuntimeError)))
		buf = append(buf, resp.RuntimeError...)
	}
	if resp.Skipped != "" {
		buf = wire.AppendTag(buf, 4, wire.WireString)
		buf = wire.AppendVarint(buf, uint64(len(resp.Skipped)))
		buf = append(buf, resp.Skipped...)
	}
	if len(resp.OmniBufPayload) > 0 {
		buf = wire.AppendTag(buf, 5, wire.WireBytes)
		buf = wire.AppendVarint(buf, uint64(len(resp.OmniBufPayload)))
		buf = append(buf, resp.OmniBufPayload...)
	}
	if resp.JSONPayload != "" {
		buf = wire.AppendTag(buf, 6, wire.WireString)
		buf = wire.AppendVarint(buf, uint64(len(resp.JSONPayload)))
		buf = append(buf, resp.JSONPayload...)
	}
	return buf
}

// UnmarshalResponse decodes OmniBuf wire bytes into dst.
func UnmarshalResponse(data []byte, dst *ConformanceResponse) error {
	*dst = ConformanceResponse{}
	pos := 0
	for pos < len(data) {
		fnum, wt, tn := wire.DecodeTag(data[pos:])
		if tn == 0 {
			return fmt.Errorf("response: invalid tag at offset %d", pos)
		}
		pos += tn
		switch fnum {
		case 1:
			s, next, err := readStringField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("response.parse_error: %w", err)
			}
			dst.ParseError = s
			pos = next
		case 2:
			s, next, err := readStringField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("response.serialize_error: %w", err)
			}
			dst.SerializeError = s
			pos = next
		case 3:
			s, next, err := readStringField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("response.runtime_error: %w", err)
			}
			dst.RuntimeError = s
			pos = next
		case 4:
			s, next, err := readStringField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("response.skipped: %w", err)
			}
			dst.Skipped = s
			pos = next
		case 5:
			b, next, err := readBytesField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("response.omnibuf_payload: %w", err)
			}
			dst.OmniBufPayload = b
			pos = next
		case 6:
			s, next, err := readStringField(data, pos, wt)
			if err != nil {
				return fmt.Errorf("response.json_payload: %w", err)
			}
			dst.JSONPayload = s
			pos = next
		default:
			next, err := wire.SkipValue(data, pos, wt)
			if err != nil {
				return fmt.Errorf("response: skip field %d: %w", fnum, err)
			}
			pos = next
		}
	}
	return nil
}

// WriteRawFrame writes a 4-byte little-endian length prefix followed by payload.
func WriteRawFrame(w io.Writer, payload []byte) error {
	if len(payload) > MaxFrameBytes {
		return fmt.Errorf("frame size %d exceeds limit %d", len(payload), MaxFrameBytes)
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// ReadRawFrame reads a 4-byte little-endian length-prefixed payload from r.
// Returns io.EOF if EOF occurs cleanly at the start of the 4-byte header.
func ReadRawFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	size := binary.LittleEndian.Uint32(hdr[:])
	if size > MaxFrameBytes {
		return nil, fmt.Errorf("frame size %d exceeds limit %d", size, MaxFrameBytes)
	}
	payload := make([]byte, size)
	if size > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	return payload, nil
}

// WriteRequestFrame serializes req and writes it as a 4-byte LE framed packet.
func WriteRequestFrame(w io.Writer, req *ConformanceRequest) error {
	return WriteRawFrame(w, MarshalRequest(req))
}

// ReadRequestFrame reads a 4-byte LE framed ConformanceRequest.
func ReadRequestFrame(r io.Reader, dst *ConformanceRequest) error {
	raw, err := ReadRawFrame(r)
	if err != nil {
		return err
	}
	return UnmarshalRequest(raw, dst)
}

// WriteResponseFrame serializes resp and writes it as a 4-byte LE framed packet.
func WriteResponseFrame(w io.Writer, resp *ConformanceResponse) error {
	return WriteRawFrame(w, MarshalResponse(resp))
}

// ReadResponseFrame reads a 4-byte LE framed ConformanceResponse.
func ReadResponseFrame(r io.Reader, dst *ConformanceResponse) error {
	raw, err := ReadRawFrame(r)
	if err != nil {
		return err
	}
	return UnmarshalResponse(raw, dst)
}

func readStringField(data []byte, pos int, wt uint8) (string, int, error) {
	if wt != wire.WireString && wt != wire.WireBytes {
		return "", 0, fmt.Errorf("unexpected wire type %d for string", wt)
	}
	nLen, vn := wire.DecodeVarint(data[pos:])
	if vn == 0 || nLen > uint64(len(data)-(pos+vn)) {
		return "", 0, wire.ErrCorruptWire
	}
	start := pos + vn
	end := start + int(nLen)
	return string(data[start:end]), end, nil
}

func readBytesField(data []byte, pos int, wt uint8) ([]byte, int, error) {
	if wt != wire.WireBytes && wt != wire.WireString {
		return nil, 0, fmt.Errorf("unexpected wire type %d for bytes", wt)
	}
	nLen, vn := wire.DecodeVarint(data[pos:])
	if vn == 0 || nLen > uint64(len(data)-(pos+vn)) {
		return nil, 0, wire.ErrCorruptWire
	}
	start := pos + vn
	end := start + int(nLen)
	out := make([]byte, int(nLen))
	copy(out, data[start:end])
	return out, end, nil
}

func readUintField(data []byte, pos int, wt uint8) (uint64, int, error) {
	if wt != wire.WireUint {
		return 0, 0, fmt.Errorf("unexpected wire type %d for uint", wt)
	}
	v, vn := wire.DecodeVarint(data[pos:])
	if vn == 0 {
		return 0, 0, wire.ErrCorruptWire
	}
	return v, pos + vn, nil
}

func readBoolField(wt uint8) (bool, error) {
	switch wt {
	case wire.WireBoolFalse:
		return false, nil
	case wire.WireBoolTrue:
		return true, nil
	default:
		return false, fmt.Errorf("unexpected wire type %d for bool", wt)
	}
}
