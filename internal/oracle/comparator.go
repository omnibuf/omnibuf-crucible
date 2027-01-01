package oracle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

// DisagreementKind classifies the bug class discovered by differential comparison.
type DisagreementKind string

const (
	KindCrash                DisagreementKind = "crash"
	KindTimeout              DisagreementKind = "timeout"
	KindRuntimeError         DisagreementKind = "runtime_error"
	KindAcceptRejectSplit    DisagreementKind = "accept_reject_split"
	KindJSONMismatch         DisagreementKind = "json_mismatch"
	KindWireInvalid          DisagreementKind = "wire_invalid"
	KindWireMapOrder         DisagreementKind = "wire_map_order"
	KindField0Missing        DisagreementKind = "field0_missing"
	KindWireSemanticMismatch DisagreementKind = "wire_semantic_mismatch"
	KindMatrixInteropFail    DisagreementKind = "matrix_interop_fail"
)

// FindingCandidate captures a complete differential finding ready for fingerprinting,
// delta minimization, and artifact bundling.
type FindingCandidate struct {
	Kind          DisagreementKind       `json:"kind"`
	Category      string                 `json:"category"`
	TestName      string                 `json:"test_name"`
	MessageType   string                 `json:"message_type"`
	Tier          protocol.TestTier      `json:"tier"`
	SelfDescrib   bool                   `json:"self_describing,omitempty"`
	SpliceGrow    bool                   `json:"test_opaque_splice,omitempty"`
	SpliceShrink  bool                   `json:"test_opaque_splice_shrink,omitempty"`
	Input         []byte                 `json:"-"`
	Detail        string                 `json:"detail"`
	FirstDiffPath string                 `json:"first_diff_path,omitempty"`
	DisagreePair  [2]string              `json:"disagree_pair,omitempty"`
	Accepting     []string               `json:"accepting,omitempty"`
	Rejecting     []string               `json:"rejecting,omitempty"`
	Crashing      []string               `json:"crashing,omitempty"`
	JSONDiffs     map[string]string      `json:"json_diffs,omitempty"`
	WireHashes    map[string]string      `json:"wire_hashes,omitempty"`
	Results       []*protocol.ExecResult `json:"results"`
}

// CompareTier inspects execution results from N runtimes for the same ConformanceRequest
// and returns a FindingCandidate if any crash, timeout, consensus split, JSON mismatch,
// or invalid re-encoded wire packet is detected. Returns nil when all runtimes agree.
func CompareTier(req *protocol.ConformanceRequest, category string, results []*protocol.ExecResult) *FindingCandidate {
	if len(results) == 0 {
		return nil
	}
	tier := protocol.TestTier(req.Tier)

	// 1. P0 checks: crash, signal, timeout, or runtime_error.
	for _, r := range results {
		if r.Crashed {
			return &FindingCandidate{
				Kind:         KindCrash,
				Category:     category,
				TestName:     req.TestName,
				MessageType:  req.MessageType,
				Tier:         tier,
				SelfDescrib:  req.SelfDescribing,
				SpliceGrow:   req.TestOpaqueSplice,
				SpliceShrink: req.TestOpaqueSpliceShrink,
				Input:        append([]byte(nil), req.OmniBufPayload...),
				Detail:       fmt.Sprintf("runtime %s crashed (exit=%d signal=%q): %s", r.Runtime, r.ExitCode, r.Signal, r.TransportE),
				DisagreePair: [2]string{r.Runtime, r.Runtime},
				Crashing:     []string{r.Runtime},
				Results:      results,
			}
		}
		if r.TimedOut {
			return &FindingCandidate{
				Kind:         KindTimeout,
				Category:     category,
				TestName:     req.TestName,
				MessageType:  req.MessageType,
				Tier:         tier,
				SelfDescrib:  req.SelfDescribing,
				SpliceGrow:   req.TestOpaqueSplice,
				SpliceShrink: req.TestOpaqueSpliceShrink,
				Input:        append([]byte(nil), req.OmniBufPayload...),
				Detail:       fmt.Sprintf("runtime %s timed out after %s: %s", r.Runtime, r.Duration, r.TransportE),
				DisagreePair: [2]string{r.Runtime, r.Runtime},
				Crashing:     []string{r.Runtime},
				Results:      results,
			}
		}
		if r.Response != nil && r.Response.RuntimeError != "" {
			return &FindingCandidate{
				Kind:         KindRuntimeError,
				Category:     category,
				TestName:     req.TestName,
				MessageType:  req.MessageType,
				Tier:         tier,
				SelfDescrib:  req.SelfDescribing,
				SpliceGrow:   req.TestOpaqueSplice,
				SpliceShrink: req.TestOpaqueSpliceShrink,
				Input:        append([]byte(nil), req.OmniBufPayload...),
				Detail:       fmt.Sprintf("runtime %s reported runtime_error: %s", r.Runtime, r.Response.RuntimeError),
				DisagreePair: [2]string{r.Runtime, r.Runtime},
				Crashing:     []string{r.Runtime},
				Results:      results,
			}
		}
	}

	// 2. Partition active (non-skipped) results into accepting vs rejecting.
	var accepting []*protocol.ExecResult
	var rejecting []*protocol.ExecResult
	var acceptNames, rejectNames []string

	for _, r := range results {
		if r.Response == nil || r.Response.Skipped != "" {
			continue
		}
		if r.Response.ParseError != "" || r.Response.SerializeError != "" {
			rejecting = append(rejecting, r)
			rejectNames = append(rejectNames, r.Runtime)
		} else {
			accepting = append(accepting, r)
			acceptNames = append(acceptNames, r.Runtime)
		}
	}

	sort.Strings(acceptNames)
	sort.Strings(rejectNames)

	if len(accepting) > 0 && len(rejecting) > 0 {
		return &FindingCandidate{
			Kind:         KindAcceptRejectSplit,
			Category:     category,
			TestName:     req.TestName,
			MessageType:  req.MessageType,
			Tier:         tier,
			SelfDescrib:  req.SelfDescribing,
			SpliceGrow:   req.TestOpaqueSplice,
			SpliceShrink: req.TestOpaqueSpliceShrink,
			Input:        append([]byte(nil), req.OmniBufPayload...),
			Detail:       fmt.Sprintf("accept/reject split on %s: accepted=%v rejected=%v", tier, acceptNames, rejectNames),
			DisagreePair: [2]string{acceptNames[0], rejectNames[0]},
			Accepting:    acceptNames,
			Rejecting:    rejectNames,
			Results:      results,
		}
	}

	if len(accepting) == 0 {
		return nil
	}

	// 3. TIER_BLIND JSON equivalence across all accepting runtimes.
	if tier == protocol.TestTierBlind && protocol.WireFormat(req.RequestedOutputFormat) == protocol.WireFormatJSON {
		type parsedJSON struct {
			runtime string
			val     any
			canon   string
		}
		var parsed []parsedJSON
		jsonDiffs := make(map[string]string, len(accepting))
		for _, r := range accepting {
			val, canon, err := NormalizeJSON(r.Response.JSONPayload)
			if err != nil {
				return &FindingCandidate{
					Kind:         KindJSONMismatch,
					Category:     category,
					TestName:     req.TestName,
					MessageType:  req.MessageType,
					Tier:         tier,
					Input:        append([]byte(nil), req.OmniBufPayload...),
					Detail:       fmt.Sprintf("runtime %s emitted invalid blind JSON: %v (raw=%q)", r.Runtime, err, r.Response.JSONPayload),
					DisagreePair: [2]string{r.Runtime, accepting[0].Runtime},
					Accepting:    acceptNames,
					JSONDiffs:    map[string]string{r.Runtime: r.Response.JSONPayload},
					Results:      results,
				}
			}
			parsed = append(parsed, parsedJSON{runtime: r.Runtime, val: val, canon: canon})
			jsonDiffs[r.Runtime] = canon
		}
		ref := parsed[0]
		for _, cur := range parsed[1:] {
			if cur.canon != ref.canon {
				diffPath := FirstJSONDiffPath(ref.val, cur.val)
				if diffPath == "" {
					// Trees are semantically identical (e.g. valid IEEE-754 float32 halfway tie-break).
					continue
				}
				return &FindingCandidate{
					Kind:          KindJSONMismatch,
					Category:      category,
					TestName:      req.TestName,
					MessageType:   req.MessageType,
					Tier:          tier,
					Input:         append([]byte(nil), req.OmniBufPayload...),
					Detail:        fmt.Sprintf("blind JSON mismatch between %s and %s at %s", ref.runtime, cur.runtime, diffPath),
					FirstDiffPath: diffPath,
					DisagreePair:  [2]string{ref.runtime, cur.runtime},
					Accepting:     acceptNames,
					JSONDiffs:     jsonDiffs,
					Results:       results,
				}
			}
		}
		return nil
	}

	// 4. Schema tiers (PLUGIN / PROTO / STRUCT): validate emitted wire framing, canonical map order,
	// Field #0 presence (when self_describing=true), and wire hash tracking.
	if protocol.WireFormat(req.RequestedOutputFormat) == protocol.WireFormatOmniBuf {
		wireHashes := make(map[string]string, len(accepting))
		for _, r := range accepting {
			out := r.Response.OmniBufPayload
			if err := wire.ValidatePacket(out); err != nil {
				return &FindingCandidate{
					Kind:         KindWireInvalid,
					Category:     category,
					TestName:     req.TestName,
					MessageType:  req.MessageType,
					Tier:         tier,
					SelfDescrib:  req.SelfDescribing,
					SpliceGrow:   req.TestOpaqueSplice,
					SpliceShrink: req.TestOpaqueSpliceShrink,
					Input:        append([]byte(nil), req.OmniBufPayload...),
					Detail:       fmt.Sprintf("runtime %s emitted structurally invalid OmniBuf wire bytes: %v", r.Runtime, err),
					DisagreePair: [2]string{r.Runtime, accepting[0].Runtime},
					Accepting:    acceptNames,
					Results:      results,
				}
			}
			if err := wire.VerifyCanonicalStringMapOrderKnown(out, req.OmniBufPayload, knownFieldMatcher(req.MessageType)); err != nil {
				return &FindingCandidate{
					Kind:         KindWireMapOrder,
					Category:     category,
					TestName:     req.TestName,
					MessageType:  req.MessageType,
					Tier:         tier,
					SelfDescrib:  req.SelfDescribing,
					SpliceGrow:   req.TestOpaqueSplice,
					SpliceShrink: req.TestOpaqueSpliceShrink,
					Input:        append([]byte(nil), req.OmniBufPayload...),
					Detail:       fmt.Sprintf("runtime %s violated canonical map key ordering: %v", r.Runtime, err),
					DisagreePair: [2]string{r.Runtime, accepting[0].Runtime},
					Accepting:    acceptNames,
					Results:      results,
				}
			}
			if req.SelfDescribing && !wire.HasField0(out) {
				return &FindingCandidate{
					Kind:         KindField0Missing,
					Category:     category,
					TestName:     req.TestName,
					MessageType:  req.MessageType,
					Tier:         tier,
					SelfDescrib:  true,
					Input:        append([]byte(nil), req.OmniBufPayload...),
					Detail:       fmt.Sprintf("runtime %s omitted Field #0 SchemaMeta when self_describing=true", r.Runtime),
					DisagreePair: [2]string{r.Runtime, accepting[0].Runtime},
					Accepting:    acceptNames,
					Results:      results,
				}
			}
			sum := sha256.Sum256(out)
			wireHashes[r.Runtime] = hex.EncodeToString(sum[:8])
		}
		_ = wireHashes
	}

	return nil
}

// knownFieldMatcher returns a predicate identifying top-level field numbers defined
// by each conformance schema so verbatim-preserved unknown fields (e.g. protobuf $unknown)
// are not falsely flagged for non-canonical map key ordering from the raw input.
func knownFieldMatcher(msgType string) func(uint64) bool {
	switch msgType {
	case "omnibuf.bench.PeerUpdate":
		return func(id uint64) bool { return id >= 1 && id <= 11 }
	case "omnibuf.conformance.TestAllTypes":
		return func(id uint64) bool { return (id >= 1 && id <= 16) || id == 20 }
	case "omnibuf.conformance.TreeNode":
		return func(id uint64) bool { return id >= 1 && id <= 7 }
	case "omnibuf.conformance.NestedCluster":
		return func(id uint64) bool { return id >= 1 && id <= 4 }
	default:
		return nil
	}
}

// CompareOutputBytesSemantic compares two re-encoded OmniBuf payloads using a blind-decode
// function (typically provided by a reference runtime) when their raw bytes differ.
func CompareOutputBytesSemantic(aName string, aBytes []byte, bName string, bBytes []byte, blindDecode func([]byte) (string, error)) (diffPath string, aJSON string, bJSON string, equal bool) {
	if bytes.Equal(aBytes, bBytes) {
		return "", "", "", true
	}
	ja, errA := blindDecode(aBytes)
	jb, errB := blindDecode(bBytes)
	if errA != nil || errB != nil {
		return "$", ja, jb, false
	}
	na, ca, errA := NormalizeJSON(ja)
	nb, cb, errB := NormalizeJSON(jb)
	if errA != nil || errB != nil {
		return "$", ja, jb, false
	}
	if ca == cb {
		return "", ca, cb, true
	}
	dp := FirstJSONDiffPath(na, nb)
	if dp == "" {
		dp = "$"
	}
	return dp, ca, cb, false
}
