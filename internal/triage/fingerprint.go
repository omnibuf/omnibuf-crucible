// Package triage implements stable crash and divergence fingerprinting,
// Andreas Zeller ddmin delta minimization, finding artifact bundling, and webhook alerts.
package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/omnibuf/omnibuf-crucible/internal/oracle"
)

var (
	hexAddrRE = regexp.MustCompile(`0x[0-9a-fA-F]+`)
	lineNumRE = regexp.MustCompile(`:\d+(:\d+)?`)
)

// ComputeFingerprint derives a stable 16-hex-character deduplication key for a finding.
func ComputeFingerprint(cand *oracle.FindingCandidate) string {
	var parts []string
	parts = append(parts, string(cand.Kind), cand.Tier.String())

	switch cand.Kind {
	case oracle.KindCrash, oracle.KindTimeout, oracle.KindRuntimeError:
		crashing := append([]string(nil), cand.Crashing...)
		sort.Strings(crashing)
		parts = append(parts, strings.Join(crashing, ","))
		for _, r := range cand.Results {
			if r.Crashed || r.TimedOut || (r.Response != nil && r.Response.RuntimeError != "") {
				parts = append(parts, r.Signal, topNormalizedFrames(r.Stderr, 3))
				if r.Response != nil && r.Response.RuntimeError != "" {
					parts = append(parts, normalizeFrameLine(r.Response.RuntimeError))
				}
				break
			}
		}

	case oracle.KindAcceptRejectSplit:
		acc := append([]string(nil), cand.Accepting...)
		rej := append([]string(nil), cand.Rejecting...)
		sort.Strings(acc)
		sort.Strings(rej)
		parts = append(parts, "acc="+strings.Join(acc, ","), "rej="+strings.Join(rej, ","), cand.Category)

	case oracle.KindJSONMismatch, oracle.KindWireSemanticMismatch:
		diffPair := []string{cand.DisagreePair[0], cand.DisagreePair[1]}
		sort.Strings(diffPair)
		parts = append(parts, strings.Join(diffPair, ","), cand.FirstDiffPath)

	case oracle.KindMatrixInteropFail:
		// If the decoder crashed, timed out, or threw a runtime exception, collapse
		// across all encoders/seeds/message types into one fingerprint per (tier, decoder, error).
		if len(cand.Results) > 0 && cand.Results[0] != nil {
			r := cand.Results[0]
			if r.Crashed || r.TimedOut || (r.Response != nil && r.Response.RuntimeError != "") {
				errKey := normalizeFrameLine(r.TransportE)
				if r.Response != nil && r.Response.RuntimeError != "" {
					errKey = normalizeFrameLine(r.Response.RuntimeError)
				} else if errKey == "" {
					errKey = r.Signal + "|" + topNormalizedFrames(r.Stderr, 2)
				}
				parts = append(parts, "dec="+cand.DisagreePair[1], errKey)
				break
			}
		}
		parts = append(parts, cand.DisagreePair[0], cand.DisagreePair[1], cand.MessageType, fmt.Sprintf("sd=%v", cand.SelfDescrib))

	default:
		parts = append(parts, cand.DisagreePair[0], cand.DisagreePair[1], cand.Category)
	}

	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h[:8])
}

func topNormalizedFrames(stderr string, limit int) string {
	if stderr == "" {
		return ""
	}
	var frames []string
	for _, raw := range strings.Split(stderr, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.Contains(line, "#") || strings.Contains(line, "at ") || strings.Contains(line, "panic:") || strings.Contains(line, "ERROR:") || strings.Contains(line, "SUMMARY:") || strings.Contains(line, ".go:") || strings.Contains(line, ".rs:") || strings.Contains(line, ".cpp:") {
			frames = append(frames, normalizeFrameLine(line))
			if len(frames) >= limit {
				break
			}
		}
	}
	if len(frames) == 0 {
		for _, raw := range strings.Split(stderr, "\n") {
			line := strings.TrimSpace(raw)
			if line != "" {
				frames = append(frames, normalizeFrameLine(line))
				if len(frames) >= limit {
					break
				}
			}
		}
	}
	return strings.Join(frames, ";")
}

func normalizeFrameLine(line string) string {
	s := hexAddrRE.ReplaceAllString(line, "0xADDR")
	s = lineNumRE.ReplaceAllString(s, ":LINE")
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}
