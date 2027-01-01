// Package matrix runs the hourly deduplicated N x N cross-encoder interop matrix.
// Phase A encodes seeds across all runtimes, Phase B deduplicates identical wire blobs
// by SHA-256 hash, and Phase C feeds every unique blob into every decoder runtime.
package matrix

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/corpus"
	"github.com/omnibuf/omnibuf-crucible/internal/oracle"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
	"github.com/omnibuf/omnibuf-crucible/internal/status"
)

// Options configures a cross-encoder matrix cycle.
type Options struct {
	MaxSeeds          int
	IncludeSelfDescri bool
	Concurrency       int
}

// Run executes Phase A (encode), Phase B (dedupe), and Phase C (cross-decode) across
// all provided adapters, returning the matrix summary and any discovered interop findings.
func Run(ctx context.Context, adapters []protocol.Adapter, seeds []corpus.Seed, opts Options) (*status.MatrixSummary, []*oracle.FindingCandidate) {
	start := time.Now()
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.MaxSeeds <= 0 || opts.MaxSeeds > len(seeds) {
		opts.MaxSeeds = len(seeds)
	}

	var validSeeds []corpus.Seed
	for _, s := range seeds {
		if s.Valid {
			validSeeds = append(validSeeds, s)
			if len(validSeeds) >= opts.MaxSeeds {
				break
			}
		}
	}

	names := make([]string, len(adapters))
	for i, a := range adapters {
		names[i] = a.Name()
	}
	sort.Strings(names)

	type pairKey struct{ enc, dec string }
	cells := make(map[pairKey]*status.MatrixCell, len(adapters)*len(adapters))
	for _, enc := range names {
		for _, dec := range names {
			cells[pairKey{enc, dec}] = &status.MatrixCell{Encoder: enc, Decoder: dec}
		}
	}

	var (
		findings         []*oracle.FindingCandidate
		totalEncodings   int
		totalUniqueBlobs int
		totalPairChecks  int
		passedChecks     int
		failedChecks     int
	)

	sdModes := []bool{false}
	if opts.IncludeSelfDescri {
		sdModes = append(sdModes, true)
	}

	// Pick a reference blind adapter (preferring go, rs, cpp, or first blind-capable adapter)
	// to cross-check semantic parity when re-encoded wire bytes differ.
	var refBlind protocol.Adapter
	for _, pref := range []string{"go", "rs", "cpp"} {
		for _, a := range adapters {
			if a.Name() == pref && a.SupportsTier(protocol.TestTierBlind) {
				refBlind = a
				break
			}
		}
		if refBlind != nil {
			break
		}
	}
	if refBlind == nil {
		for _, a := range adapters {
			if a.SupportsTier(protocol.TestTierBlind) {
				refBlind = a
				break
			}
		}
	}

	for _, seed := range validSeeds {
		if ctx.Err() != nil {
			break
		}
		for _, tier := range seed.Tiers {
			if tier == protocol.TestTierBlind {
				continue
			}
			for _, sd := range sdModes {
				if sd && seed.Schema != "TestAllTypes" && seed.Schema != "PeerUpdate" {
					continue
				}
				if ctx.Err() != nil {
					break
				}

				// Phase A: Every runtime supporting this tier encodes the seed.
				type encOut struct {
					runtime string
					payload []byte
				}
				var encResults []encOut
				var mu sync.Mutex
				sem := make(chan struct{}, opts.Concurrency)
				var wg sync.WaitGroup

				for _, ad := range adapters {
					if !ad.SupportsTier(tier) {
						continue
					}
					wg.Add(1)
					go func(a protocol.Adapter) {
						defer wg.Done()
						sem <- struct{}{}
						defer func() { <-sem }()

						req := &protocol.ConformanceRequest{
							TestName:              fmt.Sprintf("matrix/enc/%s/%s/sd=%v", seed.Name, tier.ShortName(), sd),
							MessageType:           seed.MessageType,
							Tier:                  uint32(tier),
							RequestedOutputFormat: uint32(protocol.WireFormatOmniBuf),
							OmniBufPayload:        seed.Payload,
							SelfDescribing:        sd,
						}
						res, err := a.Execute(ctx, req)
						if err != nil || res == nil || res.Crashed || res.TimedOut || res.Response == nil {
							return
						}
						if res.Response.Skipped != "" || res.Response.ParseError != "" || res.Response.SerializeError != "" || res.Response.RuntimeError != "" {
							return
						}
						mu.Lock()
						encResults = append(encResults, encOut{runtime: a.Name(), payload: res.Response.OmniBufPayload})
						mu.Unlock()
					}(ad)
				}
				wg.Wait()

				if len(encResults) < 2 {
					continue
				}

				// Phase B: Deduplicate identical emitted wire blobs by SHA-256.
				type uniqueBlob struct {
					hash     string
					payload  []byte
					encoders []string
				}
				byHash := make(map[string]*uniqueBlob)
				var orderedBlobs []*uniqueBlob
				for _, eo := range encResults {
					totalEncodings++
					sum := sha256.Sum256(eo.payload)
					h := hex.EncodeToString(sum[:])
					ub, ok := byHash[h]
					if !ok {
						ub = &uniqueBlob{hash: h, payload: eo.payload}
						byHash[h] = ub
						orderedBlobs = append(orderedBlobs, ub)
					}
					ub.encoders = append(ub.encoders, eo.runtime)
				}
				totalUniqueBlobs += len(orderedBlobs)

				// Compute canonical reference bytes for the original seed using the typed reference adapter
				// (normalizing proto3 default zero-value omission differences across encoders).
				var refTyped protocol.Adapter
				for _, pref := range []string{"go", "rs", "cpp"} {
					for _, a := range adapters {
						if a.Name() == pref && a.SupportsTier(tier) {
							refTyped = a
							break
						}
					}
					if refTyped != nil {
						break
					}
				}
				refSeedCanon := ""
				if refTyped != nil {
					if canon, err := canonicalizeTyped(ctx, refTyped, refBlind, seed.Schema, seed.MessageType, tier, seed.Payload); err == nil {
						refSeedCanon = canon
					}
				}

				// Phase C: Feed each unique blob into every decoder runtime j.
				for _, ub := range orderedBlobs {
					sort.Strings(ub.encoders)
					var decMu sync.Mutex
					var decWG sync.WaitGroup

					for _, decAd := range adapters {
						if !decAd.SupportsTier(tier) {
							continue
						}
						decWG.Add(1)
						go func(dec protocol.Adapter) {
							defer decWG.Done()
							sem <- struct{}{}
							defer func() { <-sem }()

							req := &protocol.ConformanceRequest{
								TestName:              fmt.Sprintf("matrix/dec/%s/%s/%s", seed.Name, tier.ShortName(), ub.encoders[0]),
								MessageType:           seed.MessageType,
								Tier:                  uint32(tier),
								RequestedOutputFormat: uint32(protocol.WireFormatOmniBuf),
								OmniBufPayload:        ub.payload,
							}
							res, err := dec.Execute(ctx, req)

							decMu.Lock()
							defer decMu.Unlock()

							skipped := err == nil && res != nil && res.Response != nil && res.Response.Skipped != ""
							ok := false
							failReason := ""

							if err != nil {
								// Transport error (e.g. adapter container restarting or hot-reloading):
								// count as skipped instead of filing false interop findings.
								skipped = true
								ok = true
							} else if res == nil {
								skipped = true
								ok = true
							} else if res.Crashed || res.TimedOut {
								failReason = fmt.Sprintf("crash/timeout (exit=%d sig=%s): %s", res.ExitCode, res.Signal, res.TransportE)
							} else if res.Response == nil {
								failReason = "missing response"
							} else if skipped {
								ok = true
							} else if res.Response.ParseError != "" || res.Response.SerializeError != "" || res.Response.RuntimeError != "" {
								failReason = fmt.Sprintf("parse=%q serialize=%q runtime=%q", res.Response.ParseError, res.Response.SerializeError, res.Response.RuntimeError)
							} else {
								ok = true
								// Cross-check semantic parity via typed reference canonicalizer when output bytes changed.
								if !sd && refTyped != nil && refSeedCanon != "" && len(res.Response.OmniBufPayload) > 0 {
									if gotCanon, bErr := canonicalizeTyped(ctx, refTyped, refBlind, seed.Schema, seed.MessageType, tier, res.Response.OmniBufPayload); bErr == nil && gotCanon != refSeedCanon {
										ok = false
										failReason = fmt.Sprintf("semantic drift after %s -> %s round-trip", ub.encoders[0], dec.Name())
									}
								}
							}

							for _, encName := range ub.encoders {
								if encName == dec.Name() {
									continue
								}
								cell := cells[pairKey{encName, dec.Name()}]
								totalPairChecks++
								if skipped {
									cell.Skipped++
								} else if ok {
									cell.Passed++
									passedChecks++
								} else {
									cell.Failed++
									failedChecks++
								}
							}

							if !ok {
								repEnc := ub.encoders[0]
								if repEnc == dec.Name() && len(ub.encoders) > 1 {
									repEnc = ub.encoders[1]
								}
								if repEnc != dec.Name() {
									findings = append(findings, &oracle.FindingCandidate{
										Kind:         oracle.KindMatrixInteropFail,
										Category:     "CrossEncoderMatrix",
										TestName:     req.TestName,
										MessageType:  seed.MessageType,
										Tier:         tier,
										SelfDescrib:  sd,
										Input:        append([]byte(nil), ub.payload...),
										Detail:       fmt.Sprintf("encoder %s -> decoder %s failed on %s (%s): %s", repEnc, dec.Name(), seed.Name, tier, failReason),
										DisagreePair: [2]string{repEnc, dec.Name()},
										Accepting:    []string{repEnc},
										Rejecting:    []string{dec.Name()},
										Results:      []*protocol.ExecResult{res},
									})
								}
							}
						}(decAd)
					}
					decWG.Wait()
				}
			}
		}
	}

	cellList := make([]status.MatrixCell, 0, len(cells))
	for _, enc := range names {
		for _, dec := range names {
			if enc == dec {
				continue
			}
			cellList = append(cellList, *cells[pairKey{enc, dec}])
		}
	}

	dedupePct := 0.0
	if totalEncodings > 0 {
		dedupePct = 100.0 * float64(totalEncodings-totalUniqueBlobs) / float64(totalEncodings)
	}

	return &status.MatrixSummary{
		LastRunAt:       time.Now().UTC(),
		DurationMS:      time.Since(start).Milliseconds(),
		SeedsTested:     len(validSeeds),
		UniqueBlobs:     totalUniqueBlobs,
		DedupeSavedPct:  dedupePct,
		TotalPairChecks: totalPairChecks,
		PassedChecks:    passedChecks,
		FailedChecks:    failedChecks,
		Runtimes:        names,
		Cells:           cellList,
	}, findings
}

func canonicalizeTyped(ctx context.Context, typedAd, blindAd protocol.Adapter, schema, msgType string, tier protocol.TestTier, payload []byte) (string, error) {
	req := &protocol.ConformanceRequest{
		TestName:              "matrix/typed-ref",
		MessageType:           msgType,
		Tier:                  uint32(tier),
		RequestedOutputFormat: uint32(protocol.WireFormatOmniBuf),
		OmniBufPayload:        payload,
	}
	res, err := typedAd.Execute(ctx, req)
	if err != nil || res == nil || res.Crashed || res.TimedOut || res.Response == nil {
		return "", fmt.Errorf("typed ref failed")
	}
	if res.Response.ParseError != "" || res.Response.SerializeError != "" || res.Response.RuntimeError != "" || res.Response.Skipped != "" {
		return "", fmt.Errorf("typed ref error: %s %s %s", res.Response.ParseError, res.Response.SerializeError, res.Response.RuntimeError)
	}
	if blindAd != nil {
		if canon, err := decodeBlindCanonical(ctx, blindAd, schema, res.Response.OmniBufPayload); err == nil {
			return canon, nil
		}
	}
	return hex.EncodeToString(res.Response.OmniBufPayload), nil
}

func decodeBlindCanonical(ctx context.Context, blindAd protocol.Adapter, schema string, payload []byte) (string, error) {
	req := &protocol.ConformanceRequest{
		TestName:              "matrix/blind-ref",
		MessageType:           schema,
		Tier:                  uint32(protocol.TestTierBlind),
		RequestedOutputFormat: uint32(protocol.WireFormatJSON),
		OmniBufPayload:        payload,
	}
	res, err := blindAd.Execute(ctx, req)
	if err != nil || res == nil || res.Crashed || res.TimedOut || res.Response == nil {
		return "", fmt.Errorf("blind ref failed")
	}
	if res.Response.ParseError != "" || res.Response.RuntimeError != "" {
		return "", fmt.Errorf("blind ref error: %s %s", res.Response.ParseError, res.Response.RuntimeError)
	}
	_, canon, err := oracle.NormalizeJSON(res.Response.JSONPayload)
	return canon, err
}
