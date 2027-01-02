// Command crucible-ring0 runs the high-speed Ring 0 native differential fuzzer.
// It combines raw-byte + dictionary mutations, structure-aware Wire AST mutations,
// and Opaque Splice campaigns, emitting coverage-expanding and interesting inputs
// into <state>/frontier/pending/<sha256>.bin for Ring 1 full-fleet replay.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/config"
	"github.com/omnibuf/omnibuf-crucible/internal/corpus"
	"github.com/omnibuf/omnibuf-crucible/internal/mutator"
	"github.com/omnibuf/omnibuf-crucible/internal/oracle"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
	"github.com/omnibuf/omnibuf-crucible/internal/status"
	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

// FrontierMeta accompanies emitted frontier payloads as <sha256>.json.
type FrontierMeta struct {
	Campaign    string `json:"campaign"`
	Schema      string `json:"schema"`
	MessageType string `json:"message_type"`
	EdgeSig     string `json:"edge_sig"`
	ValidWire   bool   `json:"valid_wire"`
	SpliceTest  bool   `json:"splice_test,omitempty"`
}

func main() {
	cfgPath := flag.String("config", "config/runtimes.docker.toml", "path to runtimes TOML manifest")
	stateDir := flag.String("state", "/state", "shared state directory")
	dictPath := flag.String("dict", "dict/omnibuf.dict", "path to OmniBuf wire dictionary")
	corpusPath := flag.String("corpus", "", "optional conformance_corpus.json override")
	workers := flag.Int("workers", 4, "number of concurrent Ring 0 fuzzing goroutines")
	batchSize := flag.Int("batch-size", 32, "number of differential requests per HTTP batch round-trip")
	cohort := flag.String("cohort", "native", "target cohort for fast Ring 0 differential checks")
	duration := flag.Duration("duration", 0, "optional run duration (0 = run forever)")
	maxFrontier := flag.Int("max-frontier", 512, "cap on pending frontier files before throttling")
	flag.Parse()

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		log.Fatalf("crucible-ring0: load config: %v", err)
	}
	if *corpusPath == "" {
		*corpusPath = cfg.CorpusPath
	}

	adapters, skipped, err := config.BuildAdapters(cfg, *cohort)
	if err != nil {
		log.Printf("crucible-ring0: warning loading cohort %q: %v (falling back to pure wire oracle)", *cohort, err)
	}
	defer func() {
		for _, a := range adapters {
			_ = a.Close()
		}
	}()

	if *batchSize <= 0 {
		*batchSize = 1
	}

	var blindAdapters []protocol.Adapter
	var targetNames []string
	for _, a := range adapters {
		targetNames = append(targetNames, a.Name())
		if a.SupportsTier(protocol.TestTierBlind) {
			blindAdapters = append(blindAdapters, a)
		}
	}
	log.Printf("crucible-ring0 starting (workers=%d, batch_size=%d, native_targets=%v, skipped=%v)", *workers, *batchSize, targetNames, skipped)

	pendingDir := filepath.Join(*stateDir, "frontier", "pending")
	if err := os.MkdirAll(pendingDir, 0o755); err != nil {
		log.Fatalf("crucible-ring0: mkdir pending: %v", err)
	}

	cfile, err := corpus.Load(*corpusPath)
	if err != nil {
		log.Printf("crucible-ring0: corpus load warning: %v (using fallback)", err)
		cfile = corpus.BuiltinFallback()
	}
	seeds := cfile.ToSeeds()
	for _, adv := range mutator.GenerateAdversarialSuite() {
		seeds = append(seeds, corpus.Seed{
			Name:        "adv/" + adv.Name,
			Schema:      adv.Schema,
			MessageType: adv.MessageType,
			Tiers:       adv.Tiers,
			Valid:       adv.ExpectValid,
			Payload:     adv.Payload,
		})
	}
	dict := mutator.LoadDictionary(*dictPath)
	rawMut := mutator.NewRawMutator(dict)
	astGen := mutator.NewASTGenerator()

	// Seed pool grows dynamically as new structural wire edges are discovered.
	var poolMu sync.RWMutex
	pool := make([][]byte, 0, len(seeds)+256)
	for _, s := range seeds {
		if len(s.Payload) > 0 {
			pool = append(pool, append([]byte(nil), s.Payload...))
		}
	}
	for _, av := range mutator.GenerateAdversarialSuite() {
		pool = append(pool, append([]byte(nil), av.Payload...))
	}

	var (
		edgeMu          sync.Mutex
		seenEdges       = make(map[string]bool, 4096)
		seenFrontier    = make(map[string]bool, 4096)
		totalExecs      atomic.Uint64
		frontierEmitted atomic.Uint64
		localFindings   atomic.Uint64
		codeBranches    atomic.Uint64
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if *duration > 0 {
		var tCancel context.CancelFunc
		ctx, tCancel = context.WithTimeout(ctx, *duration)
		defer tCancel()
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	start := time.Now()
	statusPath := filepath.Join(*stateDir, "ring0-status.json")

	// Periodic telemetry writer
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				writeRing0Status(statusPath, start, *workers, &totalExecs, &frontierEmitted, &localFindings, &codeBranches, &poolMu, &pool, &edgeMu, seenEdges, targetNames)
			}
		}
	}()

	type batchItem struct {
		req        *protocol.ConformanceRequest
		candidate  []byte
		campaign   string
		schema     string
		edgeSig    string
		validWire  bool
		spliceTest bool
		isNewEdge  bool
	}

	flushBatch := func(items []batchItem) {
		if len(items) == 0 {
			return
		}
		reqs := make([]*protocol.ConformanceRequest, len(items))
		for i := range items {
			reqs[i] = items[i].req
		}

		// Execute the batch across all eligible adapters in parallel.
		perAdapter := make([][]*protocol.ExecResult, len(blindAdapters))
		var bwg sync.WaitGroup
		for aIdx, ad := range blindAdapters {
			bwg.Add(1)
			go func(idx int, adapter protocol.Adapter) {
				defer bwg.Done()
				if ba, ok := adapter.(protocol.BatchAdapter); ok {
					if res, err := ba.ExecuteBatch(ctx, reqs); err == nil {
						perAdapter[idx] = res
					}
					return
				}
				res := make([]*protocol.ExecResult, len(reqs))
				for rIdx, req := range reqs {
					if r, err := adapter.Execute(ctx, req); err == nil {
						res[rIdx] = r
					}
				}
				perAdapter[idx] = res
			}(aIdx, ad)
		}
		bwg.Wait()

		for i, item := range items {
			results := make([]*protocol.ExecResult, 0, len(blindAdapters))
			newCodeBranches := 0
			for aIdx := range blindAdapters {
				if i < len(perAdapter[aIdx]) && perAdapter[aIdx][i] != nil {
					r := perAdapter[aIdx][i]
					results = append(results, r)
					if r.NewCovEdges > 0 {
						newCodeBranches += r.NewCovEdges
					}
				}
			}
			if newCodeBranches > 0 {
				codeBranches.Add(uint64(newCodeBranches))
			}
			interesting := item.isNewEdge || newCodeBranches > 0
			if cand := oracle.CompareTier(item.req, "Ring0_"+item.campaign, results); cand != nil {
				localFindings.Add(1)
				interesting = true
			}
			if interesting {
				poolMu.Lock()
				if len(pool) < 4096 {
					pool = append(pool, append([]byte(nil), item.candidate...))
				}
				poolMu.Unlock()

				emitFrontier(pendingDir, *maxFrontier, &edgeMu, seenFrontier, &frontierEmitted, item.candidate, FrontierMeta{
					Campaign:    item.campaign,
					Schema:      item.schema,
					MessageType: corpus.CanonicalMessageType(item.schema),
					EdgeSig:     item.edgeSig,
					ValidWire:   item.validWire,
					SpliceTest:  item.spliceTest,
				})
			}
		}
	}

	var wg sync.WaitGroup
	for wID := range *workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano())^uint64(id*7919), uint64(id+1337)))
			pending := make([]batchItem, 0, *batchSize)
			defer func() {
				if len(pending) > 0 && ctx.Err() == nil {
					flushBatch(pending)
				}
			}()
			for ctx.Err() == nil {
				campaign := "raw_byte"
				schema := "TestAllTypes"
				if rng.IntN(3) == 0 {
					schema = "PeerUpdate"
				}
				var candidate []byte
				spliceTest := false

				switch id % 3 {
				case 0: // Campaign A: Raw byte + Wire dict + crossover
					poolMu.RLock()
					src := pool[rng.IntN(len(pool))]
					peer := pool[rng.IntN(len(pool))]
					poolMu.RUnlock()
					candidate = rawMut.Mutate(rng, src, peer)
				case 1: // Campaign B: Structure-aware Wire AST + near-valid frames
					campaign = "wire_ast"
					ast := astGen.GenerateValid(rng, schema, 0)
					if rng.IntN(2) == 0 {
						ast = astGen.MutateAST(rng, ast, rng.IntN(3) == 0)
					}
					if rng.IntN(5) == 0 {
						candidate = astGen.GenerateConcatenated(rng, schema)
					} else {
						candidate = ast.Emit()
					}
				default: // Campaign C: Opaque Splice + adversarial hybrid
					campaign = "opaque_splice"
					ast := astGen.GenerateValid(rng, schema, 0)
					candidate = ast.Emit()
					spliceTest = true
				}

				execNum := totalExecs.Add(1)
				valErr := wire.ValidatePacket(candidate)
				edgeSig := structuralEdgeSignature(candidate, valErr)

				edgeMu.Lock()
				isNewEdge := !seenEdges[edgeSig]
				if isNewEdge && len(seenEdges) < 65536 {
					seenEdges[edgeSig] = true
				}
				edgeMu.Unlock()

				// Differential native check on every new structural edge or sampled fast path
				if len(blindAdapters) >= 2 && (isNewEdge || execNum%64 == 0) {
					req := &protocol.ConformanceRequest{
						TestName:              fmt.Sprintf("ring0/%s", campaign),
						MessageType:           corpus.CanonicalMessageType(schema),
						Tier:                  uint32(protocol.TestTierBlind),
						RequestedOutputFormat: uint32(protocol.WireFormatJSON),
						OmniBufPayload:        candidate,
					}
					pending = append(pending, batchItem{
						req:        req,
						candidate:  candidate,
						campaign:   campaign,
						schema:     schema,
						edgeSig:    edgeSig,
						validWire:  valErr == nil,
						spliceTest: spliceTest,
						isNewEdge:  isNewEdge,
					})
					if len(pending) >= *batchSize {
						flushBatch(pending)
						pending = pending[:0]
					}
				} else if isNewEdge {
					poolMu.Lock()
					if len(pool) < 4096 {
						pool = append(pool, append([]byte(nil), candidate...))
					}
					poolMu.Unlock()

					emitFrontier(pendingDir, *maxFrontier, &edgeMu, seenFrontier, &frontierEmitted, candidate, FrontierMeta{
						Campaign:    campaign,
						Schema:      schema,
						MessageType: corpus.CanonicalMessageType(schema),
						EdgeSig:     edgeSig,
						ValidWire:   valErr == nil,
						SpliceTest:  spliceTest,
					})
				}
			}
		}(wID)
	}

	wg.Wait()
	writeRing0Status(statusPath, start, *workers, &totalExecs, &frontierEmitted, &localFindings, &codeBranches, &poolMu, &pool, &edgeMu, seenEdges, targetNames)
	log.Printf("crucible-ring0 stopped cleanly (execs=%d, frontier_emitted=%d, edges=%d, code_branches=%d)",
		totalExecs.Load(), frontierEmitted.Load(), len(seenEdges), codeBranches.Load())
}

func writeRing0Status(
	path string,
	start time.Time,
	workers int,
	totalExecs, frontierEmitted, localFindings, codeBranches *atomic.Uint64,
	poolMu *sync.RWMutex,
	pool *[][]byte,
	edgeMu *sync.Mutex,
	seenEdges map[string]bool,
	targets []string,
) {
	poolMu.RLock()
	cSize := len(*pool)
	poolMu.RUnlock()

	edgeMu.Lock()
	edges := len(seenEdges)
	edgeMu.Unlock()

	elapsed := time.Since(start).Seconds()
	if elapsed < 0.001 {
		elapsed = 0.001
	}
	execs := totalExecs.Load()
	_ = status.WriteAtomic(path, status.Ring0Status{
		UpdatedAt:       time.Now().UTC(),
		Workers:         workers,
		TotalExecs:      execs,
		ExecsPerSec:     float64(execs) / elapsed,
		CorpusSize:      cSize,
		FrontierEmitted: frontierEmitted.Load(),
		UniqueEdges:     edges,
		CodeBranches:    codeBranches.Load(),
		LocalFindings:   localFindings.Load(),
		ActiveTargets:   targets,
	})
}

// structuralEdgeSignature summarizes the wire-type transition sequence, varint width classes,
// Field #0 presence, and validation outcome so Ring 0 discovers diverse parser paths.
func structuralEdgeSignature(packet []byte, valErr error) string {
	var h [16]byte
	var sig []byte
	if valErr == nil {
		sig = append(sig, 1)
	} else {
		sig = append(sig, 0)
	}
	pos := 0
	steps := 0
	for pos < len(packet) && steps < 12 {
		fnum, wt, tn := wire.DecodeTag(packet[pos:])
		if tn == 0 {
			sig = append(sig, 0xFE, packet[pos]&0x07)
			break
		}
		fBucket := byte(0)
		switch {
		case fnum == 0:
			fBucket = 0
		case fnum <= 15:
			fBucket = 1
		case fnum <= 255:
			fBucket = 2
		default:
			fBucket = 3
		}
		sig = append(sig, (fBucket<<4)|(wt&0x0F), byte(tn))
		pos += tn
		next, err := wire.SkipValue(packet, pos, wt)
		if err != nil {
			sig = append(sig, 0xFD)
			break
		}
		pos = next
		steps++
	}
	var lenBuf [2]byte
	binary.LittleEndian.PutUint16(lenBuf[:], uint16(min(len(packet)/16, 65535)))
	sig = append(sig, lenBuf[:]...)
	sum := sha256.Sum256(sig)
	copy(h[:], sum[:16])
	return hex.EncodeToString(h[:8])
}

func emitFrontier(
	pendingDir string,
	maxPending int,
	mu *sync.Mutex,
	seen map[string]bool,
	emitted *atomic.Uint64,
	payload []byte,
	meta FrontierMeta,
) {
	sum := sha256.Sum256(payload)
	key := hex.EncodeToString(sum[:12])

	mu.Lock()
	if seen[key] {
		mu.Unlock()
		return
	}
	seen[key] = true
	mu.Unlock()

	if entries, err := os.ReadDir(pendingDir); err == nil && len(entries) >= maxPending*2 {
		return
	}

	binTmp := filepath.Join(pendingDir, "."+key+".bin.tmp")
	binFinal := filepath.Join(pendingDir, key+".bin")
	if err := os.WriteFile(binTmp, payload, 0o644); err != nil {
		return
	}
	if err := os.Rename(binTmp, binFinal); err != nil {
		_ = os.Remove(binTmp)
		return
	}

	if rawMeta, err := json.Marshal(meta); err == nil {
		metaTmp := filepath.Join(pendingDir, "."+key+".json.tmp")
		metaFinal := filepath.Join(pendingDir, key+".json")
		if os.WriteFile(metaTmp, rawMeta, 0o644) == nil {
			_ = os.Rename(metaTmp, metaFinal)
		}
	}
	emitted.Add(1)
}
