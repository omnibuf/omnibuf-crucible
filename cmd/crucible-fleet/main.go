// Command crucible-fleet is the Ring 1 24/7 persistent differential testing
// orchestrator. It replays Ring 0 frontier inputs across all configured OmniBuf
// runtimes, runs rotating Adversarial / VM-Trap cohort sweeps, executes the
// deduplicated N x N cross-encoder interop matrix, minimizes divergences with
// ddmin, persists finding bundles, and publishes live telemetry to status.json.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/config"
	"github.com/omnibuf/omnibuf-crucible/internal/corpus"
	"github.com/omnibuf/omnibuf-crucible/internal/matrix"
	"github.com/omnibuf/omnibuf-crucible/internal/mutator"
	"github.com/omnibuf/omnibuf-crucible/internal/oracle"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
	"github.com/omnibuf/omnibuf-crucible/internal/status"
	"github.com/omnibuf/omnibuf-crucible/internal/triage"
)

type frontierMeta struct {
	Campaign    string `json:"campaign"`
	Schema      string `json:"schema"`
	MessageType string `json:"message_type"`
	SpliceTest  bool   `json:"splice_test,omitempty"`
}

type fleetRunner struct {
	adapters     []protocol.Adapter
	byName       map[string]protocol.Adapter
	skipped      []string
	seeds        []corpus.Seed
	stateDir     string
	reposDir     string
	lastRepoSHAs map[string]string
	store        *triage.Store
	concurrency  int
	dict         *mutator.Dictionary
	startedAt    time.Time
	mode         string
	totalCases   atomic.Uint64
	adapterExecs atomic.Uint64
	frontierProc atomic.Uint64

	mu         sync.Mutex
	lastSweep  *status.SweepSummary
	lastMatrix *status.MatrixSummary
}

func main() {
	cfgPath := flag.String("config", "config/runtimes.docker.toml", "path to runtimes TOML manifest")
	stateDir := flag.String("state", "", "state directory override (defaults to config state_dir or ./state)")
	corpusPath := flag.String("corpus", "", "optional conformance_corpus.json override")
	reposDir := flag.String("repos", os.Getenv("OMNIBUF_REPOS_DIR"), "directory containing omnibuf-* repos for git SHA capture")
	dictPath := flag.String("dict", "dict/omnibuf.dict", "path to OmniBuf wire dictionary")
	concurrency := flag.Int("concurrency", 6, "max concurrent adapter requests per case")
	sweepInterval := flag.Duration("sweep-interval", 15*time.Minute, "rotating adversarial cohort sweep interval")
	matrixInterval := flag.Duration("matrix-interval", 1*time.Hour, "N x N cross-encoder interop matrix interval")
	reverifyInterval := flag.Duration("reverify-interval", 10*time.Minute, "open finding re-verification interval")
	statusInterval := flag.Duration("status-interval", 15*time.Second, "live status.json update interval")
	matrixSeeds := flag.Int("matrix-seeds", 80, "max valid seed inputs per N x N matrix cycle")
	fuzzBurst := flag.Int("fuzz-burst", 60, "inline differential fuzz mutations per cycle when running standalone/--once")
	once := flag.Bool("once", false, "run one complete cycle (adversarial sweep + inline differential fuzz + N x N matrix) and exit")
	duration := flag.Duration("duration", 0, "optional wall-clock duration cap")
	flag.Parse()

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		log.Fatalf("crucible-fleet: load config: %v", err)
	}
	if *stateDir == "" {
		if cfg.StateDir != "" {
			*stateDir = cfg.StateDir
		} else {
			*stateDir = "./state"
		}
	}
	if *corpusPath == "" {
		*corpusPath = cfg.CorpusPath
	}

	adapters, skipped, err := config.BuildAdapters(cfg, "")
	if err != nil {
		log.Fatalf("crucible-fleet: build adapters: %v", err)
	}
	defer func() {
		for _, a := range adapters {
			_ = a.Close()
		}
	}()
	if len(adapters) == 0 {
		log.Fatalf("crucible-fleet: no adapters available from %s (skipped=%v)", *cfgPath, skipped)
	}

	// Warm up every adapter with a trivial empty handshake (5s cold-start grace) so
	// process spawn / JIT / dyld startup latency never triggers false timeouts and
	// broken local binaries are excluded cleanly before fuzzing starts.
	adapters, skipped = warmupAdapters(adapters, skipped)
	if len(adapters) == 0 {
		log.Fatalf("crucible-fleet: no healthy adapters after startup handshake (skipped=%v)", skipped)
	}

	cfile, err := corpus.Load(*corpusPath)
	if err != nil {
		log.Printf("crucible-fleet: corpus warning (%v), using built-in fallback", err)
		cfile = corpus.BuiltinFallback()
	}
	seeds := cfile.ToSeeds()

	notifier := triage.NewNotifier(os.Getenv("WEBHOOK_URL"), os.Getenv("NTFY_URL"), os.Getenv("NTFY_TOPIC"))
	if notifier != nil {
		notifier.NtfyToken = strings.TrimSpace(os.Getenv("NTFY_TOKEN"))
		notifier.NtfyClickURL = strings.TrimSpace(os.Getenv("NTFY_CLICK_URL"))
	}
	store, err := triage.NewStore(*stateDir, *reposDir, notifier)
	if err != nil {
		log.Fatalf("crucible-fleet: init triage store: %v", err)
	}

	for _, sub := range []string{"frontier/pending", "frontier/processed"} {
		if err := os.MkdirAll(filepath.Join(*stateDir, sub), 0o755); err != nil {
			log.Fatalf("crucible-fleet: mkdir %s: %v", sub, err)
		}
	}

	byName := make(map[string]protocol.Adapter, len(adapters))
	activeNames := make([]string, 0, len(adapters))
	for _, a := range adapters {
		byName[a.Name()] = a
		activeNames = append(activeNames, a.Name())
	}
	sort.Strings(activeNames)

	mode := "daemon"
	if *once {
		mode = "once"
	}

	runner := &fleetRunner{
		adapters:     adapters,
		byName:       byName,
		skipped:      skipped,
		seeds:        seeds,
		stateDir:     *stateDir,
		reposDir:     *reposDir,
		lastRepoSHAs: triage.CollectRepoSHAs(*reposDir),
		store:        store,
		concurrency:  max(*concurrency, 1),
		dict:         mutator.LoadDictionary(*dictPath),
		startedAt:    time.Now().UTC(),
		mode:         mode,
	}

	log.Printf("crucible-fleet started (mode=%s, active=%d %v, skipped=%d, seeds=%d)",
		mode, len(adapters), activeNames, len(skipped), len(seeds))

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
		log.Println("crucible-fleet: shutdown signal received")
		cancel()
	}()

	if *once {
		runner.drainFrontier(ctx, 64)
		runner.runAdversarialSweep(ctx, "")
		runner.runInlineFuzzBurst(ctx, *fuzzBurst)
		if ctx.Err() == nil {
			runner.runMatrixCycle(ctx, min(*matrixSeeds, 25))
		}
		if ctx.Err() == nil {
			runner.reverifyOpenFindings(ctx)
		}
		runner.writeStatus()
		log.Printf("crucible-fleet --once completed (cases=%d, adapter_execs=%d, open_findings=%d, resolved_findings=%d)",
			runner.totalCases.Load(), runner.adapterExecs.Load(), runner.store.Count(), runner.store.ResolvedCount())
		return
	}

	// Continuous 24/7 Ring 1 loop
	cohorts := uniqueCohorts(adapters)
	cohortIdx := 0

	// Initial startup sweep + N x N matrix + open finding re-verification + status publish
	runner.runAdversarialSweep(ctx, "")
	runner.runMatrixCycle(ctx, *matrixSeeds)
	runner.reverifyOpenFindings(ctx)
	runner.writeStatus()

	sweepTicker := time.NewTicker(*sweepInterval)
	matrixTicker := time.NewTicker(*matrixInterval)
	reverifyTicker := time.NewTicker(*reverifyInterval)
	shaTicker := time.NewTicker(1 * time.Minute)
	statusTicker := time.NewTicker(*statusInterval)
	frontierTicker := time.NewTicker(2 * time.Second)
	defer sweepTicker.Stop()
	defer matrixTicker.Stop()
	defer reverifyTicker.Stop()
	defer shaTicker.Stop()
	defer statusTicker.Stop()
	defer frontierTicker.Stop()

	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			break
		case <-frontierTicker.C:
			processed := runner.drainFrontier(ctx, 64)
			if processed == 0 {
				// Keep fleet productive with small AST/raw mutations even if Ring 0 is warming up
				runner.runInlineFuzzBurst(ctx, 16)
			}
		case <-sweepTicker.C:
			cohort := ""
			if len(cohorts) > 0 {
				cohort = cohorts[cohortIdx%len(cohorts)]
				cohortIdx++
			}
			runner.runAdversarialSweep(ctx, cohort)
			runner.writeStatus()
		case <-matrixTicker.C:
			runner.runMatrixCycle(ctx, *matrixSeeds)
			runner.writeStatus()
		case <-reverifyTicker.C:
			if runner.reverifyOpenFindings(ctx) > 0 {
				runner.writeStatus()
			}
		case <-shaTicker.C:
			if runner.reposDir != "" {
				curSHAs := triage.CollectRepoSHAs(runner.reposDir)
				if repoSHAsChanged(runner.lastRepoSHAs, curSHAs) {
					log.Printf("crucible-fleet: detected repository SHA change under %s; re-verifying open findings", runner.reposDir)
					runner.lastRepoSHAs = curSHAs
					if runner.reverifyOpenFindings(ctx) > 0 {
						runner.writeStatus()
					}
				}
			}
		case <-statusTicker.C:
			runner.writeStatus()
		}
	}

	runner.writeStatus()
	log.Printf("crucible-fleet exited cleanly (cases=%d, open_findings=%d, resolved_findings=%d)",
		runner.totalCases.Load(), runner.store.Count(), runner.store.ResolvedCount())
}

func (f *fleetRunner) drainFrontier(ctx context.Context, batchLimit int) int {
	pendingDir := filepath.Join(f.stateDir, "frontier", "pending")
	processedDir := filepath.Join(f.stateDir, "frontier", "processed")

	entries, err := os.ReadDir(pendingDir)
	if err != nil {
		return 0
	}

	count := 0
	for _, e := range entries {
		if ctx.Err() != nil || count >= batchLimit {
			break
		}
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".bin") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		binPath := filepath.Join(pendingDir, e.Name())
		payload, err := os.ReadFile(binPath)
		if err != nil {
			continue
		}
		base := strings.TrimSuffix(e.Name(), ".bin")
		metaPath := filepath.Join(pendingDir, base+".json")
		meta := frontierMeta{
			Campaign:    "frontier",
			Schema:      "TestAllTypes",
			MessageType: "omnibuf.conformance.TestAllTypes",
		}
		if rawM, err := os.ReadFile(metaPath); err == nil {
			_ = json.Unmarshal(rawM, &meta)
		}

		tiers := []protocol.TestTier{
			protocol.TestTierBlind,
			protocol.TestTierAnnotatedStruct,
			protocol.TestTierProtobufTypes,
			protocol.TestTierPlugin,
		}
		for _, tier := range tiers {
			if ctx.Err() != nil {
				break
			}
			outFmt := protocol.WireFormatOmniBuf
			msgType := meta.MessageType
			if tier == protocol.TestTierBlind {
				outFmt = protocol.WireFormatJSON
				msgType = meta.Schema
			}
			req := &protocol.ConformanceRequest{
				TestName:              fmt.Sprintf("frontier/%s/%s", meta.Campaign, base[:min(8, len(base))]),
				MessageType:           msgType,
				Tier:                  uint32(tier),
				RequestedOutputFormat: uint32(outFmt),
				OmniBufPayload:        payload,
			}
			f.evalAndTriage(ctx, f.adapters, req, "Frontier_"+meta.Campaign)

			if meta.SpliceTest && tier == protocol.TestTierPlugin {
				reqSplice := *req
				reqSplice.TestName = req.TestName + "/SpliceGrow"
				reqSplice.TestOpaqueSplice = true
				f.evalAndTriage(ctx, f.adapters, &reqSplice, "Frontier_OpaqueSplice")
			}
		}

		_ = os.Rename(binPath, filepath.Join(processedDir, e.Name()))
		_ = os.Remove(metaPath)
		f.frontierProc.Add(1)
		count++
	}
	return count
}

func (f *fleetRunner) runAdversarialSweep(ctx context.Context, cohort string) {
	targets := f.adapters
	label := "all"
	if cohort != "" {
		var subset []protocol.Adapter
		for _, a := range f.adapters {
			if strings.EqualFold(a.Cohort(), cohort) {
				subset = append(subset, a)
			}
		}
		if len(subset) >= 2 {
			targets = subset
			label = cohort
		}
	}

	vectors := mutator.GenerateAdversarialSuite()
	beforeFindings := f.store.Count()
	tested := 0

	for _, vec := range vectors {
		if ctx.Err() != nil {
			break
		}
		for _, tier := range vec.Tiers {
			if ctx.Err() != nil {
				break
			}
			outFmt := protocol.WireFormatOmniBuf
			msgType := vec.MessageType
			if tier == protocol.TestTierBlind {
				outFmt = protocol.WireFormatJSON
				msgType = vec.Schema
			}
			req := &protocol.ConformanceRequest{
				TestName:              "adversarial/" + vec.Name,
				MessageType:           msgType,
				Tier:                  uint32(tier),
				RequestedOutputFormat: uint32(outFmt),
				OmniBufPayload:        vec.Payload,
			}
			f.evalAndTriage(ctx, targets, req, "Adversarial_"+vec.Category)
			tested++
		}
	}

	f.mu.Lock()
	f.lastSweep = &status.SweepSummary{
		LastRunAt:     time.Now().UTC(),
		Cohort:        label,
		VectorsTested: tested,
		FindingsFound: max(0, f.store.Count()-beforeFindings),
	}
	f.mu.Unlock()
	log.Printf("crucible-fleet: adversarial sweep (cohort=%s, vectors=%d, new_findings=%d)",
		label, tested, max(0, f.store.Count()-beforeFindings))
}

func (f *fleetRunner) runInlineFuzzBurst(ctx context.Context, iterations int) {
	if iterations <= 0 {
		return
	}
	rawMut := mutator.NewRawMutator(f.dict)
	astGen := mutator.NewASTGenerator()
	rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0x9e3779b97f4a7c15))

	schemas := []string{
		"TestAllTypes",
		"PeerUpdate",
		"TreeNode",
		"TestEditions2023",
		"TestEditions2024",
		"TestEditions2026",
	}

	for i := range iterations {
		if ctx.Err() != nil {
			break
		}
		var payload []byte
		category := "Fuzz_RawByte"
		schema := schemas[rng.IntN(len(schemas))]

		switch i % 3 {
		case 0:
			if len(f.seeds) > 0 {
				src := f.seeds[rng.IntN(len(f.seeds))].Payload
				peer := f.seeds[rng.IntN(len(f.seeds))].Payload
				payload = rawMut.Mutate(rng, src, peer)
			} else {
				payload = rawMut.Mutate(rng, []byte{0x21, 0x01}, nil)
			}
		case 1:
			category = "Fuzz_WireAST"
			ast := astGen.GenerateValid(rng, schema, 0)
			if rng.IntN(2) == 0 {
				ast = astGen.MutateAST(rng, ast, rng.IntN(3) == 0)
			}
			payload = ast.Emit()
		default:
			category = "Fuzz_Concat"
			payload = astGen.GenerateConcatenated(rng, schema)
		}

		// Test Blind + Struct + Plugin/Protobuf tiers across all active adapters.
		reqBlind := &protocol.ConformanceRequest{
			TestName:              fmt.Sprintf("fuzz/%s/%s/%d", category, schema, i),
			MessageType:           schema,
			Tier:                  uint32(protocol.TestTierBlind),
			RequestedOutputFormat: uint32(protocol.WireFormatJSON),
			OmniBufPayload:        payload,
		}
		f.evalAndTriage(ctx, f.adapters, reqBlind, category)

		canonType := corpus.CanonicalMessageType(schema)
		reqStruct := &protocol.ConformanceRequest{
			TestName:              fmt.Sprintf("fuzz/%s/%s/%d/struct", category, schema, i),
			MessageType:           canonType,
			Tier:                  uint32(protocol.TestTierAnnotatedStruct),
			RequestedOutputFormat: uint32(protocol.WireFormatOmniBuf),
			OmniBufPayload:        payload,
			SelfDescribing:        i%5 == 0,
		}
		f.evalAndTriage(ctx, f.adapters, reqStruct, category)

		// Rotate through Tier 1 (Plugin) and Tier 2 (Protobuf) + Opaque Splice modes.
		if i%2 == 0 {
			tier := protocol.TestTierPlugin
			if i%4 == 2 {
				tier = protocol.TestTierProtobufTypes
			}
			reqTyped := &protocol.ConformanceRequest{
				TestName:              fmt.Sprintf("fuzz/%s/%s/%d/t%d", category, schema, i, tier),
				MessageType:           canonType,
				Tier:                  uint32(tier),
				RequestedOutputFormat: uint32(protocol.WireFormatOmniBuf),
				OmniBufPayload:        payload,
				SelfDescribing:        i%6 == 0,
				TestOpaqueSplice:      tier == protocol.TestTierPlugin && i%8 == 0,
			}
			f.evalAndTriage(ctx, f.adapters, reqTyped, category)
		}
	}
}

func (f *fleetRunner) runMatrixCycle(ctx context.Context, maxSeeds int) {
	if len(f.adapters) < 2 {
		return
	}
	log.Printf("crucible-fleet: starting N x N cross-encoder matrix (runtimes=%d, max_seeds=%d)", len(f.adapters), maxSeeds)
	summary, findings := matrix.Run(ctx, f.adapters, f.seeds, matrix.Options{
		MaxSeeds:          maxSeeds,
		IncludeSelfDescri: true,
		Concurrency:       f.concurrency,
	})
	f.mu.Lock()
	f.lastMatrix = summary
	f.mu.Unlock()

	for _, cand := range findings {
		if ctx.Err() != nil {
			break
		}
		f.triageCandidate(ctx, cand, nil)
	}
	log.Printf("crucible-fleet: matrix finished in %dms (pairs=%d, passed=%d, failed=%d, unique_blobs=%d, dedupe_saved=%.1f%%)",
		summary.DurationMS, summary.TotalPairChecks, summary.PassedChecks, summary.FailedChecks, summary.UniqueBlobs, summary.DedupeSavedPct)
}

func (f *fleetRunner) evalAndTriage(ctx context.Context, targets []protocol.Adapter, req *protocol.ConformanceRequest, category string) {
	tier := protocol.TestTier(req.Tier)
	results := f.fanOut(ctx, targets, req, tier)
	f.totalCases.Add(1)
	if cand := oracle.CompareTier(req, category, results); cand != nil {
		f.triageCandidate(ctx, cand, req)
	}
}

func (f *fleetRunner) fanOut(ctx context.Context, targets []protocol.Adapter, req *protocol.ConformanceRequest, tier protocol.TestTier) []*protocol.ExecResult {
	var eligible []protocol.Adapter
	for _, a := range targets {
		if a.SupportsTier(tier) {
			eligible = append(eligible, a)
		}
	}
	if len(eligible) == 0 {
		return nil
	}

	results := make([]*protocol.ExecResult, len(eligible))
	sem := make(chan struct{}, f.concurrency)
	var wg sync.WaitGroup
	for i, a := range eligible {
		wg.Add(1)
		go func(idx int, ad protocol.Adapter) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res, err := ad.Execute(ctx, req)
			f.adapterExecs.Add(1)
			if err == nil && res != nil {
				results[idx] = res
			}
		}(i, a)
	}
	wg.Wait()

	compact := results[:0]
	for _, r := range results {
		if r != nil {
			compact = append(compact, r)
		}
	}
	return compact
}

func (f *fleetRunner) triageCandidate(ctx context.Context, cand *oracle.FindingCandidate, baseReq *protocol.ConformanceRequest) {
	fp := triage.ComputeFingerprint(cand)
	if f.store.Has(fp) {
		return
	}

	minimized := cand.Input
	if baseReq != nil && len(cand.Input) > 2 {
		pair := f.resolveDisagreePair(cand.DisagreePair)
		if len(pair) > 0 {
			minCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			minimized = triage.Minimize(minCtx, cand.Input, func(candidate []byte) bool {
				probe := *baseReq
				probe.OmniBufPayload = candidate
				res := f.fanOut(minCtx, pair, &probe, cand.Tier)
				c := oracle.CompareTier(&probe, cand.Category, res)
				return c != nil && c.Kind == cand.Kind
			}, triage.DDMinOptions{MaxEvals: 120, Timeout: 4 * time.Second})
			cancel()

			// Refresh full-fleet matrix on the minimized reproducer so matrix.json is exact.
			if len(minimized) < len(cand.Input) {
				probe := *baseReq
				probe.OmniBufPayload = minimized
				freshResults := f.fanOut(ctx, f.adapters, &probe, cand.Tier)
				if fresh := oracle.CompareTier(&probe, cand.Category, freshResults); fresh != nil {
					cand.Results = fresh.Results
					cand.JSONDiffs = fresh.JSONDiffs
					cand.Detail = fresh.Detail
				}
			}
		}
	}

	savedFP, isNew, err := f.store.Save(cand, minimized)
	if err != nil {
		log.Printf("crucible-fleet: save finding %s error: %v", savedFP, err)
		return
	}
	if isNew {
		log.Printf("crucible-fleet: NEW FINDING %s [%s] %s (%dB -> %dB): %s",
			savedFP, cand.Kind, cand.Tier, len(cand.Input), len(minimized), cand.Detail)
	}
}

func (f *fleetRunner) resolveDisagreePair(names [2]string) []protocol.Adapter {
	var out []protocol.Adapter
	seen := make(map[string]bool)
	for _, n := range names {
		if n == "" || seen[n] {
			continue
		}
		if a, ok := f.byName[n]; ok {
			out = append(out, a)
			seen[n] = true
		}
	}
	return out
}

func (f *fleetRunner) writeStatus() {
	stats := make([]protocol.AdapterStats, 0, len(f.adapters))
	for _, a := range f.adapters {
		stats = append(stats, a.Stats())
	}
	sort.Slice(stats, func(i, j int) bool { return stats[i].Name < stats[j].Name })

	pendingCount := 0
	if entries, err := os.ReadDir(filepath.Join(f.stateDir, "frontier", "pending")); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".bin") {
				pendingCount++
			}
		}
	}

	var ring0 *status.Ring0Status
	var r0 status.Ring0Status
	if err := status.ReadJSON(filepath.Join(f.stateDir, "ring0-status.json"), &r0); err == nil {
		ring0 = &r0
	}

	elapsed := time.Since(f.startedAt).Seconds()
	if elapsed < 0.001 {
		elapsed = 0.001
	}

	f.mu.Lock()
	ls := f.lastSweep
	lm := f.lastMatrix
	f.mu.Unlock()

	snap := status.FleetStatus{
		StartedAt:         f.startedAt,
		UpdatedAt:         time.Now().UTC(),
		UptimeSec:         int64(elapsed),
		Mode:              f.mode,
		TotalCases:        f.totalCases.Load(),
		TotalAdapterExecs: f.adapterExecs.Load(),
		ExecsPerSec:       float64(f.adapterExecs.Load()) / elapsed,
		FrontierProcessed: f.frontierProc.Load(),
		FrontierPending:   pendingCount,
		OpenFindings:      f.store.Count(),
		ResolvedFindings:  f.store.ResolvedCount(),
		ActiveRuntimes:    len(stats),
		SkippedRuntimes:   f.skipped,
		Runtimes:          stats,
		Ring0:             ring0,
		LastSweep:         ls,
		LastMatrix:        lm,
	}

	if err := status.WriteAtomic(filepath.Join(f.stateDir, "status.json"), snap); err != nil {
		log.Printf("crucible-fleet: write status.json error: %v", err)
	}
}

func warmupAdapters(adapters []protocol.Adapter, skipped []string) ([]protocol.Adapter, []string) {
	type result struct {
		ad  protocol.Adapter
		ok  bool
		err string
	}
	res := make([]result, len(adapters))
	var wg sync.WaitGroup
	for i, ad := range adapters {
		wg.Add(1)
		go func(idx int, a protocol.Adapter) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			tier := protocol.TestTierBlind
			fmtOut := uint32(protocol.WireFormatJSON)
			if !a.SupportsTier(protocol.TestTierBlind) {
				tier = protocol.TestTierAnnotatedStruct
				fmtOut = uint32(protocol.WireFormatOmniBuf)
			}
			req := &protocol.ConformanceRequest{
				TestName:              "crucible/warmup",
				MessageType:           "TestAllTypes",
				Tier:                  uint32(tier),
				RequestedOutputFormat: fmtOut,
				OmniBufPayload:        nil,
			}
			r, err := a.Execute(ctx, req)
			if err != nil {
				res[idx] = result{ad: a, ok: false, err: err.Error()}
				return
			}
			if r == nil || r.Crashed || r.TimedOut || r.Response == nil {
				msg := "no response"
				if r != nil {
					msg = fmt.Sprintf("exit=%d sig=%s err=%s stderr=%s", r.ExitCode, r.Signal, r.TransportE, strings.TrimSpace(r.Stderr))
				}
				res[idx] = result{ad: a, ok: false, err: msg}
				return
			}
			res[idx] = result{ad: a, ok: true}
		}(i, ad)
	}
	wg.Wait()

	healthy := make([]protocol.Adapter, 0, len(adapters))
	for _, r := range res {
		if r.ok {
			healthy = append(healthy, r.ad)
		} else {
			log.Printf("crucible-fleet: skipping unhealthy adapter %s during warmup: %s", r.ad.Name(), r.err)
			_ = r.ad.Close()
			skipped = append(skipped, r.ad.Name())
		}
	}
	sort.Strings(skipped)
	return healthy, skipped
}

func (f *fleetRunner) reverifyOpenFindings(ctx context.Context) int {
	bundles, err := f.store.ListOpen()
	if err != nil {
		log.Printf("crucible-fleet: list open findings error: %v", err)
		return 0
	}
	if len(bundles) == 0 {
		return 0
	}

	resolvedNow := 0
	for _, b := range bundles {
		if ctx.Err() != nil {
			break
		}
		if b == nil || b.Manifest.Request == nil {
			continue
		}
		req := *b.Manifest.Request
		if len(req.OmniBufPayload) == 0 && b.Manifest.InputHex != "" {
			if decoded, decErr := hex.DecodeString(b.Manifest.InputHex); decErr == nil {
				req.OmniBufPayload = decoded
			}
		}

		required := requiredRuntimesForResolution(b)
		if len(required) == 0 {
			continue
		}

		tier := protocol.TestTier(req.Tier)
		results := f.fanOut(ctx, f.adapters, &req, tier)
		if len(results) == 0 {
			continue
		}

		participated := make(map[string]bool, len(results))
		for _, r := range results {
			if r == nil || r.Crashed || r.TimedOut || r.Response == nil || r.Response.Skipped != "" {
				continue
			}
			participated[r.Runtime] = true
		}

		allPresent := true
		for _, name := range required {
			if !participated[name] {
				allPresent = false
				break
			}
		}
		if !allPresent {
			continue
		}

		if cand := oracle.CompareTier(&req, b.Manifest.Category, results); cand == nil {
			if err := f.store.Resolve(b.Manifest.Fingerprint, "verified fixed across live fleet"); err != nil {
				log.Printf("crucible-fleet: resolve finding %s error: %v", b.Manifest.Fingerprint, err)
				continue
			}
			resolvedNow++
			log.Printf("crucible-fleet: RESOLVED FINDING %s [%s] %s (verified fixed across %d active runtimes)",
				b.Manifest.Fingerprint, b.Manifest.Kind, b.Manifest.Tier, len(participated))
		}
	}
	return resolvedNow
}

func requiredRuntimesForResolution(b *triage.Bundle) []string {
	set := make(map[string]bool)
	m := b.Manifest
	for _, n := range m.DisagreePair {
		if n != "" {
			set[n] = true
		}
	}
	for _, n := range m.Crashing {
		if n != "" {
			set[n] = true
		}
	}
	for _, n := range m.Accepting {
		if n != "" {
			set[n] = true
		}
	}
	for _, n := range m.Rejecting {
		if n != "" {
			set[n] = true
		}
	}
	for n := range m.JSONDiffs {
		if n != "" {
			set[n] = true
		}
	}
	for _, e := range b.Matrix {
		if e.Runtime == "" {
			continue
		}
		if e.Status == "crash" || e.Status == "timeout" || e.Status == "runtime_error" || e.Status == "error" {
			set[e.Runtime] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func repoSHAsChanged(prev, cur map[string]string) bool {
	if len(prev) != len(cur) {
		return true
	}
	for k, v := range cur {
		if prev[k] != v {
			return true
		}
	}
	return false
}

func uniqueCohorts(adapters []protocol.Adapter) []string {
	seen := make(map[string]bool)
	var out []string
	for _, a := range adapters {
		c := a.Cohort()
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}
