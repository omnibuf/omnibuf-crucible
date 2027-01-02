// Command crucible-agent runs inside each Docker adapter cohort container
// (native, jvm-dotnet, scripting) and exposes persistent OmniBuf conformance
// adapters over HTTP with 4-byte LE OmniBuf framing.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/config"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
)

const defaultSHADirPath = "/opt/crucible/sha"

type adapterWorker struct {
	adapter *protocol.LocalAdapter
	cov     *covShm
}

type adapterPool struct {
	name       string
	cohort     string
	tiers      []string
	covTracker *covTracker
	workers    chan *adapterWorker
	all        []*adapterWorker
	inflight   sync.WaitGroup
}

func newAdapterPool(rc config.RuntimeConfig, tiers []protocol.TestTier) *adapterPool {
	size := rc.PoolSize
	if size <= 0 {
		size = 1
	}
	timeout := time.Duration(rc.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	p := &adapterPool{
		name:       rc.Name,
		cohort:     rc.Cohort,
		tiers:      rc.Tiers,
		covTracker: newCovTracker(),
		workers:    make(chan *adapterWorker, size),
		all:        make([]*adapterWorker, 0, size),
	}
	for i := range size {
		env := append([]string(nil), rc.Env...)
		cov, err := newCovShm(rc.Name, i)
		if err != nil {
			log.Printf("crucible-agent: cov shm init failed for %s[%d]: %v", rc.Name, i, err)
		} else {
			env = append(env, cov.EnvVar())
		}
		w := &adapterWorker{
			adapter: protocol.NewLocalAdapter(protocol.LocalAdapterConfig{
				Name:     rc.Name,
				Cohort:   rc.Cohort,
				Command:  rc.Command,
				Args:     rc.Args,
				Workdir:  rc.Workdir,
				Env:      env,
				Tiers:    tiers,
				Timeout:  timeout,
				MemoryMB: rc.MemoryMB,
			}),
			cov: cov,
		}
		p.all = append(p.all, w)
		p.workers <- w
	}
	return p
}

func (p *adapterPool) acquire() {
	p.inflight.Add(1)
}

func (p *adapterPool) release() {
	p.inflight.Done()
}

func (p *adapterPool) Execute(ctx context.Context, req *protocol.ConformanceRequest) (*protocol.ExecResult, error) {
	select {
	case w := <-p.workers:
		defer func() { p.workers <- w }()
		w.cov.Reset()
		res, err := w.adapter.Execute(ctx, req)
		if res != nil {
			res.NewCovEdges = p.covTracker.DiffAndRecord(w.cov)
		}
		return res, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *adapterPool) ExecuteBatch(ctx context.Context, reqs []*protocol.ConformanceRequest, perReqTimeout time.Duration) ([]*protocol.ExecResult, error) {
	select {
	case w := <-p.workers:
		defer func() { p.workers <- w }()
		results := make([]*protocol.ExecResult, 0, len(reqs))
		for _, req := range reqs {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			reqCtx := ctx
			var cancel context.CancelFunc
			if perReqTimeout > 0 {
				reqCtx, cancel = context.WithTimeout(ctx, perReqTimeout)
			}
			w.cov.Reset()
			res, err := w.adapter.Execute(reqCtx, req)
			if cancel != nil {
				cancel()
			}
			if err != nil {
				results = append(results, &protocol.ExecResult{
					Runtime:    p.name,
					Cohort:     p.cohort,
					TimedOut:   errors.Is(err, context.DeadlineExceeded),
					TransportE: err.Error(),
				})
				continue
			}
			res.NewCovEdges = p.covTracker.DiffAndRecord(w.cov)
			if len(res.Stderr) > 2048 {
				res.Stderr = res.Stderr[len(res.Stderr)-2048:]
			}
			results = append(results, res)
		}
		return results, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *adapterPool) Stats() protocol.AdapterStats {
	var agg protocol.AdapterStats
	agg.Name = p.name
	agg.Cohort = p.cohort
	agg.Transport = "local-pool"
	agg.Healthy = true
	var sumLat int64
	for _, w := range p.all {
		st := w.adapter.Stats()
		agg.ExecCount += st.ExecCount
		agg.CrashCount += st.CrashCount
		agg.TimeoutCnt += st.TimeoutCnt
		agg.RespawnCnt += st.RespawnCnt
		sumLat += st.AvgLatencyU
		if !st.Healthy {
			agg.Healthy = false
		}
		if st.LastError != "" {
			agg.LastError = st.LastError
		}
		if st.LastExecAt.After(agg.LastExecAt) {
			agg.LastExecAt = st.LastExecAt
		}
	}
	if len(p.all) > 0 {
		agg.AvgLatencyU = sumLat / int64(len(p.all))
	}
	return agg
}

func (p *adapterPool) Close() {
	for _, w := range p.all {
		_ = w.adapter.Close()
		_ = w.cov.Close()
	}
}

func (p *adapterPool) DrainAndClose() {
	p.inflight.Wait()
	p.Close()
}

// ReloadResponse is returned by POST /reload and POST /reload/<name>.
type ReloadResponse struct {
	Reloaded []string `json:"reloaded"`
	Active   []string `json:"active"`
	Skipped  []string `json:"skipped"`
}

// AgentServer exposes /health, /adapters, /exec/<adapter>, /exec-batch/<adapter>, and /reload[/<adapter>].
type AgentServer struct {
	cohort           string
	cfgPath          string
	shaDir           string
	poolSizeOverride int

	mu      sync.RWMutex
	cfg     *config.FleetConfig
	pools   map[string]*adapterPool
	skipped []string
}

func defaultSHADir() string {
	if v := strings.TrimSpace(os.Getenv("CRUCIBLE_SHA_DIR")); v != "" {
		return v
	}
	return defaultSHADirPath
}

func defaultPoolSizeOverride() int {
	if v := strings.TrimSpace(os.Getenv("CRUCIBLE_POOL_SIZE")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// NewAgentServer constructs an AgentServer from a parsed FleetConfig.
func NewAgentServer(cfg *config.FleetConfig, cohort string) (*AgentServer, error) {
	return NewAgentServerWithPoolSize(cfg, cohort, defaultPoolSizeOverride())
}

// NewAgentServerWithPoolSize constructs an AgentServer with an optional worker
// pool size override per runtime (when poolSize > 0).
func NewAgentServerWithPoolSize(cfg *config.FleetConfig, cohort string, poolSize int) (*AgentServer, error) {
	pools, skipped, err := buildCohortPools(cfg, cohort, poolSize)
	if err != nil {
		return nil, err
	}
	return &AgentServer{
		cohort:           cohort,
		shaDir:           defaultSHADir(),
		poolSizeOverride: poolSize,
		cfg:              cfg,
		pools:            pools,
		skipped:          skipped,
	}, nil
}

// NewAgentServerFromFile loads cfgPath and constructs an AgentServer capable of
// hot-reloading adapters from cfgPath on POST /reload and POST /reload/<name>.
func NewAgentServerFromFile(cfgPath, cohort string) (*AgentServer, error) {
	return NewAgentServerFromFileWithPoolSize(cfgPath, cohort, defaultPoolSizeOverride())
}

// NewAgentServerFromFileWithPoolSize loads cfgPath with an optional worker pool
// size override per runtime (when poolSize > 0).
func NewAgentServerFromFileWithPoolSize(cfgPath, cohort string, poolSize int) (*AgentServer, error) {
	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		return nil, err
	}
	srv, err := NewAgentServerWithPoolSize(cfg, cohort, poolSize)
	if err != nil {
		return nil, err
	}
	srv.cfgPath = cfgPath
	return srv, nil
}

func matchesCohortRuntime(rc config.RuntimeConfig, cohort string) bool {
	if !rc.Enabled {
		return false
	}
	if cohort != "" && !strings.EqualFold(rc.Cohort, cohort) {
		return false
	}
	if rc.Transport != "" && rc.Transport != "local" {
		return false
	}
	return true
}

func buildCohortPools(cfg *config.FleetConfig, cohort string, poolSizeOverride int) (map[string]*adapterPool, []string, error) {
	pools := make(map[string]*adapterPool)
	skipped := []string{}
	for _, rc := range cfg.Runtimes {
		if !matchesCohortRuntime(rc, cohort) {
			continue
		}
		if poolSizeOverride > 0 {
			rc.PoolSize = poolSizeOverride
		}
		tiers, err := protocol.ParseTierList(rc.Tiers)
		if err != nil {
			for _, p := range pools {
				p.Close()
			}
			return nil, nil, fmt.Errorf("runtime %s tiers: %w", rc.Name, err)
		}
		if !binaryReady(rc.Command, rc.Args) {
			if rc.Optional {
				skipped = append(skipped, rc.Name)
				continue
			}
			for _, p := range pools {
				p.Close()
			}
			return nil, nil, fmt.Errorf("required runtime %s missing: %s", rc.Name, rc.Command)
		}
		pools[rc.Name] = newAdapterPool(rc, tiers)
	}
	sort.Strings(skipped)
	return pools, skipped, nil
}

func binaryReady(cmd string, args []string) bool {
	if cmd == "" {
		return false
	}
	if strings.ContainsRune(cmd, os.PathSeparator) {
		info, err := os.Stat(cmd)
		if err != nil || info.IsDir() {
			return false
		}
	} else {
		if _, err := exec.LookPath(cmd); err != nil {
			return false
		}
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "/") {
			if _, err := os.Stat(arg); err != nil {
				return false
			}
		}
	}
	return true
}

func readAdapterSHA(shaDir, name string) string {
	if shaDir == "" || name == "" || strings.ContainsAny(name, "/\\.") {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(shaDir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (s *AgentServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/adapters", s.handleAdapters)
	mux.HandleFunc("/exec/", s.handleExec)
	mux.HandleFunc("/exec-batch/", s.handleExecBatch)
	mux.HandleFunc("/reload", s.handleReload)
	mux.HandleFunc("/reload/", s.handleReload)
	return mux
}

func (s *AgentServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	active := len(s.pools)
	skipped := len(s.skipped)
	names := make([]string, 0, len(s.pools))
	for name := range s.pools {
		names = append(names, name)
	}
	shaDir := s.shaDir
	s.mu.RUnlock()

	sort.Strings(names)
	shas := make(map[string]string, len(names))
	for _, name := range names {
		if sha := readAdapterSHA(shaDir, name); sha != "" {
			shas[name] = sha
		}
	}

	payload := map[string]any{
		"status":          "ok",
		"cohort":          s.cohort,
		"active_adapters": active,
		"skipped":         skipped,
	}
	if len(shas) > 0 {
		payload["shas"] = shas
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *AgentServer) handleAdapters(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	stats := make([]protocol.AdapterStats, 0, len(s.pools))
	for _, p := range s.pools {
		st := p.Stats()
		st.BuildSHA = readAdapterSHA(s.shaDir, st.Name)
		stats = append(stats, st)
	}
	skipped := append([]string{}, s.skipped...)
	s.mu.RUnlock()

	sort.Slice(stats, func(i, j int) bool { return stats[i].Name < stats[j].Name })
	shas := make(map[string]string, len(stats))
	for _, st := range stats {
		if st.BuildSHA != "" {
			shas[st.Name] = st.BuildSHA
		}
	}

	payload := map[string]any{
		"cohort":   s.cohort,
		"adapters": stats,
		"skipped":  skipped,
	}
	if len(shas) > 0 {
		payload["shas"] = shas
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *AgentServer) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	name := strings.TrimPrefix(r.URL.Path, "/reload")
	name = strings.TrimPrefix(name, "/")
	name = strings.TrimSpace(name)
	if strings.Contains(name, "/") {
		http.Error(w, fmt.Sprintf("invalid adapter name %q", name), http.StatusBadRequest)
		return
	}

	res, code, err := s.Reload(name)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}

	log.Printf("crucible-agent: reload target=%q reloaded=%v active=%d skipped=%v",
		name, res.Reloaded, len(res.Active), res.Skipped)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(res)
}

// Reload reloads either a single named adapter (when targetName != "") or all
// adapters belonging to this agent's cohort from disk config. In-flight requests
// on old pools drain cleanly before the old worker subprocesses are terminated.
func (s *AgentServer) Reload(targetName string) (*ReloadResponse, int, error) {
	var cfg *config.FleetConfig
	if s.cfgPath != "" {
		loaded, err := config.LoadFile(s.cfgPath)
		if err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("load config %s: %w", s.cfgPath, err)
		}
		cfg = loaded
	} else {
		s.mu.RLock()
		cfg = s.cfg
		s.mu.RUnlock()
	}
	if cfg == nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("agent has no configuration loaded")
	}

	var oldPools []*adapterPool
	reloaded := []string{}

	if targetName != "" {
		var targetRC *config.RuntimeConfig
		for i := range cfg.Runtimes {
			rc := cfg.Runtimes[i]
			if !matchesCohortRuntime(rc, s.cohort) {
				continue
			}
			if rc.Name == targetName {
				targetRC = &rc
				break
			}
		}
		if targetRC == nil {
			return nil, http.StatusNotFound, fmt.Errorf("adapter %q not configured for cohort %q", targetName, s.cohort)
		}

		tiers, err := protocol.ParseTierList(targetRC.Tiers)
		if err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("runtime %s tiers: %w", targetRC.Name, err)
		}

		if binaryReady(targetRC.Command, targetRC.Args) {
			rcCopy := *targetRC
			if s.poolSizeOverride > 0 {
				rcCopy.PoolSize = s.poolSizeOverride
			}
			newPool := newAdapterPool(rcCopy, tiers)
			s.mu.Lock()
			if old, exists := s.pools[targetName]; exists {
				oldPools = append(oldPools, old)
			}
			s.pools[targetName] = newPool
			s.skipped = removeString(s.skipped, targetName)
			s.cfg = cfg
			reloaded = []string{targetName}
		} else {
			if !targetRC.Optional {
				return nil, http.StatusInternalServerError, fmt.Errorf("required runtime %s missing: %s", targetRC.Name, targetRC.Command)
			}
			s.mu.Lock()
			if old, exists := s.pools[targetName]; exists {
				oldPools = append(oldPools, old)
				delete(s.pools, targetName)
			}
			s.skipped = addUniqueSorted(s.skipped, targetName)
			s.cfg = cfg
		}
	} else {
		nextPools, nextSkipped, err := buildCohortPools(cfg, s.cohort, s.poolSizeOverride)
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		s.mu.Lock()
		for _, old := range s.pools {
			oldPools = append(oldPools, old)
		}
		s.pools = nextPools
		s.skipped = nextSkipped
		s.cfg = cfg
		for name := range nextPools {
			reloaded = append(reloaded, name)
		}
		sort.Strings(reloaded)
	}

	active := make([]string, 0, len(s.pools))
	for name := range s.pools {
		active = append(active, name)
	}
	sort.Strings(active)
	skipped := append([]string{}, s.skipped...)
	s.mu.Unlock()

	for _, old := range oldPools {
		old.DrainAndClose()
	}

	return &ReloadResponse{
		Reloaded: reloaded,
		Active:   active,
		Skipped:  skipped,
	}, http.StatusOK, nil
}

func removeString(list []string, target string) []string {
	out := make([]string, 0, len(list))
	for _, s := range list {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

func addUniqueSorted(list []string, target string) []string {
	for _, s := range list {
		if s == target {
			return list
		}
	}
	out := append(append([]string(nil), list...), target)
	sort.Strings(out)
	return out
}

func (s *AgentServer) handleExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/exec/")
	name = strings.TrimSpace(name)

	s.mu.RLock()
	pool, ok := s.pools[name]
	if ok {
		pool.acquire()
	}
	s.mu.RUnlock()
	if !ok {
		http.Error(w, fmt.Sprintf("adapter %q not registered on agent", name), http.StatusNotFound)
		return
	}
	defer pool.release()

	body, err := io.ReadAll(io.LimitReader(r.Body, protocol.MaxFrameBytes+64))
	if err != nil {
		http.Error(w, "read request body failed", http.StatusBadRequest)
		return
	}

	var req protocol.ConformanceRequest
	if err := protocol.ReadRequestFrame(bytes.NewReader(body), &req); err != nil {
		http.Error(w, fmt.Sprintf("invalid framed ConformanceRequest: %v", err), http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	if msStr := r.Header.Get("X-Crucible-Timeout-Ms"); msStr != "" {
		if ms, err := strconv.Atoi(msStr); err == nil && ms > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Duration(ms)*time.Millisecond)
			defer cancel()
		}
	}

	res, err := pool.Execute(ctx, &req)
	if err != nil {
		w.Header().Set("X-Crucible-Timed-Out", "true")
		w.Header().Set("X-Crucible-Error", err.Error())
		http.Error(w, err.Error(), http.StatusGatewayTimeout)
		return
	}

	w.Header().Set("X-Crucible-Duration-Us", strconv.FormatInt(res.Duration.Microseconds(), 10))
	if res.NewCovEdges > 0 {
		w.Header().Set("X-Crucible-New-Cov-Edges", strconv.Itoa(res.NewCovEdges))
	}
	if res.Stderr != "" {
		trimmed := res.Stderr
		if len(trimmed) > 2048 {
			trimmed = trimmed[len(trimmed)-2048:]
		}
		w.Header().Set("X-Crucible-Stderr-B64", base64.StdEncoding.EncodeToString([]byte(trimmed)))
	}
	if res.Crashed || res.TimedOut || res.Response == nil {
		if res.Crashed {
			w.Header().Set("X-Crucible-Crashed", "true")
		}
		if res.TimedOut {
			w.Header().Set("X-Crucible-Timed-Out", "true")
		}
		if res.ExitCode != 0 {
			w.Header().Set("X-Crucible-Exit-Code", strconv.Itoa(res.ExitCode))
		}
		if res.Signal != "" {
			w.Header().Set("X-Crucible-Signal", res.Signal)
		}
		if res.TransportE != "" {
			w.Header().Set("X-Crucible-Error", res.TransportE)
		}
		status := http.StatusInternalServerError
		if res.TimedOut {
			status = http.StatusGatewayTimeout
		}
		http.Error(w, res.TransportE, status)
		return
	}

	var out bytes.Buffer
	if err := protocol.WriteResponseFrame(&out, res.Response); err != nil {
		http.Error(w, fmt.Sprintf("marshal response frame: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out.Bytes())
}

func (s *AgentServer) handleExecBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/exec-batch/"))

	s.mu.RLock()
	pool, ok := s.pools[name]
	if ok {
		pool.acquire()
	}
	s.mu.RUnlock()
	if !ok {
		http.Error(w, fmt.Sprintf("adapter %q not registered on agent", name), http.StatusNotFound)
		return
	}
	defer pool.release()

	body, err := io.ReadAll(io.LimitReader(r.Body, protocol.MaxFrameBytes*2))
	if err != nil {
		http.Error(w, "read batch request body failed", http.StatusBadRequest)
		return
	}

	var reqs []*protocol.ConformanceRequest
	if err := json.Unmarshal(body, &reqs); err != nil {
		http.Error(w, fmt.Sprintf("invalid JSON batch ConformanceRequest: %v", err), http.StatusBadRequest)
		return
	}
	if len(reqs) == 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("[]"))
		return
	}

	var perReqTimeout time.Duration
	if msStr := r.Header.Get("X-Crucible-Timeout-Ms"); msStr != "" {
		if ms, err := strconv.Atoi(msStr); err == nil && ms > 0 {
			perReqTimeout = time.Duration(ms) * time.Millisecond
		}
	}

	results, err := pool.ExecuteBatch(r.Context(), reqs, perReqTimeout)
	if err != nil {
		w.Header().Set("X-Crucible-Timed-Out", "true")
		w.Header().Set("X-Crucible-Error", err.Error())
		http.Error(w, err.Error(), http.StatusGatewayTimeout)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(results)
}

func (s *AgentServer) Close() {
	s.mu.Lock()
	pools := make([]*adapterPool, 0, len(s.pools))
	for _, p := range s.pools {
		pools = append(pools, p)
	}
	s.pools = make(map[string]*adapterPool)
	s.mu.Unlock()
	for _, p := range pools {
		p.DrainAndClose()
	}
}

func main() {
	cfgPath := flag.String("config", "/config/runtimes.local.toml", "path to runtimes TOML manifest")
	listen := flag.String("listen", ":9001", "HTTP listen address")
	cohort := flag.String("cohort", "", "optional cohort filter (native, jvm-dotnet, scripting)")
	poolSize := flag.Int("pool-size", 0, "subprocess worker pool size per runtime (0 = CRUCIBLE_POOL_SIZE env or config default)")
	flag.Parse()

	effectivePoolSize := *poolSize
	if effectivePoolSize <= 0 {
		effectivePoolSize = defaultPoolSizeOverride()
	}

	agent, err := NewAgentServerFromFileWithPoolSize(*cfgPath, *cohort, effectivePoolSize)
	if err != nil {
		log.Fatalf("crucible-agent: init: %v", err)
	}
	defer agent.Close()

	agent.mu.RLock()
	activeCnt := len(agent.pools)
	skippedCopy := append([]string(nil), agent.skipped...)
	agent.mu.RUnlock()

	log.Printf("crucible-agent listening on %s (cohort=%q, pool_size_override=%d, active=%d, skipped=%v)",
		*listen, *cohort, effectivePoolSize, activeCnt, skippedCopy)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           agent.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("crucible-agent: serve: %v", err)
	}
}
