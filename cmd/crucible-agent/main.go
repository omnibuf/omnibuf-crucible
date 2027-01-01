// Command crucible-agent runs inside each Docker adapter cohort container
// (native, jvm-dotnet, scripting) and exposes persistent OmniBuf conformance
// adapters over HTTP with 4-byte LE OmniBuf framing.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/config"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
)

type adapterPool struct {
	name    string
	cohort  string
	tiers   []string
	workers chan *protocol.LocalAdapter
	all     []*protocol.LocalAdapter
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
		name:    rc.Name,
		cohort:  rc.Cohort,
		tiers:   rc.Tiers,
		workers: make(chan *protocol.LocalAdapter, size),
		all:     make([]*protocol.LocalAdapter, 0, size),
	}
	for range size {
		w := protocol.NewLocalAdapter(protocol.LocalAdapterConfig{
			Name:     rc.Name,
			Cohort:   rc.Cohort,
			Command:  rc.Command,
			Args:     rc.Args,
			Workdir:  rc.Workdir,
			Env:      rc.Env,
			Tiers:    tiers,
			Timeout:  timeout,
			MemoryMB: rc.MemoryMB,
		})
		p.all = append(p.all, w)
		p.workers <- w
	}
	return p
}

func (p *adapterPool) Execute(ctx context.Context, req *protocol.ConformanceRequest) (*protocol.ExecResult, error) {
	select {
	case w := <-p.workers:
		defer func() { p.workers <- w }()
		return w.Execute(ctx, req)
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
		st := w.Stats()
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
		_ = w.Close()
	}
}

// AgentServer exposes /health, /adapters, and /exec/<adapter>.
type AgentServer struct {
	cohort  string
	mu      sync.RWMutex
	pools   map[string]*adapterPool
	skipped []string
}

func NewAgentServer(cfg *config.FleetConfig, cohort string) (*AgentServer, error) {
	srv := &AgentServer{
		cohort: cohort,
		pools:  make(map[string]*adapterPool),
	}
	for _, rc := range cfg.Runtimes {
		if !rc.Enabled {
			continue
		}
		if cohort != "" && !strings.EqualFold(rc.Cohort, cohort) {
			continue
		}
		if rc.Transport != "" && rc.Transport != "local" {
			continue
		}
		// Check availability for optional adapters cleanly.
		tiers, err := protocol.ParseTierList(rc.Tiers)
		if err != nil {
			return nil, fmt.Errorf("runtime %s tiers: %w", rc.Name, err)
		}
		if !binaryReady(rc.Command, rc.Args) {
			if rc.Optional {
				srv.skipped = append(srv.skipped, rc.Name)
				continue
			}
			return nil, fmt.Errorf("required runtime %s missing: %s", rc.Name, rc.Command)
		}
		srv.pools[rc.Name] = newAdapterPool(rc, tiers)
	}
	return srv, nil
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

func (s *AgentServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/adapters", s.handleAdapters)
	mux.HandleFunc("/exec/", s.handleExec)
	return mux
}

func (s *AgentServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	active := len(s.pools)
	skipped := len(s.skipped)
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":          "ok",
		"cohort":          s.cohort,
		"active_adapters": active,
		"skipped":         skipped,
	})
}

func (s *AgentServer) handleAdapters(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	stats := make([]protocol.AdapterStats, 0, len(s.pools))
	for _, p := range s.pools {
		stats = append(stats, p.Stats())
	}
	skipped := append([]string(nil), s.skipped...)
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"cohort":   s.cohort,
		"adapters": stats,
		"skipped":  skipped,
	})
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
	s.mu.RUnlock()
	if !ok {
		http.Error(w, fmt.Sprintf("adapter %q not registered on agent", name), http.StatusNotFound)
		return
	}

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

func (s *AgentServer) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.pools {
		p.Close()
	}
}

func main() {
	cfgPath := flag.String("config", "/config/runtimes.local.toml", "path to runtimes TOML manifest")
	listen := flag.String("listen", ":9001", "HTTP listen address")
	cohort := flag.String("cohort", "", "optional cohort filter (native, jvm-dotnet, scripting)")
	flag.Parse()

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		log.Fatalf("crucible-agent: load config: %v", err)
	}
	agent, err := NewAgentServer(cfg, *cohort)
	if err != nil {
		log.Fatalf("crucible-agent: init: %v", err)
	}
	defer agent.Close()

	log.Printf("crucible-agent listening on %s (cohort=%q, active=%d, skipped=%v)",
		*listen, *cohort, len(agent.pools), agent.skipped)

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
