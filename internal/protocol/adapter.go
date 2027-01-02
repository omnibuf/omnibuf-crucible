package protocol

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// ExecResult captures the complete outcome of executing one ConformanceRequest on an adapter.
type ExecResult struct {
	Runtime    string               `json:"runtime"`
	Cohort     string               `json:"cohort,omitempty"`
	Response   *ConformanceResponse `json:"response,omitempty"`
	Duration   time.Duration        `json:"duration_ns"`
	Crashed    bool                 `json:"crashed,omitempty"`
	TimedOut   bool                 `json:"timed_out,omitempty"`
	ExitCode   int                  `json:"exit_code,omitempty"`
	Signal     string               `json:"signal,omitempty"`
	Stderr      string `json:"stderr,omitempty"`
	TransportE  string `json:"transport_error,omitempty"`
	NewCovEdges int    `json:"new_cov_edges,omitempty"`
}

// AdapterStats summarizes live health and execution counters for an adapter.
type AdapterStats struct {
	Name        string    `json:"name"`
	Cohort      string    `json:"cohort"`
	Transport   string    `json:"transport"`
	Healthy     bool      `json:"healthy"`
	BuildSHA    string    `json:"build_sha,omitempty"`
	ExecCount   uint64    `json:"exec_count"`
	CrashCount  uint64    `json:"crash_count"`
	TimeoutCnt  uint64    `json:"timeout_count"`
	RespawnCnt  uint64    `json:"respawn_count"`
	AvgLatencyU int64     `json:"avg_latency_us"`
	LastError   string    `json:"last_error,omitempty"`
	LastExecAt  time.Time `json:"last_exec_at,omitempty"`
}

// Adapter is the common interface implemented by LocalAdapter and RemoteAdapter.
type Adapter interface {
	Name() string
	Cohort() string
	Tiers() []TestTier
	SupportsTier(TestTier) bool
	Execute(ctx context.Context, req *ConformanceRequest) (*ExecResult, error)
	Stats() AdapterStats
	Close() error
}

// BatchAdapter is an optional extension implemented by adapters that can
// execute multiple ConformanceRequests in a single round-trip.
type BatchAdapter interface {
	Adapter
	ExecuteBatch(ctx context.Context, reqs []*ConformanceRequest) ([]*ExecResult, error)
}

// LocalAdapterConfig configures a persistent local subprocess adapter.
type LocalAdapterConfig struct {
	Name      string
	Cohort    string
	Command   string
	Args      []string
	Workdir   string
	Env       []string
	Tiers     []TestTier
	Timeout   time.Duration
	MemoryMB  int
	MaxStderr int
}

// LocalAdapter manages a single persistent conformance adapter subprocess over
// length-prefixed stdin/stdout pipes with crash detection, timeout enforcement,
// stderr capture, and automatic respawn.
type LocalAdapter struct {
	cfg LocalAdapterConfig

	mu          sync.Mutex
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	stdinBuf    *bufio.Writer
	stdout      io.ReadCloser
	stdoutBuf   *bufio.Reader
	stderrRing  *ringBuffer
	waitDone    chan error
	running     bool
	closed      bool
	tierSet     map[TestTier]bool
	execCount   uint64
	crashCount  uint64
	timeoutCnt  uint64
	respawnCnt  uint64
	totalDurUs  int64
	lastErr     string
	lastExecAt  time.Time
	consecutive int
}

// NewLocalAdapter creates a lazy-starting persistent subprocess adapter.
func NewLocalAdapter(cfg LocalAdapterConfig) *LocalAdapter {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.MaxStderr <= 0 {
		cfg.MaxStderr = 16 * 1024
	}
	if len(cfg.Tiers) == 0 {
		cfg.Tiers = []TestTier{TestTierBlind, TestTierAnnotatedStruct, TestTierProtobufTypes, TestTierPlugin}
	}
	tset := make(map[TestTier]bool, len(cfg.Tiers))
	for _, t := range cfg.Tiers {
		tset[t] = true
	}
	return &LocalAdapter{
		cfg:     cfg,
		tierSet: tset,
	}
}

func (a *LocalAdapter) Name() string      { return a.cfg.Name }
func (a *LocalAdapter) Cohort() string    { return a.cfg.Cohort }
func (a *LocalAdapter) Tiers() []TestTier { return append([]TestTier(nil), a.cfg.Tiers...) }
func (a *LocalAdapter) SupportsTier(t TestTier) bool {
	return a.tierSet[t]
}

// Execute sends req over the persistent stdin/stdout channel and returns the ExecResult.
// If the child process crashes or times out, Execute reports the failure cleanly and
// resets the worker so the next call automatically respawns it.
func (a *LocalAdapter) Execute(ctx context.Context, req *ConformanceRequest) (*ExecResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		return nil, errors.New("adapter closed")
	}

	start := time.Now()
	a.execCount++
	a.lastExecAt = start

	if !a.running {
		if err := a.spawnLocked(); err != nil {
			a.lastErr = err.Error()
			return &ExecResult{
				Runtime:    a.cfg.Name,
				Cohort:     a.cfg.Cohort,
				Duration:   time.Since(start),
				Crashed:    true,
				TransportE: err.Error(),
			}, nil
		}
	}

	a.stderrRing.Reset()

	timeout := a.cfg.Timeout
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < timeout {
			timeout = rem
		}
	}
	if timeout <= 0 {
		timeout = 10 * time.Millisecond
	}

	type ioOutcome struct {
		resp *ConformanceResponse
		err  error
	}
	done := make(chan ioOutcome, 1)

	go func() {
		if err := WriteRequestFrame(a.stdinBuf, req); err != nil {
			done <- ioOutcome{err: fmt.Errorf("write request frame: %w", err)}
			return
		}
		if err := a.stdinBuf.Flush(); err != nil {
			done <- ioOutcome{err: fmt.Errorf("flush request frame: %w", err)}
			return
		}
		var resp ConformanceResponse
		if err := ReadResponseFrame(a.stdoutBuf, &resp); err != nil {
			done <- ioOutcome{err: fmt.Errorf("read response frame: %w", err)}
			return
		}
		done <- ioOutcome{resp: &resp}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case out := <-done:
		dur := time.Since(start)
		a.totalDurUs += dur.Microseconds()
		if out.err != nil {
			exitCode, sig := a.teardownLocked(false)
			a.crashCount++
			a.consecutive++
			stderrText := a.stderrRing.String()
			a.lastErr = out.err.Error()
			return &ExecResult{
				Runtime:    a.cfg.Name,
				Cohort:     a.cfg.Cohort,
				Duration:   dur,
				Crashed:    true,
				ExitCode:   exitCode,
				Signal:     sig,
				Stderr:     stderrText,
				TransportE: out.err.Error(),
			}, nil
		}
		a.consecutive = 0
		return &ExecResult{
			Runtime:  a.cfg.Name,
			Cohort:   a.cfg.Cohort,
			Response: out.resp,
			Duration: dur,
			Stderr:   a.stderrRing.String(),
		}, nil

	case <-timer.C:
		dur := time.Since(start)
		exitCode, sig := a.teardownLocked(true)
		<-done
		a.timeoutCnt++
		a.consecutive++
		a.lastErr = fmt.Sprintf("request timed out after %s", timeout)
		return &ExecResult{
			Runtime:    a.cfg.Name,
			Cohort:     a.cfg.Cohort,
			Duration:   dur,
			TimedOut:   true,
			ExitCode:   exitCode,
			Signal:     sig,
			Stderr:     a.stderrRing.String(),
			TransportE: a.lastErr,
		}, nil

	case <-ctx.Done():
		dur := time.Since(start)
		exitCode, sig := a.teardownLocked(true)
		<-done
		return &ExecResult{
			Runtime:    a.cfg.Name,
			Cohort:     a.cfg.Cohort,
			Duration:   dur,
			TimedOut:   true,
			ExitCode:   exitCode,
			Signal:     sig,
			Stderr:     a.stderrRing.String(),
			TransportE: ctx.Err().Error(),
		}, ctx.Err()
	}
}

func (a *LocalAdapter) spawnLocked() error {
	if a.execCount > 1 {
		a.respawnCnt++
	}
	cmd := exec.Command(a.cfg.Command, a.cfg.Args...)
	if a.cfg.Workdir != "" {
		cmd.Dir = a.cfg.Workdir
	}
	if len(a.cfg.Env) > 0 {
		cmd.Env = append(os.Environ(), a.cfg.Env...)
	}
	// Run child in its own process group so timeouts kill all descendants cleanly.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return fmt.Errorf("stdout pipe: %w", err)
	}
	rb := newRingBuffer(a.cfg.MaxStderr)
	cmd.Stderr = rb

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return fmt.Errorf("start %s: %w", a.cfg.Command, err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	a.cmd = cmd
	a.stdin = stdin
	a.stdinBuf = bufio.NewWriterSize(stdin, 64*1024)
	a.stdout = stdout
	a.stdoutBuf = bufio.NewReaderSize(stdout, 64*1024)
	a.stderrRing = rb
	a.waitDone = waitDone
	a.running = true
	return nil
}

func (a *LocalAdapter) teardownLocked(forceKill bool) (int, string) {
	if !a.running {
		return 0, ""
	}
	a.running = false
	if a.stdin != nil {
		_ = a.stdin.Close()
	}
	if forceKill && a.cmd != nil && a.cmd.Process != nil {
		_ = syscall.Kill(-a.cmd.Process.Pid, syscall.SIGKILL)
	}

	var waitErr error
	select {
	case waitErr = <-a.waitDone:
	case <-time.After(300 * time.Millisecond):
		if a.cmd != nil && a.cmd.Process != nil {
			_ = syscall.Kill(-a.cmd.Process.Pid, syscall.SIGKILL)
		}
		select {
		case waitErr = <-a.waitDone:
		case <-time.After(500 * time.Millisecond):
		}
	}

	if a.stdout != nil {
		_ = a.stdout.Close()
	}

	exitCode, sig := extractExitInfo(waitErr)
	a.cmd = nil
	a.stdin = nil
	a.stdinBuf = nil
	a.stdout = nil
	a.stdoutBuf = nil
	return exitCode, sig
}

func extractExitInfo(err error) (int, string) {
	if err == nil {
		return 0, ""
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return -1, ""
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
		if ws.Signaled() {
			return 128 + int(ws.Signal()), ws.Signal().String()
		}
		return ws.ExitStatus(), ""
	}
	return ee.ExitCode(), ""
}

// Stats returns a thread-safe snapshot of adapter metrics.
func (a *LocalAdapter) Stats() AdapterStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	avg := int64(0)
	if a.execCount > 0 {
		avg = a.totalDurUs / int64(a.execCount)
	}
	return AdapterStats{
		Name:        a.cfg.Name,
		Cohort:      a.cfg.Cohort,
		Transport:   "local",
		Healthy:     !a.closed && a.consecutive < 5,
		ExecCount:   a.execCount,
		CrashCount:  a.crashCount,
		TimeoutCnt:  a.timeoutCnt,
		RespawnCnt:  a.respawnCnt,
		AvgLatencyU: avg,
		LastError:   a.lastErr,
		LastExecAt:  a.lastExecAt,
	}
}

// Close terminates the persistent subprocess cleanly.
func (a *LocalAdapter) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	a.teardownLocked(false)
	return nil
}

type ringBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func newRingBuffer(maxBytes int) *ringBuffer {
	return &ringBuffer{max: maxBytes}
}

func (r *ringBuffer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(p) >= r.max {
		r.buf.Reset()
		r.buf.Write(p[len(p)-r.max:])
		return len(p), nil
	}
	if r.buf.Len()+len(p) > r.max {
		excess := r.buf.Len() + len(p) - r.max
		r.buf.Next(excess)
	}
	r.buf.Write(p)
	return len(p), nil
}

func (r *ringBuffer) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf.Reset()
}

func (r *ringBuffer) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}
