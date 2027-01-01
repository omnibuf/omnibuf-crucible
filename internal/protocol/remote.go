package protocol

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RemoteAdapterConfig configures an HTTP-framed adapter client talking to crucible-agent.
type RemoteAdapterConfig struct {
	Name     string
	Cohort   string
	Endpoint string // e.g. http://adapters-native:9001/exec/go
	Tiers    []TestTier
	Timeout  time.Duration
}

// RemoteAdapter talks to a crucible-agent daemon over HTTP POST with exact
// 4-byte little-endian OmniBuf frames in the request and response bodies.
type RemoteAdapter struct {
	cfg     RemoteAdapterConfig
	client  *http.Client
	tierSet map[TestTier]bool

	mu          sync.Mutex
	execCount   uint64
	crashCount  uint64
	timeoutCnt  uint64
	totalDurUs  int64
	lastErr     string
	lastExecAt  time.Time
	consecutive int
}

// NewRemoteAdapter constructs a RemoteAdapter bound to a crucible-agent /exec/<name> URL.
func NewRemoteAdapter(cfg RemoteAdapterConfig) *RemoteAdapter {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if len(cfg.Tiers) == 0 {
		cfg.Tiers = []TestTier{TestTierBlind, TestTierAnnotatedStruct, TestTierProtobufTypes, TestTierPlugin}
	}
	tset := make(map[TestTier]bool, len(cfg.Tiers))
	for _, t := range cfg.Tiers {
		tset[t] = true
	}
	return &RemoteAdapter{
		cfg: cfg,
		client: &http.Client{
			Timeout: cfg.Timeout + time.Second,
			Transport: &http.Transport{
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		tierSet: tset,
	}
}

func (r *RemoteAdapter) Name() string      { return r.cfg.Name }
func (r *RemoteAdapter) Cohort() string    { return r.cfg.Cohort }
func (r *RemoteAdapter) Tiers() []TestTier { return append([]TestTier(nil), r.cfg.Tiers...) }
func (r *RemoteAdapter) SupportsTier(t TestTier) bool {
	return r.tierSet[t]
}

// Execute frames req with a 4-byte LE prefix, posts it to crucible-agent, and parses
// the framed ConformanceResponse plus crash/signal metadata headers.
func (r *RemoteAdapter) Execute(ctx context.Context, req *ConformanceRequest) (*ExecResult, error) {
	start := time.Now()

	var frameBuf bytes.Buffer
	if err := WriteRequestFrame(&frameBuf, req); err != nil {
		return nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, r.cfg.Endpoint, bytes.NewReader(frameBuf.Bytes()))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/octet-stream")
	httpReq.Header.Set("X-Crucible-Timeout-Ms", strconv.FormatInt(r.cfg.Timeout.Milliseconds(), 10))

	httpResp, err := r.client.Do(httpReq)
	dur := time.Since(start)

	r.mu.Lock()
	r.execCount++
	r.lastExecAt = start
	r.totalDurUs += dur.Microseconds()
	if err != nil {
		r.consecutive++
		r.lastErr = err.Error()
		// Parent context cancellation (fleet shutdown) or transient container
		// network errors (DNS/dial/connection refused during rolling restarts)
		// are transport errors, NOT crashes of the OmniBuf runtime binary.
		if ctx.Err() != nil {
			r.mu.Unlock()
			return nil, ctx.Err()
		}
		timedOut := reqCtx.Err() == context.DeadlineExceeded
		if timedOut {
			r.timeoutCnt++
			r.mu.Unlock()
			return &ExecResult{
				Runtime:    r.cfg.Name,
				Cohort:     r.cfg.Cohort,
				Duration:   dur,
				TimedOut:   true,
				TransportE: err.Error(),
			}, nil
		}
		r.mu.Unlock()
		return nil, fmt.Errorf("remote agent unreachable (%s): %w", r.cfg.Name, err)
	}
	r.mu.Unlock()
	defer httpResp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, MaxFrameBytes+64))
	if err != nil {
		r.recordErr(err.Error(), false)
		return &ExecResult{
			Runtime:    r.cfg.Name,
			Cohort:     r.cfg.Cohort,
			Duration:   dur,
			Crashed:    true,
			TransportE: fmt.Sprintf("read remote body: %v", err),
		}, nil
	}

	crashed := strings.EqualFold(httpResp.Header.Get("X-Crucible-Crashed"), "true")
	timedOut := strings.EqualFold(httpResp.Header.Get("X-Crucible-Timed-Out"), "true")
	exitCode, _ := strconv.Atoi(httpResp.Header.Get("X-Crucible-Exit-Code"))
	sig := httpResp.Header.Get("X-Crucible-Signal")
	transportErr := httpResp.Header.Get("X-Crucible-Error")
	stderr := ""
	if rawB64 := httpResp.Header.Get("X-Crucible-Stderr-B64"); rawB64 != "" {
		if dec, decErr := base64.StdEncoding.DecodeString(rawB64); decErr == nil {
			stderr = string(dec)
		}
	}

	if httpResp.StatusCode >= 400 || crashed || timedOut {
		if transportErr == "" && httpResp.StatusCode >= 400 {
			transportErr = fmt.Sprintf("agent status %d: %s", httpResp.StatusCode, strings.TrimSpace(string(body)))
		}
		r.recordErr(transportErr, timedOut)
		return &ExecResult{
			Runtime:    r.cfg.Name,
			Cohort:     r.cfg.Cohort,
			Duration:   dur,
			Crashed:    crashed || (!timedOut && httpResp.StatusCode >= 500),
			TimedOut:   timedOut,
			ExitCode:   exitCode,
			Signal:     sig,
			Stderr:     stderr,
			TransportE: transportErr,
		}, nil
	}

	var resp ConformanceResponse
	if err := ReadResponseFrame(bytes.NewReader(body), &resp); err != nil {
		r.recordErr(err.Error(), false)
		return &ExecResult{
			Runtime:    r.cfg.Name,
			Cohort:     r.cfg.Cohort,
			Duration:   dur,
			Crashed:    true,
			Stderr:     stderr,
			TransportE: fmt.Sprintf("decode remote frame: %v", err),
		}, nil
	}

	r.mu.Lock()
	r.consecutive = 0
	r.mu.Unlock()

	return &ExecResult{
		Runtime:  r.cfg.Name,
		Cohort:   r.cfg.Cohort,
		Response: &resp,
		Duration: dur,
		Stderr:   stderr,
	}, nil
}

func (r *RemoteAdapter) recordErr(msg string, timedOut bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.consecutive++
	r.lastErr = msg
	if timedOut {
		r.timeoutCnt++
	} else {
		r.crashCount++
	}
}

// HealthCheck probes the remote agent's /health endpoint derived from Endpoint.
func (r *RemoteAdapter) HealthCheck(ctx context.Context) error {
	base := r.cfg.Endpoint
	if idx := strings.Index(base, "/exec/"); idx > 0 {
		base = base[:idx]
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/health", nil)
	if err != nil {
		return err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health status %d", resp.StatusCode)
	}
	return nil
}

// Stats returns live metrics for this remote adapter.
func (r *RemoteAdapter) Stats() AdapterStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	avg := int64(0)
	if r.execCount > 0 {
		avg = r.totalDurUs / int64(r.execCount)
	}
	return AdapterStats{
		Name:        r.cfg.Name,
		Cohort:      r.cfg.Cohort,
		Transport:   "http",
		Healthy:     r.consecutive < 5,
		ExecCount:   r.execCount,
		CrashCount:  r.crashCount,
		TimeoutCnt:  r.timeoutCnt,
		AvgLatencyU: avg,
		LastError:   r.lastErr,
		LastExecAt:  r.lastExecAt,
	}
}

// Close releases idle HTTP connections.
func (r *RemoteAdapter) Close() error {
	r.client.CloseIdleConnections()
	return nil
}
