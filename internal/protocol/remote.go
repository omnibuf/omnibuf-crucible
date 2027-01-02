package protocol

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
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
				MaxIdleConns:        128,
				MaxIdleConnsPerHost: 64,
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
	newCovEdges, _ := strconv.Atoi(httpResp.Header.Get("X-Crucible-New-Cov-Edges"))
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
		Runtime:     r.cfg.Name,
		Cohort:      r.cfg.Cohort,
		Response:    &resp,
		Duration:    dur,
		Stderr:      stderr,
		NewCovEdges: newCovEdges,
	}, nil
}

// ExecuteBatch sends a slice of ConformanceRequests in a single HTTP POST to
// /exec-batch/<runtime> and returns the corresponding ExecResults. If the remote
// agent does not support /exec-batch/ (404), it falls back to sequential Execute.
func (r *RemoteAdapter) ExecuteBatch(ctx context.Context, reqs []*ConformanceRequest) ([]*ExecResult, error) {
	if len(reqs) == 0 {
		return nil, nil
	}

	batchEndpoint := r.batchEndpoint()
	if batchEndpoint == "" {
		return r.executeBatchFallback(ctx, reqs)
	}

	payload, err := json.Marshal(reqs)
	if err != nil {
		return nil, fmt.Errorf("marshal batch requests: %w", err)
	}

	batchTimeout := r.cfg.Timeout*time.Duration(len(reqs)) + 2*time.Second
	if batchTimeout > 60*time.Second {
		batchTimeout = 60 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, batchTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, batchEndpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-Crucible-Timeout-Ms", strconv.FormatInt(r.cfg.Timeout.Milliseconds(), 10))

	// Use a client without the single-request Timeout cap so batchTimeout governs.
	batchClient := &http.Client{
		Transport: r.client.Transport,
	}

	start := time.Now()
	httpResp, err := batchClient.Do(httpReq)
	dur := time.Since(start)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		r.recordErr(err.Error(), reqCtx.Err() == context.DeadlineExceeded)
		return nil, fmt.Errorf("remote agent batch unreachable (%s): %w", r.cfg.Name, err)
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, httpResp.Body)
		return r.executeBatchFallback(ctx, reqs)
	}

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, MaxFrameBytes*4))
	if err != nil {
		r.recordErr(err.Error(), false)
		return nil, fmt.Errorf("read remote batch body (%s): %w", r.cfg.Name, err)
	}

	if httpResp.StatusCode >= 400 {
		msg := fmt.Sprintf("agent batch status %d: %s", httpResp.StatusCode, strings.TrimSpace(string(body)))
		r.recordErr(msg, httpResp.StatusCode == http.StatusGatewayTimeout)
		return nil, fmt.Errorf("%s", msg)
	}

	var results []*ExecResult
	if err := json.Unmarshal(body, &results); err != nil {
		r.recordErr(err.Error(), false)
		return nil, fmt.Errorf("decode remote batch response (%s): %w", r.cfg.Name, err)
	}

	var crashes, timeouts uint64
	for _, res := range results {
		if res == nil {
			continue
		}
		if res.Runtime == "" {
			res.Runtime = r.cfg.Name
		}
		if res.Cohort == "" {
			res.Cohort = r.cfg.Cohort
		}
		if res.TimedOut {
			timeouts++
		} else if res.Crashed {
			crashes++
		}
	}

	r.mu.Lock()
	r.execCount += uint64(len(results))
	r.crashCount += crashes
	r.timeoutCnt += timeouts
	r.totalDurUs += dur.Microseconds()
	r.lastExecAt = start
	r.consecutive = 0
	r.mu.Unlock()

	return results, nil
}

func (r *RemoteAdapter) batchEndpoint() string {
	idx := strings.Index(r.cfg.Endpoint, "/exec/")
	if idx < 0 {
		return ""
	}
	return r.cfg.Endpoint[:idx] + "/exec-batch/" + r.cfg.Endpoint[idx+len("/exec/"):]
}

func (r *RemoteAdapter) executeBatchFallback(ctx context.Context, reqs []*ConformanceRequest) ([]*ExecResult, error) {
	results := make([]*ExecResult, 0, len(reqs))
	for _, req := range reqs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		res, err := r.Execute(ctx, req)
		if err != nil {
			return nil, err
		}
		results = append(results, res)
	}
	return results, nil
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
