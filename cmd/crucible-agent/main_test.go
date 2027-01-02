package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/config"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
)

// TestHelperAdapterProcess runs as a real subprocess adapter speaking the exact
// 4-byte LE OmniBuf framing protocol when CRUCIBLE_TEST_HELPER=1 is set.
func TestHelperAdapterProcess(t *testing.T) {
	if os.Getenv("CRUCIBLE_TEST_HELPER") != "1" {
		return
	}
	ver := os.Getenv("CRUCIBLE_TEST_HELPER_VERSION")
	payload := `{"helper":"ok"}`
	if ver != "" {
		payload = fmt.Sprintf(`{"helper":"ok","version":%q}`, ver)
	}
	for {
		var req protocol.ConformanceRequest
		err := protocol.ReadRequestFrame(os.Stdin, &req)
		if errors.Is(err, io.EOF) {
			os.Exit(0)
		}
		if err != nil {
			os.Exit(2)
		}
		resp := &protocol.ConformanceResponse{
			OmniBufPayload: req.OmniBufPayload,
			JSONPayload:    payload,
		}
		if err := protocol.WriteResponseFrame(os.Stdout, resp); err != nil {
			os.Exit(3)
		}
	}
}

func TestAgentServerAndRemoteAdapterEndToEnd(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cfg := &config.FleetConfig{
		Runtimes: []config.RuntimeConfig{
			{
				Name:      "helper",
				Cohort:    "native",
				Transport: "local",
				Command:   exe,
				Args:      []string{"-test.run=^TestHelperAdapterProcess$"},
				Env:       []string{"CRUCIBLE_TEST_HELPER=1"},
				Tiers:     []string{"blind", "struct"},
				TimeoutMS: 2000,
				PoolSize:  1,
				Enabled:   true,
			},
		},
	}

	agent, err := NewAgentServer(cfg, "native")
	if err != nil {
		t.Fatalf("NewAgentServer: %v", err)
	}
	defer agent.Close()

	ts := httptest.NewServer(agent.Handler())
	defer ts.Close()

	// Verify /health and /adapters endpoints
	hResp, err := http.Get(ts.URL + "/health")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("/health failed: err=%v resp=%v", err, hResp)
	}
	_ = hResp.Body.Close()

	aResp, err := http.Get(ts.URL + "/adapters")
	if err != nil || aResp.StatusCode != http.StatusOK {
		t.Fatalf("/adapters failed: err=%v", err)
	}
	var adaptersDoc struct {
		Cohort   string                  `json:"cohort"`
		Adapters []protocol.AdapterStats `json:"adapters"`
	}
	_ = json.NewDecoder(aResp.Body).Decode(&adaptersDoc)
	_ = aResp.Body.Close()
	if len(adaptersDoc.Adapters) != 1 || adaptersDoc.Adapters[0].Name != "helper" {
		t.Fatalf("unexpected /adapters payload: %+v", adaptersDoc)
	}

	// Execute real framed OmniBuf RPC through RemoteAdapter -> crucible-agent -> subprocess!
	remote := protocol.NewRemoteAdapter(protocol.RemoteAdapterConfig{
		Name:     "helper",
		Cohort:   "native",
		Endpoint: ts.URL + "/exec/helper",
		Tiers:    []protocol.TestTier{protocol.TestTierBlind, protocol.TestTierAnnotatedStruct},
		Timeout:  2 * time.Second,
	})
	defer remote.Close()

	res, err := remote.Execute(context.Background(), &protocol.ConformanceRequest{
		TestName:              "loopback/e2e",
		MessageType:           "TestAllTypes",
		Tier:                  uint32(protocol.TestTierBlind),
		RequestedOutputFormat: uint32(protocol.WireFormatJSON),
		OmniBufPayload:        []byte{0x21, 0x05},
	})
	if err != nil {
		t.Fatalf("remote.Execute: %v", err)
	}
	if res.Crashed || res.TimedOut || res.Response == nil || res.Response.JSONPayload != `{"helper":"ok"}` {
		t.Fatalf("unexpected loopback response: %+v", res)
	}
}

func writeMockAdapterScript(t *testing.T, scriptPath, testExe, version string) {
	t.Helper()
	tmpPath := scriptPath + ".tmp"
	content := fmt.Sprintf("#!/bin/sh\nexport CRUCIBLE_TEST_HELPER=1\nexport CRUCIBLE_TEST_HELPER_VERSION=%q\nexec %q -test.run='^TestHelperAdapterProcess$'\n", version, testExe)
	if err := os.WriteFile(tmpPath, []byte(content), 0o755); err != nil {
		t.Fatalf("write mock script: %v", err)
	}
	if err := os.Rename(tmpPath, scriptPath); err != nil {
		t.Fatalf("rename mock script: %v", err)
	}
}

func TestAgentHotReloadZeroDowntime(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	tmpDir := t.TempDir()
	shaDir := filepath.Join(tmpDir, "sha")
	if err := os.MkdirAll(shaDir, 0o755); err != nil {
		t.Fatalf("mkdir shaDir: %v", err)
	}

	mockScript := filepath.Join(tmpDir, "mock-adapter.sh")
	lazyScript := filepath.Join(tmpDir, "lazy-adapter.sh")
	writeMockAdapterScript(t, mockScript, exe, "v1")
	if err := os.WriteFile(filepath.Join(shaDir, "mock"), []byte("111111111111\n"), 0o644); err != nil {
		t.Fatalf("write sha v1: %v", err)
	}

	cfgPath := filepath.Join(tmpDir, "runtimes.toml")
	tomlCfg := fmt.Sprintf(`
[[runtime]]
name = "mock"
cohort = "native"
transport = "local"
command = %q
tiers = ["blind", "struct"]
timeout_ms = 5000
pool_size = 2
optional = true

[[runtime]]
name = "lazy"
cohort = "native"
transport = "local"
command = %q
tiers = ["blind"]
timeout_ms = 5000
pool_size = 1
optional = true
`, mockScript, lazyScript)
	if err := os.WriteFile(cfgPath, []byte(tomlCfg), 0o644); err != nil {
		t.Fatalf("write toml config: %v", err)
	}

	agent, err := NewAgentServerFromFile(cfgPath, "native")
	if err != nil {
		t.Fatalf("NewAgentServerFromFile: %v", err)
	}
	agent.shaDir = shaDir
	defer agent.Close()

	ts := httptest.NewServer(agent.Handler())
	defer ts.Close()

	// Verify /health and /adapters expose initial SHA and skipped adapter.
	hResp, err := http.Get(ts.URL + "/health")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health: err=%v resp=%v", err, hResp)
	}
	var healthDoc struct {
		ActiveAdapters int               `json:"active_adapters"`
		Skipped        int               `json:"skipped"`
		SHAs           map[string]string `json:"shas"`
	}
	_ = json.NewDecoder(hResp.Body).Decode(&healthDoc)
	_ = hResp.Body.Close()
	if healthDoc.ActiveAdapters != 1 || healthDoc.Skipped != 1 || healthDoc.SHAs["mock"] != "111111111111" {
		t.Fatalf("unexpected /health payload: %+v", healthDoc)
	}

	remoteMock := protocol.NewRemoteAdapter(protocol.RemoteAdapterConfig{
		Name:     "mock",
		Cohort:   "native",
		Endpoint: ts.URL + "/exec/mock",
		Tiers:    []protocol.TestTier{protocol.TestTierBlind, protocol.TestTierAnnotatedStruct},
		Timeout:  5 * time.Second,
	})
	defer remoteMock.Close()

	req := &protocol.ConformanceRequest{
		TestName:              "hotreload/check",
		MessageType:           "TestAllTypes",
		Tier:                  uint32(protocol.TestTierBlind),
		RequestedOutputFormat: uint32(protocol.WireFormatJSON),
		OmniBufPayload:        []byte{0x21, 0x05},
	}

	res1, err := remoteMock.Execute(context.Background(), req)
	if err != nil || res1.Crashed || res1.TimedOut || res1.Response == nil {
		t.Fatalf("v1 execute failed: err=%v res=%+v", err, res1)
	}
	if res1.Response.JSONPayload != `{"helper":"ok","version":"v1"}` {
		t.Fatalf("expected v1 response, got %q", res1.Response.JSONPayload)
	}

	// Drive continuous concurrent traffic while overwriting the script and calling POST /reload/mock.
	stopLoad := make(chan struct{})
	var loadWG sync.WaitGroup
	var loadErrs atomic.Int64
	var loadOK atomic.Int64
	for range 3 {
		loadWG.Add(1)
		go func() {
			defer loadWG.Done()
			for {
				select {
				case <-stopLoad:
					return
				default:
					r, execErr := remoteMock.Execute(context.Background(), req)
					if execErr != nil || r == nil || r.Crashed || r.TimedOut || r.Response == nil {
						loadErrs.Add(1)
						continue
					}
					if r.Response.JSONPayload != `{"helper":"ok","version":"v1"}` && r.Response.JSONPayload != `{"helper":"ok","version":"v2"}` {
						loadErrs.Add(1)
						continue
					}
					loadOK.Add(1)
				}
			}
		}()
	}

	// Let load workers spin up a few requests before reloading.
	time.Sleep(50 * time.Millisecond)

	// Atomically overwrite binary/script to v2 and update SHA file.
	writeMockAdapterScript(t, mockScript, exe, "v2")
	if err := os.WriteFile(filepath.Join(shaDir, "mock"), []byte("222222222222\n"), 0o644); err != nil {
		t.Fatalf("write sha v2: %v", err)
	}

	reloadResp, err := http.Post(ts.URL+"/reload/mock", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /reload/mock: %v", err)
	}
	var rr ReloadResponse
	_ = json.NewDecoder(reloadResp.Body).Decode(&rr)
	_ = reloadResp.Body.Close()
	if reloadResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /reload/mock status=%d", reloadResp.StatusCode)
	}
	if !slices.Equal(rr.Reloaded, []string{"mock"}) || !slices.Equal(rr.Active, []string{"mock"}) || !slices.Equal(rr.Skipped, []string{"lazy"}) {
		t.Fatalf("unexpected reload response: %+v", rr)
	}

	time.Sleep(50 * time.Millisecond)
	close(stopLoad)
	loadWG.Wait()

	if loadErrs.Load() != 0 {
		t.Fatalf("expected 0 errors during hot-reload, got %d (ok=%d)", loadErrs.Load(), loadOK.Load())
	}
	if loadOK.Load() == 0 {
		t.Fatalf("expected concurrent traffic to complete requests during hot-reload")
	}

	// Verify subsequent requests strictly serve v2.
	for range 4 {
		res2, err := remoteMock.Execute(context.Background(), req)
		if err != nil || res2.Crashed || res2.TimedOut || res2.Response == nil {
			t.Fatalf("v2 execute failed: err=%v res=%+v", err, res2)
		}
		if res2.Response.JSONPayload != `{"helper":"ok","version":"v2"}` {
			t.Fatalf("expected v2 response after reload, got %q", res2.Response.JSONPayload)
		}
	}

	// Verify /adapters reports updated build_sha.
	aResp, err := http.Get(ts.URL + "/adapters")
	if err != nil || aResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /adapters: err=%v resp=%v", err, aResp)
	}
	var adaptersDoc struct {
		Adapters []protocol.AdapterStats `json:"adapters"`
		SHAs     map[string]string       `json:"shas"`
	}
	_ = json.NewDecoder(aResp.Body).Decode(&adaptersDoc)
	_ = aResp.Body.Close()
	if len(adaptersDoc.Adapters) != 1 || adaptersDoc.Adapters[0].BuildSHA != "222222222222" || adaptersDoc.SHAs["mock"] != "222222222222" {
		t.Fatalf("expected updated SHA in /adapters, got %+v", adaptersDoc)
	}

	// Now materialize the previously skipped "lazy" adapter and reload it.
	writeMockAdapterScript(t, lazyScript, exe, "lazy-v1")
	lazyReloadResp, err := http.Post(ts.URL+"/reload/lazy", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /reload/lazy: %v", err)
	}
	var lazyRR ReloadResponse
	_ = json.NewDecoder(lazyReloadResp.Body).Decode(&lazyRR)
	_ = lazyReloadResp.Body.Close()
	if lazyReloadResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /reload/lazy status=%d", lazyReloadResp.StatusCode)
	}
	if !slices.Equal(lazyRR.Reloaded, []string{"lazy"}) || !slices.Equal(lazyRR.Active, []string{"lazy", "mock"}) || len(lazyRR.Skipped) != 0 {
		t.Fatalf("unexpected lazy reload response: %+v", lazyRR)
	}

	remoteLazy := protocol.NewRemoteAdapter(protocol.RemoteAdapterConfig{
		Name:     "lazy",
		Cohort:   "native",
		Endpoint: ts.URL + "/exec/lazy",
		Tiers:    []protocol.TestTier{protocol.TestTierBlind},
		Timeout:  5 * time.Second,
	})
	defer remoteLazy.Close()

	resLazy, err := remoteLazy.Execute(context.Background(), req)
	if err != nil || resLazy.Crashed || resLazy.TimedOut || resLazy.Response == nil || resLazy.Response.JSONPayload != `{"helper":"ok","version":"lazy-v1"}` {
		t.Fatalf("lazy adapter execute failed: err=%v res=%+v", err, resLazy)
	}

	// Also verify POST /reload (cohort-wide reload) reloads all active adapters cleanly.
	allReloadResp, err := http.Post(ts.URL+"/reload", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /reload: %v", err)
	}
	var allRR ReloadResponse
	_ = json.NewDecoder(allReloadResp.Body).Decode(&allRR)
	_ = allReloadResp.Body.Close()
	if allReloadResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /reload status=%d", allReloadResp.StatusCode)
	}
	if !slices.Equal(allRR.Reloaded, []string{"lazy", "mock"}) || !slices.Equal(allRR.Active, []string{"lazy", "mock"}) || len(allRR.Skipped) != 0 {
		t.Fatalf("unexpected cohort reload response: %+v", allRR)
	}
}

func TestAgentWorkerPoolOverrideAndParallelExec(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cfg := &config.FleetConfig{
		Runtimes: []config.RuntimeConfig{
			{
				Name:      "helper",
				Cohort:    "native",
				Transport: "local",
				Command:   exe,
				Args:      []string{"-test.run=^TestHelperAdapterProcess$"},
				Env:       []string{"CRUCIBLE_TEST_HELPER=1"},
				Tiers:     []string{"blind", "struct"},
				TimeoutMS: 2000,
				PoolSize:  1,
				Enabled:   true,
			},
		},
	}

	// Verify CRUCIBLE_POOL_SIZE env var overrides PoolSize=1.
	t.Setenv("CRUCIBLE_POOL_SIZE", "3")
	agent, err := NewAgentServer(cfg, "native")
	if err != nil {
		t.Fatalf("NewAgentServer: %v", err)
	}
	defer agent.Close()

	agent.mu.RLock()
	poolLen := len(agent.pools["helper"].all)
	agent.mu.RUnlock()
	if poolLen != 3 {
		t.Fatalf("expected pool size 3 from CRUCIBLE_POOL_SIZE, got %d", poolLen)
	}

	ts := httptest.NewServer(agent.Handler())
	defer ts.Close()

	remote := protocol.NewRemoteAdapter(protocol.RemoteAdapterConfig{
		Name:     "helper",
		Cohort:   "native",
		Endpoint: ts.URL + "/exec/helper",
		Tiers:    []protocol.TestTier{protocol.TestTierBlind},
		Timeout:  3 * time.Second,
	})
	defer remote.Close()

	var wg sync.WaitGroup
	var errCnt atomic.Int64
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, execErr := remote.Execute(context.Background(), &protocol.ConformanceRequest{
				TestName:              fmt.Sprintf("pool/parallel/%d", idx),
				MessageType:           "TestAllTypes",
				Tier:                  uint32(protocol.TestTierBlind),
				RequestedOutputFormat: uint32(protocol.WireFormatJSON),
				OmniBufPayload:        []byte{0x21, byte(idx)},
			})
			if execErr != nil || res == nil || res.Crashed || res.TimedOut || res.Response == nil {
				errCnt.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if errCnt.Load() != 0 {
		t.Fatalf("expected 0 errors across parallel pool requests, got %d", errCnt.Load())
	}

	// Verify POST /reload/helper preserves pool size override (3 workers).
	reloadResp, err := http.Post(ts.URL+"/reload/helper", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /reload/helper: %v", err)
	}
	_ = reloadResp.Body.Close()
	if reloadResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /reload/helper status=%d", reloadResp.StatusCode)
	}

	agent.mu.RLock()
	reloadedPoolLen := len(agent.pools["helper"].all)
	agent.mu.RUnlock()
	if reloadedPoolLen != 3 {
		t.Fatalf("expected pool size 3 after reload, got %d", reloadedPoolLen)
	}
}

func TestAgentExecBatchEndToEnd(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cfg := &config.FleetConfig{
		Runtimes: []config.RuntimeConfig{
			{
				Name:      "helper",
				Cohort:    "native",
				Transport: "local",
				Command:   exe,
				Args:      []string{"-test.run=^TestHelperAdapterProcess$"},
				Env:       []string{"CRUCIBLE_TEST_HELPER=1"},
				Tiers:     []string{"blind", "struct"},
				TimeoutMS: 2000,
				PoolSize:  1,
				Enabled:   true,
			},
		},
	}

	agent, err := NewAgentServerWithPoolSize(cfg, "native", 3)
	if err != nil {
		t.Fatalf("NewAgentServerWithPoolSize: %v", err)
	}
	defer agent.Close()

	ts := httptest.NewServer(agent.Handler())
	defer ts.Close()

	remote := protocol.NewRemoteAdapter(protocol.RemoteAdapterConfig{
		Name:     "helper",
		Cohort:   "native",
		Endpoint: ts.URL + "/exec/helper",
		Tiers:    []protocol.TestTier{protocol.TestTierBlind},
		Timeout:  3 * time.Second,
	})
	defer remote.Close()

	// Empty batch should succeed cleanly.
	emptyRes, err := remote.ExecuteBatch(context.Background(), nil)
	if err != nil || len(emptyRes) != 0 {
		t.Fatalf("empty ExecuteBatch: err=%v len=%d", err, len(emptyRes))
	}

	// Single batch of 32 requests.
	const batchN = 32
	reqs := make([]*protocol.ConformanceRequest, batchN)
	for i := range batchN {
		reqs[i] = &protocol.ConformanceRequest{
			TestName:              fmt.Sprintf("batch/%d", i),
			MessageType:           "TestAllTypes",
			Tier:                  uint32(protocol.TestTierBlind),
			RequestedOutputFormat: uint32(protocol.WireFormatJSON),
			OmniBufPayload:        []byte{0x21, byte(i)},
		}
	}

	results, err := remote.ExecuteBatch(context.Background(), reqs)
	if err != nil {
		t.Fatalf("remote.ExecuteBatch: %v", err)
	}
	if len(results) != batchN {
		t.Fatalf("expected %d results, got %d", batchN, len(results))
	}
	for i, res := range results {
		if res == nil || res.Crashed || res.TimedOut || res.Response == nil {
			t.Fatalf("batch item %d failed: %+v", i, res)
		}
		if res.Response.JSONPayload != `{"helper":"ok"}` {
			t.Fatalf("batch item %d unexpected JSONPayload: %q", i, res.Response.JSONPayload)
		}
		if len(res.Response.OmniBufPayload) != 2 || res.Response.OmniBufPayload[1] != byte(i) {
			t.Fatalf("batch item %d payload mismatch: %x", i, res.Response.OmniBufPayload)
		}
	}
	if st := remote.Stats(); st.ExecCount != batchN {
		t.Fatalf("expected ExecCount=%d, got %d", batchN, st.ExecCount)
	}

	// Concurrent ExecuteBatch calls across 4 goroutines hitting the 3-worker pool.
	var wg sync.WaitGroup
	var errCnt atomic.Int64
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, bErr := remote.ExecuteBatch(context.Background(), reqs[:8])
			if bErr != nil || len(res) != 8 {
				errCnt.Add(1)
			}
		}()
	}
	wg.Wait()
	if errCnt.Load() != 0 {
		t.Fatalf("expected 0 errors across concurrent ExecuteBatch calls, got %d", errCnt.Load())
	}

	// Verify 404 fallback when remote server only supports /exec/<name>.
	legacyMux := http.NewServeMux()
	legacyMux.HandleFunc("/exec/", agent.handleExec)
	legacyTS := httptest.NewServer(legacyMux)
	defer legacyTS.Close()

	legacyRemote := protocol.NewRemoteAdapter(protocol.RemoteAdapterConfig{
		Name:     "helper",
		Cohort:   "native",
		Endpoint: legacyTS.URL + "/exec/helper",
		Tiers:    []protocol.TestTier{protocol.TestTierBlind},
		Timeout:  3 * time.Second,
	})
	defer legacyRemote.Close()

	fbRes, err := legacyRemote.ExecuteBatch(context.Background(), reqs[:4])
	if err != nil || len(fbRes) != 4 {
		t.Fatalf("expected fallback to succeed with 4 results, got err=%v len=%d", err, len(fbRes))
	}
}
