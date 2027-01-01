package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
			JSONPayload:    `{"helper":"ok"}`,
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
