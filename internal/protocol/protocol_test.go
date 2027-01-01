package protocol

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFrameAndCodecRoundTrip(t *testing.T) {
	origReq := &ConformanceRequest{
		TestName:               "roundtrip/test",
		MessageType:            "omnibuf.conformance.TestAllTypes",
		Tier:                   uint32(TestTierPlugin),
		RequestedOutputFormat:  uint32(WireFormatOmniBuf),
		OmniBufPayload:         []byte{0x21, 0x01, 0x35, 0x05, 'h', 'i'},
		JSONPayload:            `{"a":1}`,
		SelfDescribing:         true,
		TestOpaqueSplice:       true,
		TestOpaqueSpliceShrink: false,
		SpliceScript:           []byte{0x01, 0x02, 0x03},
		PoisonCheck:            true,
	}

	var buf bytes.Buffer
	if err := WriteRequestFrame(&buf, origReq); err != nil {
		t.Fatalf("WriteRequestFrame: %v", err)
	}

	var gotReq ConformanceRequest
	if err := ReadRequestFrame(&buf, &gotReq); err != nil {
		t.Fatalf("ReadRequestFrame: %v", err)
	}
	if gotReq.TestName != origReq.TestName ||
		gotReq.MessageType != origReq.MessageType ||
		gotReq.Tier != origReq.Tier ||
		gotReq.RequestedOutputFormat != origReq.RequestedOutputFormat ||
		!bytes.Equal(gotReq.OmniBufPayload, origReq.OmniBufPayload) ||
		gotReq.JSONPayload != origReq.JSONPayload ||
		gotReq.SelfDescribing != origReq.SelfDescribing ||
		gotReq.TestOpaqueSplice != origReq.TestOpaqueSplice ||
		!bytes.Equal(gotReq.SpliceScript, origReq.SpliceScript) ||
		gotReq.PoisonCheck != origReq.PoisonCheck {
		t.Fatalf("request mismatch:\ngot:  %+v\nwant: %+v", gotReq, origReq)
	}

	origResp := &ConformanceResponse{
		ParseError:     "bad varint",
		OmniBufPayload: []byte{0xde, 0xad},
		JSONPayload:    `{"field_1":42}`,
	}
	buf.Reset()
	if err := WriteResponseFrame(&buf, origResp); err != nil {
		t.Fatalf("WriteResponseFrame: %v", err)
	}
	var gotResp ConformanceResponse
	if err := ReadResponseFrame(&buf, &gotResp); err != nil {
		t.Fatalf("ReadResponseFrame: %v", err)
	}
	if gotResp.ParseError != origResp.ParseError ||
		!bytes.Equal(gotResp.OmniBufPayload, origResp.OmniBufPayload) ||
		gotResp.JSONPayload != origResp.JSONPayload {
		t.Fatalf("response mismatch:\ngot:  %+v\nwant: %+v", gotResp, origResp)
	}
}

func TestRemoteAdapterHTTPLoopback(t *testing.T) {
	// Stand up an HTTP loopback server matching crucible-agent's /health and /exec/<name> contract.
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/exec/echo", func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req ConformanceRequest
		if err := ReadRequestFrame(bytes.NewReader(raw), &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.TestName == "simulate_crash" {
			w.Header().Set("X-Crucible-Crashed", "true")
			w.Header().Set("X-Crucible-Exit-Code", "139")
			w.Header().Set("X-Crucible-Signal", "segmentation fault")
			w.Header().Set("X-Crucible-Error", "child exited with SIGSEGV")
			w.Header().Set("X-Crucible-Stderr-B64", base64.StdEncoding.EncodeToString([]byte("ASAN: heap-buffer-overflow")))
			http.Error(w, "crash", http.StatusInternalServerError)
			return
		}
		resp := &ConformanceResponse{
			OmniBufPayload: req.OmniBufPayload,
			JSONPayload:    `{"ok":true}`,
		}
		var out bytes.Buffer
		_ = WriteResponseFrame(&out, resp)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out.Bytes())
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	adapter := NewRemoteAdapter(RemoteAdapterConfig{
		Name:     "echo",
		Cohort:   "native",
		Endpoint: ts.URL + "/exec/echo",
		Tiers:    []TestTier{TestTierBlind, TestTierAnnotatedStruct},
		Timeout:  2 * time.Second,
	})
	defer adapter.Close()

	if err := adapter.HealthCheck(context.Background()); err != nil {
		t.Fatalf("HealthCheck failed: %v", err)
	}

	res, err := adapter.Execute(context.Background(), &ConformanceRequest{
		TestName:              "happy_path",
		Tier:                  uint32(TestTierBlind),
		RequestedOutputFormat: uint32(WireFormatJSON),
		OmniBufPayload:        []byte{0x21, 0x05},
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if res.Crashed || res.TimedOut || res.Response == nil || res.Response.JSONPayload != `{"ok":true}` {
		t.Fatalf("unexpected result: %+v", res)
	}

	crashRes, err := adapter.Execute(context.Background(), &ConformanceRequest{
		TestName: "simulate_crash",
		Tier:     uint32(TestTierBlind),
	})
	if err != nil {
		t.Fatalf("Execute crash failed: %v", err)
	}
	if !crashRes.Crashed || crashRes.ExitCode != 139 || crashRes.Signal != "segmentation fault" || crashRes.Stderr != "ASAN: heap-buffer-overflow" {
		t.Fatalf("crash metadata mismatch: %+v", crashRes)
	}
}
