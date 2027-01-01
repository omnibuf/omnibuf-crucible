package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/omnibuf/omnibuf-crucible/internal/oracle"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
	"github.com/omnibuf/omnibuf-crucible/internal/status"
	"github.com/omnibuf/omnibuf-crucible/internal/triage"
)

func TestDashboardEndpoints(t *testing.T) {
	stateDir := t.TempDir()
	if err := status.WriteAtomic(filepath.Join(stateDir, "status.json"), status.FleetStatus{
		Mode:             "daemon",
		ActiveRuntimes:   3,
		OpenFindings:     1,
		ResolvedFindings: 2,
	}); err != nil {
		t.Fatalf("write status: %v", err)
	}
	store, err := triage.NewStore(stateDir, "", nil)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	fp, _, err := store.Save(&oracle.FindingCandidate{
		Kind:         oracle.KindJSONMismatch,
		Category:     "Test",
		TestName:     "case1",
		MessageType:  "TestAllTypes",
		Tier:         protocol.TestTierBlind,
		Input:        []byte{0x21, 0x05},
		Detail:       "mismatch",
		DisagreePair: [2]string{"go", "es"},
	}, []byte{0x21, 0x05})
	if err != nil {
		t.Fatalf("Save: %v", err)
	}

	ts := httptest.NewServer(newHandler(stateDir))
	defer ts.Close()

	// 1. Index HTML
	resp, err := http.Get(ts.URL + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	// 2. /api/status
	resp, err = http.Get(ts.URL + "/api/status")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/status: err=%v", err)
	}
	var st status.FleetStatus
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if st.ActiveRuntimes != 3 || st.OpenFindings != 1 || st.ResolvedFindings != 2 {
		t.Fatalf("unexpected /api/status: %+v", st)
	}

	// 3. /api/findings/<fp>
	resp, err = http.Get(ts.URL + "/api/findings/" + fp)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/findings/%s: err=%v", fp, err)
	}
	var bundle triage.FindingBundle
	_ = json.NewDecoder(resp.Body).Decode(&bundle)
	_ = resp.Body.Close()
	if bundle.Manifest.Fingerprint != fp || !strings.Contains(bundle.ReproSH, fp) {
		t.Fatalf("unexpected bundle: %+v", bundle)
	}
}
