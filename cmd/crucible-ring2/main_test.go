package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/schemafuzz"
)

func TestRunCycleWritesLatestReport(t *testing.T) {
	stateDir := t.TempDir()
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)

	report, err := runCycle(context.Background(), config{
		stateDir: stateDir,
		count:    3,
		seed:     123,
		timeout:  15 * time.Second,
		once:     true,
	}, logger)
	if err != nil {
		t.Fatalf("runCycle failed: %v", err)
	}
	if report.SchemasGenerated != 3 {
		t.Fatalf("expected 3 schemas generated, got %d", report.SchemasGenerated)
	}

	reportPath := filepath.Join(stateDir, "ring2-reports", "schemafuzz-latest.json")
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("expected report at %s: %v", reportPath, err)
	}
	var decoded schemafuzz.SchemaFuzzReport
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("invalid JSON in report: %v", err)
	}
	if decoded.SchemasGenerated != 3 || decoded.SeedBase != 123 {
		t.Fatalf("unexpected decoded report: %+v", decoded)
	}
}
