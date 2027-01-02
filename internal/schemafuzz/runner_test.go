package schemafuzz

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRunMinimalEnvironmentWithoutProtoc(t *testing.T) {
	report := Run(context.Background(), RunConfig{
		Count:      4,
		SeedBase:   100,
		ProtocPath: "/nonexistent/protoc-binary",
		Timeout:    5 * time.Second,
	})
	if report.SchemasGenerated != 4 {
		t.Fatalf("expected 4 schemas generated, got %d", report.SchemasGenerated)
	}
	if report.SchemasCompiled != 0 {
		t.Fatalf("expected 0 schemas compiled with nonexistent protoc, got %d", report.SchemasCompiled)
	}
	if len(report.Failures) != 4 {
		t.Fatalf("expected 4 protoc failures with nonexistent explicit ProtocPath, got %d", len(report.Failures))
	}
}

func TestRunLiveSchemaFuzz(t *testing.T) {
	report := Run(context.Background(), RunConfig{
		Count:    5,
		SeedBase: 42,
		Timeout:  15 * time.Second,
	})
	if report.SchemasGenerated != 5 {
		t.Fatalf("expected 5 schemas generated, got %d", report.SchemasGenerated)
	}
	if len(report.Failures) > 0 {
		for _, f := range report.Failures {
			t.Errorf("unexpected failure (seed=%d stage=%s plugin=%s edition=%s): %s",
				f.Seed, f.Stage, f.Plugin, f.Edition, f.Error)
		}
	}
}

func TestWriteReportAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ring2-reports", "schemafuzz-latest.json")
	in := SchemaFuzzReport{
		Timestamp:        time.Now().UTC().Truncate(time.Second),
		SeedBase:         7,
		SchemasGenerated: 3,
		SchemasCompiled:  3,
		PluginsFound:     []string{"omnibuf-go"},
		DurationMs:       123,
	}
	if err := WriteReport(path, in); err != nil {
		t.Fatalf("WriteReport failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	var out SchemaFuzzReport
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if out.SchemasGenerated != 3 || out.SchemasCompiled != 3 || out.SeedBase != 7 {
		t.Fatalf("round-trip report mismatch: %+v", out)
	}
}
