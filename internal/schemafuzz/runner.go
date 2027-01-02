package schemafuzz

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// RunConfig configures a schema fuzzing and codegen differential test run.
type RunConfig struct {
	Count      int
	SeedBase   uint64
	ReposDir   string
	ProtocPath string
	GoPath     string
	Timeout    time.Duration
	Options    Options
}

// SchemaFailure records a single failure during schema compilation, plugin codegen, or Go round-trip testing.
type SchemaFailure struct {
	Seed    uint64 `json:"seed"`
	Stage   string `json:"stage"`
	Plugin  string `json:"plugin,omitempty"`
	Edition string `json:"edition,omitempty"`
	Error   string `json:"error"`
	Proto   string `json:"proto,omitempty"`
}

// SchemaFuzzReport is the structured result of a schema fuzzing run.
type SchemaFuzzReport struct {
	Timestamp        time.Time       `json:"timestamp"`
	SeedBase         uint64          `json:"seed_base"`
	SchemasGenerated int             `json:"schemas_generated"`
	SchemasCompiled  int             `json:"schemas_compiled"`
	GoRoundTripsRun  int             `json:"go_roundtrips_run"`
	PluginsFound     []string        `json:"plugins_found"`
	SkippedPlugins   []string        `json:"skipped_plugins,omitempty"`
	Failures         []SchemaFailure `json:"failures,omitempty"`
	DurationMs       int64           `json:"duration_ms"`
}

// DiscoverPlugins searches PATH and common subdirectories of reposDir for
// executable protoc-gen-omnibuf-* plugins. It returns a map of plugin short
// name (e.g. "omnibuf-go") to executable path.
func DiscoverPlugins(reposDir string) map[string]string {
	found := make(map[string]string)
	const prefix = "protoc-gen-omnibuf-"

	scanDir := func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			fullPath := filepath.Join(dir, name)
			info, err := os.Stat(fullPath)
			if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
				continue
			}
			shortName := strings.TrimPrefix(name, "protoc-gen-")
			if _, exists := found[shortName]; !exists {
				found[shortName] = fullPath
			}
		}
	}

	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir != "" {
			scanDir(dir)
		}
	}

	if reposDir != "" {
		if entries, err := os.ReadDir(reposDir); err == nil {
			for _, entry := range entries {
				if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "omnibuf-") {
					continue
				}
				repoPath := filepath.Join(reposDir, entry.Name())
				scanDir(repoPath)
				scanDir(filepath.Join(repoPath, "bin"))
				scanDir(filepath.Join(repoPath, "build"))
				scanDir(filepath.Join(repoPath, "target", "release"))
			}
		}
	}

	return found
}

// Run generates random valid .proto schemas, validates and compiles them with
// protoc and any discovered protoc-gen-omnibuf-* plugins, and runs Go
// round-trip / blind-JSON differential tests when the Go toolchain and
// omnibuf-go are available.
func Run(ctx context.Context, cfg RunConfig) SchemaFuzzReport {
	start := time.Now()
	if cfg.Count <= 0 {
		cfg.Count = 10
	}
	if cfg.SeedBase == 0 {
		cfg.SeedBase = uint64(start.UnixNano())
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	opts := cfg.Options
	if opts.NumMessages == 0 && opts.MaxFields == 0 && !opts.IncludeMaps && !opts.IncludeOneof {
		opts = Options{
			NumMessages:  3,
			MaxFields:    10,
			IncludeMaps:  true,
			IncludeOneof: true,
		}
	}

	report := SchemaFuzzReport{
		Timestamp: start.UTC(),
		SeedBase:  cfg.SeedBase,
	}

	protocPath := cfg.ProtocPath
	if protocPath == "" {
		protocPath, _ = exec.LookPath("protoc")
	}
	goPath := cfg.GoPath
	if goPath == "" {
		goPath, _ = exec.LookPath("go")
	}
	protocGenGoPath, _ := exec.LookPath("protoc-gen-go")

	plugins := DiscoverPlugins(cfg.ReposDir)
	pluginNames := make([]string, 0, len(plugins))
	for name := range plugins {
		pluginNames = append(pluginNames, name)
	}
	sort.Strings(pluginNames)
	report.PluginsFound = pluginNames

	skippedSet := make(map[string]bool)
	addSkipped := func(name string) {
		if !skippedSet[name] {
			skippedSet[name] = true
			report.SkippedPlugins = append(report.SkippedPlugins, name)
		}
	}

	if protocPath == "" {
		addSkipped("protoc")
	}
	if len(pluginNames) == 0 {
		addSkipped("protoc-gen-omnibuf-*")
	}

	omnibufGoDir := findOmnibufGoDir(cfg.ReposDir)
	canRunGoRoundTrip := protocPath != "" && goPath != "" && protocGenGoPath != "" && omnibufGoDir != ""
	if protocPath != "" && plugins["omnibuf-go"] != "" && !canRunGoRoundTrip {
		addSkipped("go-roundtrip")
	}

	workRoot, err := os.MkdirTemp("", "crucible-schemafuzz-*")
	if err != nil {
		report.Failures = append(report.Failures, SchemaFailure{
			Stage: "setup",
			Error: fmt.Sprintf("create temp dir: %v", err),
		})
		report.DurationMs = time.Since(start).Milliseconds()
		return report
	}
	defer os.RemoveAll(workRoot)

	for i := range cfg.Count {
		if ctx.Err() != nil {
			break
		}
		seed := cfg.SeedBase + uint64(i)
		protoSrc := ensureGoPackage(GenerateProto(seed, opts), seed)
		report.SchemasGenerated++

		edition := detectEdition(protoSrc)
		if err := validateBasicProtoSyntax(protoSrc); err != nil {
			report.Failures = append(report.Failures, SchemaFailure{
				Seed:    seed,
				Stage:   "syntax",
				Edition: edition,
				Error:   err.Error(),
				Proto:   protoSrc,
			})
			continue
		}

		if protocPath == "" {
			continue
		}

		caseDir := filepath.Join(workRoot, fmt.Sprintf("s%d", seed))
		if err := os.MkdirAll(caseDir, 0o755); err != nil {
			report.Failures = append(report.Failures, SchemaFailure{
				Seed:    seed,
				Stage:   "setup",
				Edition: edition,
				Error:   err.Error(),
			})
			continue
		}

		protoFile := filepath.Join(caseDir, "fuzz.proto")
		if err := os.WriteFile(protoFile, []byte(protoSrc), 0o644); err != nil {
			report.Failures = append(report.Failures, SchemaFailure{
				Seed:    seed,
				Stage:   "setup",
				Edition: edition,
				Error:   err.Error(),
			})
			continue
		}

		fdsFile := filepath.Join(caseDir, "fuzz.fds")
		if out, err := runCmd(ctx, cfg.Timeout, caseDir, protocPath,
			"-I", caseDir,
			"--descriptor_set_out="+fdsFile,
			"--include_imports",
			protoFile,
		); err != nil {
			report.Failures = append(report.Failures, SchemaFailure{
				Seed:    seed,
				Stage:   "protoc",
				Edition: edition,
				Error:   fmt.Sprintf("%v: %s", err, strings.TrimSpace(out)),
				Proto:   protoSrc,
			})
			continue
		}
		report.SchemasCompiled++

		for _, pluginName := range pluginNames {
			pluginPath := plugins[pluginName]
			outDir := filepath.Join(caseDir, "out-"+pluginName)
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				report.Failures = append(report.Failures, SchemaFailure{
					Seed:    seed,
					Stage:   "plugin:" + pluginName,
					Plugin:  pluginName,
					Edition: edition,
					Error:   err.Error(),
				})
				continue
			}

			args := []string{
				"-I", caseDir,
				fmt.Sprintf("--plugin=protoc-gen-%s=%s", pluginName, pluginPath),
				fmt.Sprintf("--%s_out=%s", pluginName, outDir),
			}
			if pluginName == "omnibuf-go" {
				args = append(args, "--omnibuf-go_opt=paths=source_relative")
			}
			args = append(args, protoFile)

			out, err := runCmd(ctx, cfg.Timeout, caseDir, protocPath, args...)
			if err != nil {
				if isKnownUnsupportedCodecError(out) {
					continue
				}
				report.Failures = append(report.Failures, SchemaFailure{
					Seed:    seed,
					Stage:   "plugin:" + pluginName,
					Plugin:  pluginName,
					Edition: edition,
					Error:   fmt.Sprintf("%v: %s", err, strings.TrimSpace(out)),
					Proto:   protoSrc,
				})
				continue
			}

			if pluginName == "omnibuf-go" && canRunGoRoundTrip {
				if err := runGoRoundTripTest(ctx, cfg.Timeout, protocPath, protocGenGoPath, goPath, omnibufGoDir, caseDir, protoFile, outDir, seed); err != nil {
					report.Failures = append(report.Failures, SchemaFailure{
						Seed:    seed,
						Stage:   "go_roundtrip",
						Plugin:  pluginName,
						Edition: edition,
						Error:   err.Error(),
						Proto:   protoSrc,
					})
				} else {
					report.GoRoundTripsRun++
				}
			}
		}
	}

	sort.Strings(report.SkippedPlugins)
	report.DurationMs = time.Since(start).Milliseconds()
	return report
}

// WriteReport atomically writes a SchemaFuzzReport as formatted JSON to path.
func WriteReport(path string, report SchemaFuzzReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func ensureGoPackage(protoSrc string, seed uint64) string {
	if strings.Contains(protoSrc, "option go_package") {
		return protoSrc
	}
	pkgLine := fmt.Sprintf("package omnibuf.fuzz.s%d;\n", seed%100000)
	replacement := fmt.Sprintf("%soption go_package = \"example.com/omnibuf/fuzz/s%d;s%d\";\n", pkgLine, seed%100000, seed%100000)
	if strings.Contains(protoSrc, pkgLine) {
		return strings.Replace(protoSrc, pkgLine, replacement, 1)
	}
	return protoSrc
}

func detectEdition(protoSrc string) string {
	for _, line := range strings.Split(protoSrc, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "syntax = ") {
			return "proto3"
		}
		if strings.HasPrefix(line, "edition = ") {
			trimmed := strings.TrimPrefix(line, "edition = ")
			trimmed = strings.TrimSuffix(trimmed, ";")
			return strings.Trim(trimmed, "\"")
		}
	}
	return "unknown"
}

func validateBasicProtoSyntax(protoSrc string) error {
	if !strings.Contains(protoSrc, "syntax = ") && !strings.Contains(protoSrc, "edition = ") {
		return fmt.Errorf("missing syntax or edition declaration")
	}
	if !strings.Contains(protoSrc, "package ") {
		return fmt.Errorf("missing package declaration")
	}
	if !strings.Contains(protoSrc, "message ") {
		return fmt.Errorf("missing message declaration")
	}
	if strings.Count(protoSrc, "{") != strings.Count(protoSrc, "}") {
		return fmt.Errorf("unbalanced braces in generated proto")
	}
	return nil
}

func isKnownUnsupportedCodecError(output string) bool {
	return strings.Contains(output, "generated codec unsupported field") ||
		strings.Contains(output, "out of uint16 range")
}

func findOmnibufGoDir(reposDir string) string {
	candidates := []string{}
	if reposDir != "" {
		candidates = append(candidates, filepath.Join(reposDir, "omnibuf-go"))
	}
	candidates = append(candidates, "/repos/omnibuf-go")
	for _, dir := range candidates {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
	}
	return ""
}

func runGoRoundTripTest(
	ctx context.Context,
	timeout time.Duration,
	protocPath, protocGenGoPath, goPath, omnibufGoDir, caseDir, protoFile, outDir string,
	seed uint64,
) error {
	if out, err := runCmd(ctx, timeout, caseDir, protocPath,
		"-I", caseDir,
		"--plugin=protoc-gen-go="+protocGenGoPath,
		"--go_out="+outDir,
		"--go_opt=paths=source_relative",
		protoFile,
	); err != nil {
		return fmt.Errorf("protoc-gen-go failed: %v: %s", err, strings.TrimSpace(out))
	}

	pkgName := fmt.Sprintf("s%d", seed%100000)
	goMod := fmt.Sprintf("module example.com/omnibuf/fuzz/%s\n\ngo 1.25.0\n\nrequire github.com/omnibuf/omnibuf-go v0.0.0\n\nreplace github.com/omnibuf/omnibuf-go => %s\n", pkgName, omnibufGoDir)
	if err := os.WriteFile(filepath.Join(outDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		return fmt.Errorf("write go.mod: %w", err)
	}

	testSrc := fmt.Sprintf(`package %s

import (
	"encoding/json"
	"testing"

	"github.com/omnibuf/omnibuf-go"
)

func TestGeneratedRoundTripAndBlindJSON(t *testing.T) {
	msg := &FuzzMsg0{}
	if err := msg.ValidateOmniBufUTF8(); err != nil {
		t.Fatalf("ValidateOmniBufUTF8 failed: %%v", err)
	}
	wireBytes := msg.MarshalOmniBufAppend(nil)
	var decoded FuzzMsg0
	if err := decoded.UnmarshalOmniBuf(wireBytes); err != nil {
		t.Fatalf("UnmarshalOmniBuf failed: %%v", err)
	}
	blind, err := omnibuf.DecodeBlindJSON(wireBytes)
	if err != nil {
		t.Fatalf("DecodeBlindJSON failed: %%v", err)
	}
	if !json.Valid([]byte(blind)) {
		t.Fatalf("DecodeBlindJSON returned invalid JSON: %%q", blind)
	}
}
`, pkgName)

	if err := os.WriteFile(filepath.Join(outDir, "roundtrip_test.go"), []byte(testSrc), 0o644); err != nil {
		return fmt.Errorf("write roundtrip_test.go: %w", err)
	}

	if out, err := runCmd(ctx, timeout, outDir, goPath, "test", "-race", "./..."); err != nil {
		return fmt.Errorf("go test failed: %v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func runCmd(ctx context.Context, timeout time.Duration, dir, name string, args ...string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, name, args...)
	cmd.Dir = dir
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}
