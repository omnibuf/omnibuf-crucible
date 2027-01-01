// Package config parses Crucible TOML runtime manifests (config/runtimes.*.toml)
// without external dependencies and constructs local or remote protocol.Adapter instances.
package config

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
)

// FleetConfig represents the complete parsed runtimes TOML manifest.
type FleetConfig struct {
	CorpusPath string          `json:"corpus_path"`
	StateDir   string          `json:"state_dir"`
	Runtimes   []RuntimeConfig `json:"runtimes"`
}

// RuntimeConfig defines a single OmniBuf conformance adapter target.
type RuntimeConfig struct {
	Name      string   `json:"name"`
	Cohort    string   `json:"cohort"`
	Transport string   `json:"transport"` // "local" or "http"
	Command   string   `json:"command,omitempty"`
	Args      []string `json:"args,omitempty"`
	Workdir   string   `json:"workdir,omitempty"`
	Endpoint  string   `json:"endpoint,omitempty"`
	Tiers     []string `json:"tiers,omitempty"`
	TimeoutMS int      `json:"timeout_ms,omitempty"`
	MemoryMB  int      `json:"memory_mb,omitempty"`
	PoolSize  int      `json:"pool_size,omitempty"`
	Optional  bool     `json:"optional,omitempty"`
	Enabled   bool     `json:"enabled"`
	Env       []string `json:"env,omitempty"`
}

// LoadFile parses a Crucible TOML manifest from disk.
func LoadFile(path string) (*FleetConfig, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("open config %s: %w", path, err)
	}
	defer f.Close()

	cfg := &FleetConfig{}
	section := ""
	var cur *RuntimeConfig

	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(stripComment(scanner.Text()))
		if line == "" {
			continue
		}
		if line == "[fleet]" {
			section = "fleet"
			cur = nil
			continue
		}
		if line == "[[runtime]]" {
			section = "runtime"
			cfg.Runtimes = append(cfg.Runtimes, RuntimeConfig{
				Enabled:   true,
				Transport: "local",
				TimeoutMS: 2000,
				PoolSize:  1,
			})
			cur = &cfg.Runtimes[len(cfg.Runtimes)-1]
			continue
		}
		if strings.HasPrefix(line, "[") {
			return nil, fmt.Errorf("%s:%d: unsupported TOML section %q", path, lineNo, line)
		}

		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("%s:%d: expected key = value", path, lineNo)
		}
		key := strings.TrimSpace(line[:eq])
		rawVal := strings.TrimSpace(line[eq+1:])

		switch section {
		case "fleet":
			s, err := parseTOMLString(rawVal)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %s: %w", path, lineNo, key, err)
			}
			switch key {
			case "corpus_path":
				cfg.CorpusPath = os.ExpandEnv(s)
			case "state_dir":
				cfg.StateDir = os.ExpandEnv(s)
			}
		case "runtime":
			if cur == nil {
				return nil, fmt.Errorf("%s:%d: key outside [[runtime]]", path, lineNo)
			}
			if err := applyRuntimeField(cur, key, rawVal); err != nil {
				return nil, fmt.Errorf("%s:%d: %s: %w", path, lineNo, key, err)
			}
		default:
			return nil, fmt.Errorf("%s:%d: key %q outside section", path, lineNo, key)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	return cfg, nil
}

func applyRuntimeField(r *RuntimeConfig, key, rawVal string) error {
	switch key {
	case "name":
		s, err := parseTOMLString(rawVal)
		if err != nil {
			return err
		}
		r.Name = s
	case "cohort":
		s, err := parseTOMLString(rawVal)
		if err != nil {
			return err
		}
		r.Cohort = s
	case "transport":
		s, err := parseTOMLString(rawVal)
		if err != nil {
			return err
		}
		r.Transport = strings.ToLower(s)
	case "command":
		s, err := parseTOMLString(rawVal)
		if err != nil {
			return err
		}
		r.Command = os.ExpandEnv(s)
	case "workdir":
		s, err := parseTOMLString(rawVal)
		if err != nil {
			return err
		}
		r.Workdir = os.ExpandEnv(s)
	case "endpoint":
		s, err := parseTOMLString(rawVal)
		if err != nil {
			return err
		}
		r.Endpoint = os.ExpandEnv(s)
	case "args":
		arr, err := parseTOMLStringArray(rawVal)
		if err != nil {
			return err
		}
		for i := range arr {
			arr[i] = os.ExpandEnv(arr[i])
		}
		r.Args = arr
	case "tiers":
		arr, err := parseTOMLStringArray(rawVal)
		if err != nil {
			return err
		}
		r.Tiers = arr
	case "env":
		arr, err := parseTOMLStringArray(rawVal)
		if err != nil {
			return err
		}
		for i := range arr {
			arr[i] = os.ExpandEnv(arr[i])
		}
		r.Env = arr
	case "timeout_ms":
		n, err := strconv.Atoi(rawVal)
		if err != nil {
			return err
		}
		r.TimeoutMS = n
	case "memory_mb":
		n, err := strconv.Atoi(rawVal)
		if err != nil {
			return err
		}
		r.MemoryMB = n
	case "pool_size":
		n, err := strconv.Atoi(rawVal)
		if err != nil {
			return err
		}
		r.PoolSize = n
	case "optional":
		b, err := strconv.ParseBool(rawVal)
		if err != nil {
			return err
		}
		r.Optional = b
	case "enabled":
		b, err := strconv.ParseBool(rawVal)
		if err != nil {
			return err
		}
		r.Enabled = b
	default:
		return fmt.Errorf("unknown runtime field %q", key)
	}
	return nil
}

// BuildAdapters instantiates enabled adapters from cfg.
// If cohortFilter is non-empty, only runtimes matching that cohort are returned.
// Optional local adapters whose command/script is missing on disk are skipped and returned in skipped.
func BuildAdapters(cfg *FleetConfig, cohortFilter string) (adapters []protocol.Adapter, skipped []string, err error) {
	for _, rc := range cfg.Runtimes {
		if !rc.Enabled {
			continue
		}
		if cohortFilter != "" && !strings.EqualFold(rc.Cohort, cohortFilter) {
			continue
		}
		tiers, err := protocol.ParseTierList(rc.Tiers)
		if err != nil {
			return nil, nil, fmt.Errorf("runtime %s tiers: %w", rc.Name, err)
		}
		timeout := time.Duration(rc.TimeoutMS) * time.Millisecond
		if timeout <= 0 {
			timeout = 2 * time.Second
		}

		switch rc.Transport {
		case "http", "remote":
			if rc.Endpoint == "" {
				return nil, nil, fmt.Errorf("runtime %s missing endpoint", rc.Name)
			}
			adapters = append(adapters, protocol.NewRemoteAdapter(protocol.RemoteAdapterConfig{
				Name:     rc.Name,
				Cohort:   rc.Cohort,
				Endpoint: rc.Endpoint,
				Tiers:    tiers,
				Timeout:  timeout,
			}))
		case "local", "":
			if !localCommandAvailable(rc.Command, rc.Args) {
				if rc.Optional {
					skipped = append(skipped, rc.Name)
					continue
				}
				return nil, nil, fmt.Errorf("runtime %s command not available: %s %v", rc.Name, rc.Command, rc.Args)
			}
			adapters = append(adapters, protocol.NewLocalAdapter(protocol.LocalAdapterConfig{
				Name:     rc.Name,
				Cohort:   rc.Cohort,
				Command:  rc.Command,
				Args:     rc.Args,
				Workdir:  rc.Workdir,
				Env:      rc.Env,
				Tiers:    tiers,
				Timeout:  timeout,
				MemoryMB: rc.MemoryMB,
			}))
		default:
			return nil, nil, fmt.Errorf("runtime %s unknown transport %q", rc.Name, rc.Transport)
		}
	}
	return adapters, skipped, nil
}

func localCommandAvailable(cmd string, args []string) bool {
	if cmd == "" {
		return false
	}
	if strings.ContainsRune(cmd, os.PathSeparator) {
		info, err := os.Stat(cmd)
		if err != nil || info.IsDir() {
			return false
		}
	} else {
		if _, err := exec.LookPath(cmd); err != nil {
			return false
		}
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") {
			if _, err := os.Stat(arg); err != nil {
				return false
			}
		}
	}
	return true
}

func stripComment(line string) string {
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if c == '#' && !inQuote {
			return line[:i]
		}
	}
	return line
}

func parseTOMLString(raw string) (string, error) {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		return strconv.Unquote(raw)
	}
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return raw[1 : len(raw)-1], nil
	}
	return "", fmt.Errorf("expected quoted string, got %q", raw)
}

func parseTOMLStringArray(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '[' || raw[len(raw)-1] != ']' {
		return nil, fmt.Errorf("expected array [...], got %q", raw)
	}
	inner := strings.TrimSpace(raw[1 : len(raw)-1])
	if inner == "" {
		return nil, nil
	}
	var out []string
	var cur strings.Builder
	inQuote := false
	quoteChar := byte(0)
	escaped := false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuote && quoteChar == '"' {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if !inQuote && (c == '"' || c == '\'') {
			inQuote = true
			quoteChar = c
			cur.WriteByte(c)
			continue
		}
		if inQuote && c == quoteChar {
			inQuote = false
			cur.WriteByte(c)
			continue
		}
		if !inQuote && c == ',' {
			tok := strings.TrimSpace(cur.String())
			if tok != "" {
				s, err := parseTOMLString(tok)
				if err != nil {
					return nil, err
				}
				out = append(out, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if tok := strings.TrimSpace(cur.String()); tok != "" {
		s, err := parseTOMLString(tok)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}
