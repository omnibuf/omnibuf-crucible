package config

import (
	"path/filepath"
	"testing"
)

func TestLoadAllManifests(t *testing.T) {
	files := []struct {
		name     string
		minCount int
	}{
		{"runtimes.docker.toml", 21},
		{"runtimes.container-local.toml", 21},
		{"runtimes.local.toml", 18},
	}

	for _, tc := range files {
		path := filepath.Join("..", "..", "config", tc.name)
		cfg, err := LoadFile(path)
		if err != nil {
			t.Fatalf("LoadFile(%s): %v", tc.name, err)
		}
		if len(cfg.Runtimes) < tc.minCount {
			t.Fatalf("%s: expected >= %d runtimes, got %d", tc.name, tc.minCount, len(cfg.Runtimes))
		}
		seen := make(map[string]bool)
		for _, r := range cfg.Runtimes {
			if r.Name == "" {
				t.Fatalf("%s: runtime missing name", tc.name)
			}
			if seen[r.Name] {
				t.Fatalf("%s: duplicate runtime name %q", tc.name, r.Name)
			}
			seen[r.Name] = true
		}
	}
}
