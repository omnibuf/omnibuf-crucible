// Command crucible-promote promotes a minimized finding from
// <state>/findings/<fingerprint>/ into a target conformance_corpus.json file
// so every OmniBuf implementation inherits the regression test in CI.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/omnibuf/omnibuf-crucible/internal/corpus"
	"github.com/omnibuf/omnibuf-crucible/internal/triage"
)

func main() {
	stateDir := flag.String("state", "./state", "path to Crucible state directory")
	fingerprint := flag.String("fingerprint", "", "finding fingerprint to promote")
	corpusPath := flag.String("corpus", "", "path to target conformance_corpus.json")
	kind := flag.String("kind", "invalid", "target section: 'invalid' or 'valid'")
	name := flag.String("name", "", "optional custom vector name")
	category := flag.String("category", "", "optional custom category")
	dryRun := flag.Bool("dry-run", false, "print the entry without modifying conformance_corpus.json")
	flag.Parse()

	if *fingerprint == "" {
		log.Fatal("crucible-promote: --fingerprint is required")
	}

	bundle, err := triage.LoadFinding(*stateDir, *fingerprint)
	if err != nil {
		log.Fatalf("crucible-promote: load finding %s: %v", *fingerprint, err)
	}
	m := bundle.Manifest

	vecName := *name
	if vecName == "" {
		vecName = fmt.Sprintf("crucible_%s_%s", strings.ToLower(string(m.Kind)), m.Fingerprint[:8])
	}
	cat := *category
	if cat == "" {
		cat = "CrucibleRegression_" + m.Category
	}
	schema := schemaShortName(m.MessageType)

	if *dryRun || *corpusPath == "" {
		if strings.EqualFold(*kind, "valid") {
			entry := corpus.ConformanceVector{
				Name:        vecName,
				Category:    cat,
				SpecSection: "Crucible regression",
				Description: fmt.Sprintf("Promoted from Crucible finding %s (%s): %s", m.Fingerprint, m.Kind, m.Detail),
				Schema:      schema,
				WireHex:     m.InputHex,
				WireByteLen: m.MinimizedBytes,
			}
			raw, _ := json.MarshalIndent(entry, "", "  ")
			fmt.Println(string(raw))
		} else {
			entry := corpus.InvalidWireCase{
				Name:        vecName,
				Category:    cat,
				SpecSection: "Crucible regression",
				Description: fmt.Sprintf("Promoted from Crucible finding %s (%s): %s", m.Fingerprint, m.Kind, m.Detail),
				Schema:      schema,
				WireHex:     m.InputHex,
			}
			raw, _ := json.MarshalIndent(entry, "", "  ")
			fmt.Println(string(raw))
		}
		return
	}

	rawCorpus, err := os.ReadFile(filepath.Clean(*corpusPath))
	if err != nil {
		log.Fatalf("crucible-promote: read corpus %s: %v", *corpusPath, err)
	}
	var doc corpus.File
	dec := json.NewDecoder(bytes.NewReader(rawCorpus))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		log.Fatalf("crucible-promote: parse corpus %s: %v", *corpusPath, err)
	}

	if strings.EqualFold(*kind, "valid") {
		for _, existing := range doc.ValidVectors {
			if existing.Name == vecName {
				log.Fatalf("crucible-promote: valid vector %q already exists in %s", vecName, *corpusPath)
			}
		}
		doc.ValidVectors = append(doc.ValidVectors, corpus.ConformanceVector{
			Name:        vecName,
			Category:    cat,
			SpecSection: "Crucible regression",
			Description: fmt.Sprintf("Promoted from Crucible finding %s (%s): %s", m.Fingerprint, m.Kind, m.Detail),
			Schema:      schema,
			WireHex:     m.InputHex,
			WireByteLen: m.MinimizedBytes,
		})
	} else {
		for _, existing := range doc.InvalidCases {
			if existing.Name == vecName {
				log.Fatalf("crucible-promote: invalid case %q already exists in %s", vecName, *corpusPath)
			}
		}
		doc.InvalidCases = append(doc.InvalidCases, corpus.InvalidWireCase{
			Name:        vecName,
			Category:    cat,
			SpecSection: "Crucible regression",
			Description: fmt.Sprintf("Promoted from Crucible finding %s (%s): %s", m.Fingerprint, m.Kind, m.Detail),
			Schema:      schema,
			WireHex:     m.InputHex,
		})
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		log.Fatalf("crucible-promote: marshal corpus: %v", err)
	}
	out = append(out, '\n')
	if err := os.WriteFile(filepath.Clean(*corpusPath), out, 0o644); err != nil {
		log.Fatalf("crucible-promote: write corpus: %v", err)
	}
	fmt.Printf("Promoted finding %s as %s (%s) into %s\n", m.Fingerprint, vecName, *kind, *corpusPath)
}

func schemaShortName(messageType string) string {
	switch {
	case strings.HasSuffix(messageType, ".PeerUpdate"):
		return "PeerUpdate"
	case strings.HasSuffix(messageType, ".TreeNode"):
		return "TreeNode"
	case strings.HasSuffix(messageType, ".NestedCluster"):
		return "NestedCluster"
	case strings.HasSuffix(messageType, ".TestEditions2023"):
		return "TestEditions2023"
	case strings.HasSuffix(messageType, ".TestEditions2024"):
		return "TestEditions2024"
	case strings.HasSuffix(messageType, ".TestEditions2026"):
		return "TestEditions2026"
	default:
		return "TestAllTypes"
	}
}
