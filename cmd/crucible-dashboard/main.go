// Command crucible-dashboard serves the lightweight live web UI and JSON API
// on :8787 reading /state/status.json and /state/findings/.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/status"
	"github.com/omnibuf/omnibuf-crucible/internal/triage"
)

//go:embed index.html
var indexHTML []byte

func main() {
	listen := flag.String("listen", ":8787", "HTTP listen address")
	stateDir := flag.String("state", "/state", "path to Crucible state directory")
	flag.Parse()

	mux := newHandler(*stateDir)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	log.Printf("crucible-dashboard listening on %s (state=%s)", *listen, *stateDir)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("crucible-dashboard: serve: %v", err)
	}
}

func newHandler(stateDir string) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		var st status.FleetStatus
		if err := status.ReadJSON(filepath.Join(stateDir, "status.json"), &st); err != nil {
			// Return a clean warming-up payload before the first cycle completes.
			var r0 status.Ring0Status
			var r0Ptr *status.Ring0Status
			if err0 := status.ReadJSON(filepath.Join(stateDir, "ring0-status.json"), &r0); err0 == nil {
				r0Ptr = &r0
			}
			findings, _ := triage.ListFindings(stateDir)
			resolved, _ := triage.ListResolved(stateDir)
			writeJSON(w, http.StatusOK, status.FleetStatus{
				UpdatedAt:        time.Now().UTC(),
				Mode:             "initializing",
				OpenFindings:     len(findings),
				ResolvedFindings: len(resolved),
				Ring0:            r0Ptr,
			})
			return
		}
		writeJSON(w, http.StatusOK, st)
	})

	mux.HandleFunc("/api/findings", func(w http.ResponseWriter, r *http.Request) {
		list, err := triage.ListFindings(stateDir)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":    len(list),
			"findings": list,
		})
	})

	mux.HandleFunc("/api/findings/", func(w http.ResponseWriter, r *http.Request) {
		fp := strings.TrimPrefix(r.URL.Path, "/api/findings/")
		fp = strings.TrimSpace(fp)
		if fp == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing fingerprint"})
			return
		}
		bundle, err := triage.LoadFinding(stateDir, fp)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, bundle)
	})

	mux.HandleFunc("/api/ring2", func(w http.ResponseWriter, r *http.Request) {
		raw, err := os.ReadFile(filepath.Join(stateDir, "ring2-status.json"))
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]string{"status": "pending"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexHTML)
	})

	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
