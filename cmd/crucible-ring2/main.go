package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/omnibuf/omnibuf-crucible/internal/schemafuzz"
)

type config struct {
	stateDir string
	reposDir string
	interval time.Duration
	count    int
	seed     uint64
	timeout  time.Duration
	once     bool
}

func runCycle(ctx context.Context, cfg config, logger *log.Logger) (schemafuzz.SchemaFuzzReport, error) {
	report := schemafuzz.Run(ctx, schemafuzz.RunConfig{
		Count:    cfg.count,
		SeedBase: cfg.seed,
		ReposDir: cfg.reposDir,
		Timeout:  cfg.timeout,
	})

	reportPath := filepath.Join(cfg.stateDir, "ring2-reports", "schemafuzz-latest.json")
	if err := schemafuzz.WriteReport(reportPath, report); err != nil {
		logger.Printf("ring2 schemafuzz: failed to write report %s: %v", reportPath, err)
		return report, err
	}

	if len(report.Failures) > 0 {
		logger.Printf("ring2 schemafuzz: FAILED generated=%d compiled=%d go_roundtrips=%d failures=%d duration=%dms report=%s",
			report.SchemasGenerated, report.SchemasCompiled, report.GoRoundTripsRun, len(report.Failures), report.DurationMs, reportPath)
		for _, f := range report.Failures {
			logger.Printf("ring2 schemafuzz failure: seed=%d stage=%s plugin=%s edition=%s err=%s",
				f.Seed, f.Stage, f.Plugin, f.Edition, f.Error)
		}
	} else {
		logger.Printf("ring2 schemafuzz: OK generated=%d compiled=%d go_roundtrips=%d plugins=%v skipped=%v duration=%dms report=%s",
			report.SchemasGenerated, report.SchemasCompiled, report.GoRoundTripsRun, report.PluginsFound, report.SkippedPlugins, report.DurationMs, reportPath)
	}

	return report, nil
}

func main() {
	var cfg config
	flag.StringVar(&cfg.stateDir, "state", "/state", "Crucible state directory")
	flag.StringVar(&cfg.reposDir, "repos", "/repos", "OmniBuf repos directory")
	flag.DurationVar(&cfg.interval, "interval", 6*time.Hour, "Interval between periodic Ring 2 schemafuzz runs")
	flag.IntVar(&cfg.count, "count", 10, "Number of random schemas to generate per cycle")
	flag.Uint64Var(&cfg.seed, "seed", 0, "Base seed (0 = current timestamp)")
	flag.DurationVar(&cfg.timeout, "timeout", 30*time.Second, "Per-command timeout for protoc and go test")
	flag.BoolVar(&cfg.once, "once", false, "Run a single schemafuzz cycle and exit")
	flag.Parse()

	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if _, err := runCycle(ctx, cfg, logger); err != nil && cfg.once {
		os.Exit(1)
	}
	if cfg.once {
		return
	}

	ticker := time.NewTicker(cfg.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Printf("ring2 schemafuzz: shutting down")
			return
		case <-ticker.C:
			_, _ = runCycle(ctx, cfg, logger)
		}
	}
}
