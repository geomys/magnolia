// Command magnolia-prune deletes the files that an MTC CA doesn't need anymore
// from the local directory of its issuer: the certificates that expired, and
// the partial tiles of the logs for which there is a full tile.
//
// It is designed to run as a cronjob, next to a running magnolia-ca, and has a
// number of safety measures to avoid deleting the wrong files. See the
// [prune] package for what is deleted and when.
//
// It reads the magnolia-ca config file (specified with -c, by default
// magnolia-ca.yaml), the keys are documented in the [caconfig.Config] type.
//
// Logs are written to stderr. If -metrics is set, the outcome of the run is
// also written to that file as Prometheus metrics, for the node_exporter
// textfile collector. The exit status is 1 if anything failed.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"geomys.org/magnolia/internal/caconfig"
	"geomys.org/magnolia/internal/prune"
	"github.com/prometheus/client_golang/prometheus"
)

func main() {
	fs := flag.NewFlagSet("magnolia-prune", flag.ExitOnError)
	configFlag := fs.String("c", "magnolia-ca.yaml", "path to the config file")
	metricsFlag := fs.String("metrics", "", "path of a node_exporter textfile collector file")
	fs.Parse(os.Args[1:])

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	c, err := caconfig.Load(*configFlag)
	if err != nil {
		fatalError(logger, "failed to load config file", "err", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger = logger.With("ca", c.Issuer.CAID)
	caVerifier, evidenceVerifier, err := c.Issuer.Verifiers()
	if err != nil {
		fatalError(logger, "failed to load verifier keys", "err", err)
	}
	root, err := os.OpenRoot(c.Issuer.LocalDirectory)
	if err != nil {
		fatalError(logger, "failed to open local directory", "err", err)
	}
	defer root.Close()
	config := &prune.Config{
		Root:             root,
		Logger:           logger,
		IssuanceOrigin:   c.Issuer.IssuanceOrigin(),
		CAVerifier:       caVerifier,
		EvidenceOrigin:   c.Issuer.EvidenceOrigin,
		EvidenceVerifier: evidenceVerifier,
	}

	kinds := []*kind{
		{name: "certificates", prune: prune.Certificates},
		{name: "issuance_partials", prune: prune.IssuancePartials},
		{name: "evidence_partials", prune: prune.EvidencePartials},
	}
	exitCode := 0
	for _, k := range kinds {
		start := time.Now()
		k.Stats, k.err = k.prune(ctx, config)
		k.elapsed = time.Since(start)
		logger := logger.With("kind", k.name, "files", k.Files, "dirs", k.Dirs,
			"bytes", k.Bytes, "elapsed", k.elapsed)
		if k.err != nil {
			logger.Error("failed to prune", "err", k.err)
			exitCode = 1
		} else {
			logger.Info("pruned")
		}
	}

	if *metricsFlag != "" {
		if err := writeMetrics(*metricsFlag, c.Issuer.CAID, kinds); err != nil {
			logger.Error("failed to write metrics", "err", err)
			exitCode = 1
		}
	}
	os.Exit(exitCode)
}

// kind is a kind of file to prune, with the outcome of pruning it in a run.
type kind struct {
	name  string
	prune func(context.Context, *prune.Config) (prune.Stats, error)

	prune.Stats
	elapsed time.Duration
	err     error
}

// writeMetrics writes the outcome of this run for each kind as Prometheus
// gauges, for the node_exporter textfile collector.
func writeMetrics(path, caID string, kinds []*kind) error {
	reg := prometheus.NewRegistry()
	gauge := func(name, help string, value func(*kind) float64) {
		g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: name, Help: help}, []string{"ca", "kind"})
		reg.MustRegister(g)
		for _, k := range kinds {
			g.WithLabelValues(caID, k.name).Set(value(k))
		}
	}
	gauge("magnolia_prune_removed_files", "Files removed in the last run.",
		func(k *kind) float64 { return float64(k.Files) })
	gauge("magnolia_prune_removed_dirs", "Directories removed in the last run.",
		func(k *kind) float64 { return float64(k.Dirs) })
	gauge("magnolia_prune_removed_bytes", "Apparent size of the files removed in the last run.",
		func(k *kind) float64 { return float64(k.Bytes) })
	gauge("magnolia_prune_duration_seconds", "Time spent walking and removing files in the last run.",
		func(k *kind) float64 { return k.elapsed.Seconds() })
	gauge("magnolia_prune_success", "Whether the last run finished without errors.",
		func(k *kind) float64 {
			if k.err != nil {
				return 0
			}
			return 1
		})
	return prometheus.WriteToTextfile(path, reg)
}

func fatalError(logger *slog.Logger, msg string, args ...any) {
	logger.Error(msg, args...)
	os.Exit(1)
}
