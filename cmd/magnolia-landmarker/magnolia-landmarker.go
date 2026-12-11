// Command magnolia-landmarker allocates the landmarks of the issuance log of
// an MTC CA, and writes them to the landmarks file in the local directory of
// its issuer. The read path serves the file, and builds the landmark-relative
// certificates from it.
//
// A run allocates a landmark at the tree size of the checkpoint of the log,
// unless the log has no entries since the latest landmark. See the [landmark]
// package for the details.
//
// The landmarks file is created with the logs, by magnolia-keygen.
// magnolia-landmarker fails if the file is missing.
//
// It is designed to run once an hour from a timer, next to a running
// magnolia-ca. It should not be run by hand: every run can allocate a
// landmark, and the Chrome Quantum-resistant Root Program Policy, Section
// 2.6.2, limits a CA to 220 landmarks in any 7 days. The read path tells
// clients to come back for a landmark-relative certificate a few minutes
// after the start of an hour.
//
// It reads the magnolia-ca config file (specified with -c, by default
// magnolia-ca.yaml), the keys are documented in the [caconfig.Config] type.
//
// Logs are written to stderr. If -metrics is set, the outcome of the run is
// also written to that file as Prometheus metrics, for the node_exporter
// textfile collector. The exit status is 1 if the run failed.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"geomys.org/magnolia/internal/caconfig"
	"geomys.org/magnolia/internal/landmark"
	"github.com/prometheus/client_golang/prometheus"
)

func main() {
	fs := flag.NewFlagSet("magnolia-landmarker", flag.ExitOnError)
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
	caVerifier, _, err := c.Issuer.Verifiers()
	if err != nil {
		fatalError(logger, "failed to load verifier keys", "err", err)
	}
	exitCode := 0
	landmarks, allocated, err := landmark.Allocate(ctx, &landmark.Config{
		Dir:            c.Issuer.LocalDirectory,
		Logger:         logger,
		IssuanceOrigin: c.Issuer.IssuanceOrigin(),
		CAVerifier:     caVerifier,
	})
	if err != nil {
		logger.Error("failed to allocate landmarks", "err", err)
		landmarks = nil
		exitCode = 1
	}

	if *metricsFlag != "" {
		if err := writeMetrics(*metricsFlag, c.Issuer.CAID, landmarks, allocated); err != nil {
			logger.Error("failed to write metrics", "err", err)
			exitCode = 1
		}
	}
	os.Exit(exitCode)
}

// writeMetrics writes the outcome of this run as Prometheus gauges, for the
// node_exporter textfile collector. landmarks is the sequence that the run
// left in the landmarks file, or nil if the run failed. allocated is whether
// the run allocated the latest landmark.
func writeMetrics(path, caID string, landmarks landmark.Sequence, allocated bool) error {
	reg := prometheus.NewRegistry()
	gauge := func(name, help string, value int64) {
		g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: name, Help: help}, []string{"ca"})
		reg.MustRegister(g)
		g.WithLabelValues(caID).Set(float64(value))
	}
	const successName, successHelp = "magnolia_landmarker_success", "Whether the last run finished without errors."
	if landmarks == nil {
		gauge(successName, successHelp, 0)
		return prometheus.WriteToTextfile(path, reg)
	}
	gauge(successName, successHelp, 1)

	latest := landmarks[0]
	gauge("magnolia_landmarker_latest_landmark", "Number of the latest landmark.", latest.Number)
	gauge("magnolia_landmarker_latest_tree_size", "Tree size of the latest landmark.", latest.TreeSize)
	// The entries of a landmark start at the tree size of the previous
	// landmark. A run that allocates a landmark keeps the previous one in
	// the sequence.
	var entries int64
	if allocated {
		entries = latest.TreeSize - landmarks[1].TreeSize
	}
	gauge("magnolia_landmarker_allocated_entries",
		"Entries of the landmark allocated by the last run, or zero if it allocated none.", entries)
	// The last landmark of a sequence is the newest expired one, or landmark
	// zero, which is never active.
	gauge("magnolia_landmarker_active_landmarks", "Landmarks that have not expired.",
		int64(len(landmarks)-1))
	return prometheus.WriteToTextfile(path, reg)
}

func fatalError(logger *slog.Logger, msg string, args ...any) {
	logger.Error(msg, args...)
	os.Exit(1)
}
