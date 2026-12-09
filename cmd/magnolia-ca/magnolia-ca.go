// Command magnolia-ca runs the ACME write path of an MTC CA.
//
// A YAML config file is required (specified with -c, by default
// magnolia-ca.yaml), the keys are documented in the [caconfig.Config] type.
// The keys and logs must be created first with magnolia-keygen.
//
// Metrics are exposed publicly at /metrics, and logs are written to stderr.
//
// A private HTTP debug server is also started on a random port on localhost. It
// serves the net/http/pprof endpoints.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	_ "net/http/pprof"
	"net/url"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"filippo.io/torchwood"
	"geomys.org/magnolia/internal/ca"
	"geomys.org/magnolia/internal/caconfig"
	"geomys.org/magnolia/internal/cosigners"
	"geomys.org/magnolia/internal/lockstep"
	"geomys.org/magnolia/internal/namelists"
	"geomys.org/magnolia/internal/synchronizer"
	"geomys.org/magnolia/internal/weakkeys"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

func main() {
	fs := flag.NewFlagSet("magnolia-ca", flag.ExitOnError)
	configFlag := fs.String("c", "magnolia-ca.yaml", "path to the config file")
	fs.Parse(os.Args[1:])

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	go func() {
		ln, err := net.Listen("tcp", "localhost:")
		if err != nil {
			logger.Error("failed to start debug server", "err", err)
		} else {
			logger.Info("debug server listening", "addr", ln.Addr())
			err := http.Serve(ln, nil)
			logger.Error("debug server exited", "err", err)
		}
	}()

	c, err := caconfig.Load(*configFlag)
	if err != nil {
		fatalError(logger, "failed to load config file", "err", err)
	}

	mux := http.NewServeMux()

	healthHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	metrics := prometheus.NewRegistry()
	metrics.MustRegister(collectors.NewGoCollector())
	metrics.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metricsHandler := promhttp.HandlerFor(metrics, promhttp.HandlerOpts{
		ErrorLog: slog.NewLogLogger(logger.Handler().WithAttrs(
			[]slog.Attr{slog.String("source", "metrics")},
		), slog.LevelWarn),
	})
	magnoliaMetrics := prometheus.WrapRegistererWithPrefix("magnolia_", metrics)

	buildInfo, _ := debug.ReadBuildInfo()
	buildVersion := buildInfo.Main.Version
	buildCommit := ""
	for _, s := range buildInfo.Settings {
		if s.Key == "vcs.revision" {
			buildCommit = s.Value
			break
		}
	}
	buildInfoGauge := prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "build_info",
			Help: "Build information about the running magnolia-ca binary.",
		},
		[]string{"version", "commit"},
	)
	buildInfoGauge.WithLabelValues(buildVersion, buildCommit).Set(1)
	magnoliaMetrics.MustRegister(buildInfoGauge)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	issuerLogger := logger.With("ca", c.Issuer.CAID)
	caCosigner, evidenceSigner, err := c.Issuer.Signers()
	if err != nil {
		fatalError(issuerLogger, "failed to load issuer seed", "err", err)
	}
	backend, err := lockstep.NewLocalBackend(ctx, c.Issuer.LocalDirectory, issuerLogger)
	if err != nil {
		fatalError(issuerLogger, "failed to open local directory", "err", err)
	}
	magnoliaMetrics.MustRegister(backend.Metrics()...)
	// NewSQLiteSigner would fail too, but suggest the wrong fix.
	if _, err := os.Stat(c.Issuer.Lock); err != nil {
		fatalError(issuerLogger, "lock database must be created with magnolia-keygen", "err", err)
	}
	signer, err := lockstep.NewSQLiteSigner(ctx, c.Issuer.Lock, issuerLogger,
		c.Issuer.IssuanceOrigin(), []*torchwood.CosignatureSigner{caCosigner},
		c.Issuer.EvidenceOrigin, []*torchwood.CosignatureSigner{evidenceSigner})
	if err != nil {
		fatalError(issuerLogger, "failed to open lock database", "err", err)
	}
	magnoliaMetrics.MustRegister(signer.Metrics()...)
	selectMirrors, err := c.MirrorSelector()
	if err != nil {
		fatalError(issuerLogger, "failed to configure mirrors", "err", err)
	}
	var cosignerList *cosigners.Fetcher
	var published *cosigners.List
	if c.Cosigners != "" {
		cosignerList, err = cosigners.Open(cosigners.Config{
			Dir:    c.Cosigners,
			Logger: logger,
		})
		if err != nil {
			fatalError(logger, "failed to open the list of cosigners", "err", err)
		}
		magnoliaMetrics.MustRegister(cosignerList.Metrics()...)
		// If the list is not cached, the CA starts with the mirrors of the
		// Mirrors directory, and gets the others when the list is fetched.
		published = cosignerList.List()
	}
	mirrorRegistry := newMirrorRegistry(issuerLogger, &http.Client{
		Timeout:   30 * time.Second,
		Transport: userAgentTransport{},
	})
	magnoliaMetrics.MustRegister(mirrorRegistry.Metrics()...)
	mirrors := mirrorRegistry.set(selectMirrors(published))
	iss, err := ca.LoadIssuer(ctx, ca.IssuerConfig{
		CAID:       c.Issuer.CAID,
		ReadPrefix: c.Issuer.ReadPrefix,
		Logs: lockstep.Config{
			Logger:            issuerLogger,
			Backend:           backend,
			Signer:            signer,
			PoolSize:          c.Issuer.PoolSize,
			IssuanceOrigin:    c.Issuer.IssuanceOrigin(),
			IssuanceVerifiers: []*torchwood.CosignatureVerifier{caCosigner.Verifier()},
			EvidenceOrigin:    c.Issuer.EvidenceOrigin,
			EvidenceVerifiers: []*torchwood.CosignatureVerifier{evidenceSigner.Verifier()},
			Mirrors:           mirrors,
			MirrorCosignature: len(c.Issuer.CosignerMirrors) > 0,
		},
		SequencingPeriod: c.Issuer.SequencingPeriod(),
	})
	if errors.Is(err, lockstep.ErrLogNotFound) {
		fatalError(issuerLogger, "logs not found, create them with magnolia-keygen", "err", err)
	} else if err != nil {
		fatalError(issuerLogger, "failed to load issuer", "err", err)
	}
	mirrorSync, err := synchronizer.New(synchronizer.Config{
		Logger:  issuerLogger,
		Signer:  signer,
		Backend: backend,
	})
	if err != nil {
		fatalError(issuerLogger, "failed to create mirror synchronizer", "err", err)
	}
	magnoliaMetrics.MustRegister(mirrorSync.Metrics()...)
	mirrorSync.Start(ctx, allMirrors(mirrors))
	if cosignerList != nil {
		go cosignerList.Run(ctx, func(published *cosigners.List) {
			mirrors := mirrorRegistry.set(selectMirrors(published))
			if err := iss.SetMirrors(mirrors); err != nil {
				issuerLogger.Error("failed to apply the list of cosigners, the mirrors are unchanged", "err", err)
				return
			}
			mirrorSync.Start(ctx, allMirrors(mirrors))
		})
	}

	nonceKey, err := caconfig.ReadNonceKey(c.NonceKey)
	if err != nil {
		fatalError(logger, "failed to load nonce key", "err", err)
	}

	prefix, err := url.Parse(c.WritePrefix)
	if err != nil {
		fatalError(logger, "failed to parse WritePrefix", "err", err)
	}
	if _, err := os.Stat(c.Accounts); err != nil {
		fatalError(logger, "accounts database must be created with magnolia-keygen", "err", err)
	}
	names, err := namelists.Open(namelists.Config{
		Dir:    c.NameLists,
		Logger: logger,
	})
	if err != nil {
		fatalError(logger, "failed to open name lists", "err", err)
	}
	magnoliaMetrics.MustRegister(names.Metrics()...)
	go names.Run(ctx)
	weakKeys, err := weakkeys.Open(c.WeakKeys, logger)
	if err != nil {
		fatalError(logger, "failed to open the tables of known weak keys, make one with magnolia-weak-keys", "err", err)
	}
	magnoliaMetrics.MustRegister(weakKeys.Metrics()...)
	go weakKeys.Run(ctx)
	cc, err := ca.New(ca.Config{
		WritePrefix:      c.WritePrefix,
		NonceKey:         nonceKey,
		Accounts:         c.Accounts,
		Issuer:           iss,
		Names:            names,
		WeakKeys:         weakKeys,
		ShadowExperiment: c.ShadowExperiment,
	})
	if err != nil {
		fatalError(logger, "failed to create CA", "err", err)
	}
	mux.Handle(prefix.Host+prefix.Path+"/", cc.Handler())
	mux.Handle(prefix.Host+"/health", healthHandler)
	mux.Handle(prefix.Host+"/metrics", metricsHandler)

	s := &http.Server{
		Handler:     mux,
		ReadTimeout: 5 * time.Second,
		// Finalize requests wait for the certificate to be issued.
		WriteTimeout: 45 * time.Second,
		ErrorLog: slog.NewLogLogger(logger.Handler().WithAttrs(
			[]slog.Attr{slog.String("source", "http")},
		), slog.LevelWarn),
	}
	if c.ACME.Cache != "" {
		m := &autocert.Manager{
			Cache:      autocert.DirCache(c.ACME.Cache),
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(prefix.Hostname()),
			Client: &acme.Client{
				DirectoryURL: c.ACME.Directory,
				UserAgent:    "geomys.org/magnolia",
			},
		}
		s.TLSConfig = m.TLSConfig()
	} else {
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		s.Protocols = protocols
	}

	if len(c.Listen) == 0 {
		fatalError(logger, "no Listen addresses specified in config")
	}
	for _, addr := range c.Listen {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			fatalError(logger, "failed to listen", "addr", addr, "err", err)
		}
		logger.Info("listening", "addr", l.Addr())
		go func() {
			var err error
			if s.TLSConfig != nil {
				err = s.ServeTLS(l, "", "")
			} else {
				err = s.Serve(l)
			}
			if !errors.Is(err, http.ErrServerClosed) {
				logger.Error("serve error", "err", err)
				stop()
			}
		}()
	}

	// Shutdown doesn't wait for in-flight requests. Orders are held in memory,
	// so they would be lost on restart anyway, and finalize requests waiting
	// for issuance fail as soon as the sequencer stops.
	err = iss.RunSequencer(ctx)
	if ctx.Err() != nil {
		logger.Info("shutting down", "err", err)
	} else {
		logger.Error("sequencer error", "err", err)
	}
	if err := s.Close(); err != nil {
		logger.Error("failed to close server", "err", err)
	}
	if err := cc.Close(); err != nil {
		logger.Error("failed to close CA", "err", err)
	}
	if err := signer.Close(); err != nil {
		logger.Error("failed to close lock database", "err", err)
	}

	os.Exit(1)
}

// userAgentTransport is the default transport, with a User-Agent that tells
// the operator of a mirror who is submitting to it.
type userAgentTransport struct{}

func (userAgentTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", "geomys.org/magnolia")
	return http.DefaultTransport.RoundTrip(r)
}

func fatalError(logger *slog.Logger, msg string, args ...any) {
	logger.Error(msg, args...)
	os.Exit(1)
}
