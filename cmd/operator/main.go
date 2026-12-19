package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Paymos-labs/operatorhub-paymos/internal/k8s"
	"github.com/Paymos-labs/operatorhub-paymos/internal/paymos"
)

const operatorVersion = "1.0.0"

// redactingHandler wraps an slog.Handler to guarantee Paymos secrets, HMAC
// headers, and webhook digests can never leak to stdout/stderr logs.
type redactingHandler struct {
	inner slog.Handler
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, paymos.RedactSecrets(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(redactAttr(a))
		return true
	})
	return h.inner.Handle(ctx, clean)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cleaned := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		cleaned[i] = redactAttr(a)
	}
	return &redactingHandler{inner: h.inner.WithAttrs(cleaned)}
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	return &redactingHandler{inner: h.inner.WithGroup(name)}
}

func redactAttr(a slog.Attr) slog.Attr {
	// Resolve slog.LogValuer implementations before inspecting Kind().
	val := a.Value.Resolve()
	switch val.Kind() {
	case slog.KindString:
		return slog.String(a.Key, paymos.RedactSecrets(val.String()))
	case slog.KindGroup:
		group := val.Group()
		cleaned := make([]slog.Attr, len(group))
		for i, g := range group {
			cleaned[i] = redactAttr(g)
		}
		return slog.Group(a.Key, attrsToAny(cleaned)...)
	default:
		if err, ok := val.Any().(error); ok && err != nil {
			return slog.String(a.Key, paymos.RedactSecrets(err.Error()))
		}
		return slog.Attr{Key: a.Key, Value: val}
	}
}

func attrsToAny(attrs []slog.Attr) []any {
	out := make([]any, len(attrs))
	for i, a := range attrs {
		out[i] = a
	}
	return out
}

type config struct {
	healthAddr     string
	metricsAddr    string
	verifyAddr     string
	watchNamespace string
	resyncPeriod   time.Duration
	showVersion    bool
}

func parseFlags(args []string) (config, error) {
	fs := flag.NewFlagSet("paymos-webhook-operator", flag.ContinueOnError)
	cfg := config{}
	fs.StringVar(&cfg.healthAddr, "health-probe-bind-address", envOrDefault("HEALTH_PROBE_BIND_ADDRESS", ":8081"), "Address for /healthz and /readyz probes.")
	fs.StringVar(&cfg.metricsAddr, "metrics-bind-address", envOrDefault("METRICS_BIND_ADDRESS", ":8080"), "Address for Prometheus /metrics endpoint.")
	fs.StringVar(&cfg.verifyAddr, "verify-bind-address", envOrDefault("VERIFY_BIND_ADDRESS", ":8082"), "Address for optional POST /verify sidecar endpoint (set 'disabled' to turn off).")
	fs.StringVar(&cfg.watchNamespace, "watch-namespace", os.Getenv("WATCH_NAMESPACE"), "Comma-separated Kubernetes namespaces to watch (empty watches all namespaces).")
	fs.DurationVar(&cfg.resyncPeriod, "resync-period", parseDurationEnv("RESYNC_PERIOD", 15*time.Second), "Reconciliation resync interval.")
	fs.BoolVar(&cfg.showVersion, "version", false, "Print operator version and exit.")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	return cfg, nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func parseDurationEnv(key string, fallback time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= time.Second {
			return d
		}
	}
	return fallback
}

func main() {
	cfg, err := parseFlags(os.Args[1:])
	if err != nil {
		os.Exit(2)
	}
	if cfg.showVersion {
		fmt.Printf("paymos-webhook-operator %s\n", operatorVersion)
		return
	}

	logger := slog.New(&redactingHandler{
		inner: slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}),
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("operator exited with error", "error", err)
		os.Exit(1)
	}
}

type runDeps struct {
	newInClusterClient func() (k8s.ClusterClient, error)
	listen             func(network, address string) (net.Listener, error)
}

func defaultRunDeps() runDeps {
	return runDeps{
		newInClusterClient: func() (k8s.ClusterClient, error) {
			return k8s.NewInClusterClient()
		},
		listen: net.Listen,
	}
}

func run(ctx context.Context, cfg config, logger *slog.Logger) error {
	return runWithDeps(ctx, cfg, logger, defaultRunDeps())
}

func runWithDeps(ctx context.Context, cfg config, logger *slog.Logger, deps runDeps) error {
	namespaces, err := k8s.ParseWatchNamespaces(cfg.watchNamespace)
	if err != nil {
		return fmt.Errorf("invalid watch namespace configuration: %w", err)
	}

	// Fail fast if running in-cluster and Kubernetes API credentials/CA are invalid.
	var clusterClient k8s.ClusterClient
	if strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")) != "" {
		clusterClient, err = deps.newInClusterClient()
		if err != nil {
			return fmt.Errorf("initialize in-cluster kubernetes client: %w", err)
		}
	} else {
		logger.Info("KUBERNETES_SERVICE_HOST unset; running probe, metrics, and verify servers without cluster watch")
	}

	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	store := k8s.NewEndpointStore()
	metrics := &k8s.Metrics{}
	var ready atomic.Bool

	var (
		servers []*http.Server
		wg      sync.WaitGroup
		errCh   = make(chan error, 3)
	)

	closeAll := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, srv := range servers {
			_ = srv.Shutdown(shutdownCtx)
		}
	}

	startServer := func(name string, srv *http.Server) error {
		ln, listenErr := deps.listen("tcp", srv.Addr)
		if listenErr != nil {
			return fmt.Errorf("bind %s server on %s: %w", name, srv.Addr, listenErr)
		}
		servers = append(servers, srv)
		wg.Add(1)
		go func() {
			defer wg.Done()
			logger.Info("starting HTTP server", "server", name, "addr", ln.Addr().String())
			if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errCh <- fmt.Errorf("%s server failed: %w", name, serveErr)
			}
		}()
		return nil
	}

	if err := startServer("health", k8s.NewHTTPServer(cfg.healthAddr, k8s.NewHealthHandler(&ready))); err != nil {
		return err
	}
	if err := startServer("metrics", k8s.NewHTTPServer(cfg.metricsAddr, k8s.NewMetricsHandler(metrics))); err != nil {
		runCancel()
		closeAll()
		wg.Wait()
		return err
	}

	verifyDisabled := cfg.verifyAddr == "" || strings.EqualFold(cfg.verifyAddr, "disabled") || cfg.verifyAddr == "0"
	if !verifyDisabled {
		if err := startServer("verify", k8s.NewHTTPServer(cfg.verifyAddr, k8s.NewVerifyHandler(store, metrics, time.Now))); err != nil {
			runCancel()
			closeAll()
			wg.Wait()
			return err
		}
	}

	if clusterClient != nil {
		reconciler := k8s.NewReconciler(clusterClient, store, metrics, logger, namespaces)
		wg.Add(1)
		go func() {
			defer wg.Done()
			reconciler.Run(runCtx, cfg.resyncPeriod)
		}()
	}

	ready.Store(true)
	logger.Info("paymos-webhook-operator ready",
		"version", operatorVersion,
		"namespaces", strings.Join(namespaces, ","),
	)

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining servers")
	case srvErr := <-errCh:
		runErr = srvErr
		logger.Error("HTTP server failed; initiating clean shutdown", "error", srvErr)
	}

	ready.Store(false)
	// Cancel reconciler goroutine BEFORE waiting so server failure cannot deadlock wg.Wait().
	runCancel()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range servers {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Warn("server shutdown error", "addr", srv.Addr, "error", err)
		}
	}

	wg.Wait()
	return runErr
}
