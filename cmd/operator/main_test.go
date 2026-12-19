package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Paymos-labs/operatorhub-paymos/internal/k8s"
)

type secretLogValuer struct {
	token string
}

func (s secretLogValuer) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("secret", s.token),
		slog.String("auth", "HMAC-SHA256 pk_test_key:abc123=="),
	)
}

func TestRedactingLogHandlerStripsSecretsAndLogValuer(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(&redactingHandler{
		inner: slog.NewJSONHandler(&buf, nil),
	})

	logger.Info("failed with HMAC-SHA256 pk_test_key:abc123==",
		"secret", "whsec_log_leak",
		"valuer", secretLogValuer{token: "whsec_valuer_leak1"},
		"err", errors.New("rejected sk_test_demo1 and v1 = "+strings.Repeat("ab", 32)),
	)

	out := buf.String()
	for _, forbidden := range []string{
		"pk_test_key:abc123==",
		"whsec_log_leak",
		"whsec_valuer_leak1",
		"sk_test_demo1",
		strings.Repeat("ab", 32),
	} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("secret %q leaked into structured log: %s", forbidden, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in log output: %s", out)
	}
}

func TestParseFlagsAndGracefulShutdown(t *testing.T) {
	cfg, err := parseFlags([]string{
		"--health-probe-bind-address=127.0.0.1:0",
		"--metrics-bind-address=127.0.0.1:0",
		"--verify-bind-address=127.0.0.1:0",
		"--watch-namespace=payments",
		"--resync-period=2s",
	})
	if err != nil {
		t.Fatalf("parseFlags failed: %v", err)
	}
	if cfg.watchNamespace != "payments" || cfg.resyncPeriod != 2*time.Second {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}

	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		var buf bytes.Buffer
		logger := slog.New(&redactingHandler{inner: slog.NewJSONHandler(&buf, nil)})
		done <- run(ctx, cfg, logger)
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean shutdown, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("operator did not shut down cleanly within 5s")
	}
}

func TestRunFailsFastOnBrokenInClusterClient(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	cfg := config{
		healthAddr:   "127.0.0.1:0",
		metricsAddr:  "127.0.0.1:0",
		verifyAddr:   "disabled",
		resyncPeriod: 5 * time.Second,
	}
	var buf bytes.Buffer
	logger := slog.New(&redactingHandler{inner: slog.NewJSONHandler(&buf, nil)})

	err := runWithDeps(context.Background(), cfg, logger, runDeps{
		newInClusterClient: func() (k8s.ClusterClient, error) {
			return nil, errors.New("missing serviceaccount token")
		},
		listen: net.Listen,
	})
	if err == nil || !strings.Contains(err.Error(), "initialize in-cluster kubernetes client") {
		t.Fatalf("expected fail-fast error on broken in-cluster client, got %v", err)
	}
}

type blockingClusterClient struct{}

func (blockingClusterClient) ListEndpoints(ctx context.Context, _ string) ([]k8s.PaymosWebhookEndpoint, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (blockingClusterClient) GetSecret(context.Context, string, string) (*k8s.Secret, error) {
	return nil, k8s.ErrNotFound
}

func (blockingClusterClient) UpdateEndpointStatus(context.Context, *k8s.PaymosWebhookEndpoint) error {
	return nil
}

type failingListener struct {
	addr net.Addr
}

func (l failingListener) Accept() (net.Conn, error) {
	time.Sleep(50 * time.Millisecond)
	return nil, errors.New("synthetic listener failure")
}
func (l failingListener) Close() error   { return nil }
func (l failingListener) Addr() net.Addr { return l.addr }

func TestServerFailureCancelsReconcilerWithoutDeadlock(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	cfg := config{
		healthAddr:   "127.0.0.1:0",
		metricsAddr:  "127.0.0.1:0",
		verifyAddr:   "disabled",
		resyncPeriod: 15 * time.Second,
	}

	var listenCalls atomic.Int32
	done := make(chan error, 1)
	go func() {
		var buf bytes.Buffer
		logger := slog.New(&redactingHandler{inner: slog.NewJSONHandler(&buf, nil)})
		// Parent context is NEVER cancelled; server error alone MUST terminate reconciler and wg.Wait().
		done <- runWithDeps(context.Background(), cfg, logger, runDeps{
			newInClusterClient: func() (k8s.ClusterClient, error) {
				return blockingClusterClient{}, nil
			},
			listen: func(network, address string) (net.Listener, error) {
				if listenCalls.Add(1) == 1 {
					return failingListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18081}}, nil
				}
				return net.Listen(network, address)
			},
		})
	}()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "synthetic listener failure") {
			t.Fatalf("expected server failure error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("deadlock: server failure did not cancel reconciler and exit within 5s")
	}
}
