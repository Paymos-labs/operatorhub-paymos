package k8s_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Paymos-labs/operatorhub-paymos/internal/k8s"
)

type fakeCluster struct {
	mu          sync.Mutex
	endpoints   []k8s.PaymosWebhookEndpoint
	secrets     map[string]*k8s.Secret
	statusPuts  []k8s.PaymosWebhookEndpoint
	list404     bool
	secretErr   error
	statusErr   error
}

func (f *fakeCluster) ListEndpoints(_ context.Context, ns string) ([]k8s.PaymosWebhookEndpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.list404 {
		return nil, k8s.ErrNotFound
	}
	var out []k8s.PaymosWebhookEndpoint
	for _, ep := range f.endpoints {
		if ns == "" || ep.Metadata.Namespace == ns {
			out = append(out, ep)
		}
	}
	return out, nil
}

func (f *fakeCluster) GetSecret(_ context.Context, ns, name string) (*k8s.Secret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.secretErr != nil {
		return nil, f.secretErr
	}
	sec, ok := f.secrets[ns+"/"+name]
	if !ok {
		return nil, k8s.ErrNotFound
	}
	return sec, nil
}

func (f *fakeCluster) UpdateEndpointStatus(_ context.Context, ep *k8s.PaymosWebhookEndpoint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return f.statusErr
	}
	f.statusPuts = append(f.statusPuts, *ep)
	for i := range f.endpoints {
		if f.endpoints[i].Metadata.Namespace == ep.Metadata.Namespace && f.endpoints[i].Metadata.Name == ep.Metadata.Name {
			f.endpoints[i].Status = ep.Status
		}
	}
	return nil
}

func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func TestReconcilerLifecycleAndSecretSafety(t *testing.T) {
	const (
		primarySecret  = "whsec_k8s_primary_1"
		previousSecret = "whsec_k8s_prev_2"
	)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	store := k8s.NewEndpointStore()
	metrics := &k8s.Metrics{}

	fc := &fakeCluster{
		endpoints: []k8s.PaymosWebhookEndpoint{
			{
				Metadata: k8s.ObjectMeta{Name: "checkout", Namespace: "payments", Generation: 1},
				Spec: k8s.PaymosWebhookEndpointSpec{
					SecretRef:         k8s.SecretKeyReference{Name: "paymos-secret"},
					AllowedEventTypes: []string{"invoice.paid", "withdrawal.completed"},
				},
			},
		},
		secrets: map[string]*k8s.Secret{
			"payments/paymos-secret": {
				Metadata: k8s.ObjectMeta{Name: "paymos-secret", Namespace: "payments", ResourceVersion: "101"},
				Data: map[string]string{
					"webhook-secret":          b64(primarySecret),
					"previous-webhook-secret": b64(previousSecret),
				},
			},
		},
	}

	rec := k8s.NewReconciler(fc, store, metrics, logger, []string{"payments"})
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("first ReconcileOnce failed: %v", err)
	}

	ep, ok := store.Get("payments", "checkout")
	if !ok || !ep.Ready || ep.PrimarySecret != primarySecret || ep.PreviousSecret != previousSecret {
		t.Fatalf("unexpected active endpoint: found=%v ep=%+v", ok, ep)
	}
	if len(fc.statusPuts) != 1 {
		t.Fatalf("expected 1 status PUT, got %d", len(fc.statusPuts))
	}
	st := fc.statusPuts[0].Status
	if !st.Ready || !st.HasPreviousSecret || st.SecretResourceVersion != "101" {
		t.Fatalf("unexpected reconciled status: %+v", st)
	}

	// Verify secret material never appears in status JSON or logs!
	statusJSON, _ := json.Marshal(st)
	if strings.Contains(string(statusJSON), primarySecret) || strings.Contains(string(statusJSON), previousSecret) {
		t.Fatalf("secret leaked into status: %s", string(statusJSON))
	}
	if strings.Contains(logBuf.String(), primarySecret) || strings.Contains(logBuf.String(), previousSecret) {
		t.Fatalf("secret leaked into logs: %s", logBuf.String())
	}

	// Second reconcile with unchanged state must NOT perform redundant status PUT.
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("second ReconcileOnce failed: %v", err)
	}
	if len(fc.statusPuts) != 1 {
		t.Fatalf("expected idempotent reconcile without extra status PUT, got %d", len(fc.statusPuts))
	}
	if metrics.ReconcilesTotal() != 2 {
		t.Fatalf("expected reconciles_total=2, got %d", metrics.ReconcilesTotal())
	}

	// Secret deleted -> endpoint transitions cleanly to Ready=False (SecretNotFound).
	delete(fc.secrets, "payments/paymos-secret")
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("third ReconcileOnce failed: %v", err)
	}
	ep, _ = store.Get("payments", "checkout")
	if ep.Ready {
		t.Fatalf("expected endpoint to become not ready when Secret is deleted")
	}
	if fc.statusPuts[len(fc.statusPuts)-1].Status.Conditions[0].Reason != "SecretNotFound" {
		t.Fatalf("expected SecretNotFound condition, got %+v", fc.statusPuts[len(fc.statusPuts)-1].Status.Conditions)
	}

	// Swapped API key placed in Secret -> InvalidSecretFormat, no secret leak!
	fc.secrets["payments/paymos-secret"] = &k8s.Secret{
		Metadata: k8s.ObjectMeta{Name: "paymos-secret", Namespace: "payments", ResourceVersion: "102"},
		Data:     map[string]string{"webhook-secret": b64("pk_test_wrong_key")},
	}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("fourth ReconcileOnce failed: %v", err)
	}
	lastCond := fc.statusPuts[len(fc.statusPuts)-1].Status.Conditions[0]
	if lastCond.Status != "False" || lastCond.Reason != "InvalidSecretFormat" {
		t.Fatalf("expected InvalidSecretFormat, got %+v", lastCond)
	}
	if strings.Contains(lastCond.Message, "pk_test_wrong_key") {
		t.Fatalf("swapped key leaked into condition message: %s", lastCond.Message)
	}

	// Unknown event type -> InvalidEventTypes.
	fc.endpoints[0].Spec.AllowedEventTypes = []string{"invoice.nonexistent"}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("fifth ReconcileOnce failed: %v", err)
	}
	if fc.statusPuts[len(fc.statusPuts)-1].Status.Conditions[0].Reason != "InvalidEventTypes" {
		t.Fatalf("expected InvalidEventTypes, got %+v", fc.statusPuts[len(fc.statusPuts)-1].Status.Conditions)
	}

	// LOW-4: duplicate previousSecretKey == secretKey -> InvalidSpec.
	fc.endpoints[0].Spec.AllowedEventTypes = nil
	fc.endpoints[0].Spec.SecretRef.SecretKey = "webhook-secret"
	fc.endpoints[0].Spec.SecretRef.PreviousSecretKey = "webhook-secret"
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("duplicate key ReconcileOnce failed: %v", err)
	}
	if fc.statusPuts[len(fc.statusPuts)-1].Status.Conditions[0].Reason != "InvalidSpec" {
		t.Fatalf("expected InvalidSpec for duplicate secretKey/previousSecretKey, got %+v", fc.statusPuts[len(fc.statusPuts)-1].Status.Conditions)
	}

	// CR deleted -> pruned from EndpointStore.
	fc.endpoints = nil
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("sixth ReconcileOnce failed: %v", err)
	}
	if _, exists := store.Get("payments", "checkout"); exists {
		t.Fatalf("expected deleted CR to be pruned from EndpointStore")
	}
}

func TestReconcilerHandlesMissingCRDGracefully(t *testing.T) {
	fc := &fakeCluster{list404: true}
	rec := k8s.NewReconciler(fc, k8s.NewEndpointStore(), &k8s.Metrics{}, nil, []string{""})
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("missing CRD (404) should degrade gracefully without error, got %v", err)
	}
}

func TestParseWatchNamespaces(t *testing.T) {
	ns, err := k8s.ParseWatchNamespaces("")
	if err != nil || len(ns) != 1 || ns[0] != "" {
		t.Fatalf("empty watch namespace got (%v, %v)", ns, err)
	}
	ns, err = k8s.ParseWatchNamespaces("billing, payments, billing")
	if err != nil || len(ns) != 2 || ns[0] != "billing" || ns[1] != "payments" {
		t.Fatalf("multi watch namespace got (%v, %v)", ns, err)
	}
	if _, err := k8s.ParseWatchNamespaces("INVALID_NS"); err == nil {
		t.Fatalf("expected invalid namespace error")
	}
}

func TestInClusterHTTPClientTLSAndRESTPaths(t *testing.T) {
	const saToken = "k8s-sa-test-token-123"
	var statusUpdated bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+saToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/apis/payments.paymos.io/v1alpha1/paymoswebhookendpoints":
			_ = json.NewEncoder(w).Encode(k8s.PaymosWebhookEndpointList{
				Items: []k8s.PaymosWebhookEndpoint{
					{
						Metadata: k8s.ObjectMeta{Name: "ep1", Namespace: "default", Generation: 2, ResourceVersion: "5"},
						Spec:     k8s.PaymosWebhookEndpointSpec{SecretRef: k8s.SecretKeyReference{Name: "sec1"}},
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == strings.Join([]string{"", "api", "v1", "namespaces", "default", "secrets", "sec1"}, "/"):
			_ = json.NewEncoder(w).Encode(k8s.Secret{
				Metadata: k8s.ObjectMeta{Name: "sec1", Namespace: "default", ResourceVersion: "9"},
				Data:     map[string]string{"webhook-secret": b64("whsec_tls_fixture")},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/apis/payments.paymos.io/v1alpha1/namespaces/default/paymoswebhookendpoints/ep1/status":
			statusUpdated = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Write test ServiceAccount token and TLS server CA certificate to a temp directory.
	tmp := t.TempDir()
	tokenPath := filepath.Join(tmp, "token")
	caPath := filepath.Join(tmp, "ca.crt")
	if err := os.WriteFile(tokenPath, []byte(saToken+"\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}

	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	client, err := k8s.NewInClusterClientFromPaths(parsed.Hostname(), parsed.Port(), tokenPath, caPath)
	if err != nil {
		t.Fatalf("NewInClusterClientFromPaths failed: %v", err)
	}

	store := k8s.NewEndpointStore()
	metrics := &k8s.Metrics{}
	rec := k8s.NewReconciler(client, store, metrics, nil, []string{""})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := rec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("TLS reconcile failed: %v", err)
	}
	if !statusUpdated {
		t.Fatalf("expected PUT /status call against TLS K8s mock API")
	}
	ep, ok := store.Get("default", "ep1")
	if !ok || !ep.Ready || ep.PrimarySecret != "whsec_tls_fixture" {
		t.Fatalf("unexpected endpoint in store: %v %+v", ok, ep)
	}

	// LOW-2: bracketed IPv6 host handling and invalid port rejection.
	if _, err := k8s.NewInClusterClientFromPaths("[::1]", "443", tokenPath, caPath); err != nil {
		t.Fatalf("expected bracketed IPv6 host to succeed, got %v", err)
	}
	for _, badPort := range []string{"0", "65536", "0443", "https", "-1"} {
		if _, err := k8s.NewInClusterClientFromPaths("127.0.0.1", badPort, tokenPath, caPath); err == nil {
			t.Fatalf("expected port %q to be rejected", badPort)
		}
	}
}

func TestHTTPClientPaginationAndRefusesRedirects(t *testing.T) {
	const saToken = "k8s-sa-page-token"
	var redirectTargetHit bool

	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	// 1. Multi-page metadata.continue pagination.
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cont := r.URL.Query().Get("continue")
		switch cont {
		case "":
			_ = json.NewEncoder(w).Encode(k8s.PaymosWebhookEndpointList{
				Metadata: k8s.ListMeta{Continue: "tok_page_2"},
				Items: []k8s.PaymosWebhookEndpoint{
					{Metadata: k8s.ObjectMeta{Name: "ep1", Namespace: "default"}},
				},
			})
		case "tok_page_2":
			_ = json.NewEncoder(w).Encode(k8s.PaymosWebhookEndpointList{
				Items: []k8s.PaymosWebhookEndpoint{
					{Metadata: k8s.ObjectMeta{Name: "ep2", Namespace: "default"}},
				},
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer pageSrv.Close()

	client, err := k8s.NewHTTPClient(pageSrv.URL, saToken, pageSrv.Client())
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	items, err := client.ListEndpoints(context.Background(), "")
	if err != nil {
		t.Fatalf("ListEndpoints paginated failed: %v", err)
	}
	if len(items) != 2 || items[0].Metadata.Name != "ep1" || items[1].Metadata.Name != "ep2" {
		t.Fatalf("expected 2 paginated endpoints, got %+v", items)
	}

	// 2. Repeated continue token rejected fail-closed.
	loopSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(k8s.PaymosWebhookEndpointList{
			Metadata: k8s.ListMeta{Continue: "stuck_token"},
			Items:    []k8s.PaymosWebhookEndpoint{{Metadata: k8s.ObjectMeta{Name: "ep1", Namespace: "default"}}},
		})
	}))
	defer loopSrv.Close()
	loopClient, _ := k8s.NewHTTPClient(loopSrv.URL, saToken, loopSrv.Client())
	if _, err := loopClient.ListEndpoints(context.Background(), ""); err == nil {
		t.Fatalf("expected repeated continue token error")
	}

	// 3. HTTP 302 redirect is refused (never forwards SA token to redirect target).
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
	}))
	defer redirSrv.Close()
	redirClient, _ := k8s.NewHTTPClient(redirSrv.URL, saToken, redirSrv.Client())
	if _, err := redirClient.ListEndpoints(context.Background(), ""); err == nil {
		t.Fatalf("expected 302 redirect to fail closed")
	}
	if redirectTargetHit {
		t.Fatalf("HTTPClient followed redirect and leaked request to redirect target")
	}
}
