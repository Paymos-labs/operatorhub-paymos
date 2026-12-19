package k8s_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Paymos-labs/operatorhub-paymos/internal/k8s"
	"github.com/Paymos-labs/operatorhub-paymos/internal/paymos"
)

type failOnReadBody struct {
	readCalled bool
}

func (f *failOnReadBody) Read(_ []byte) (int, error) {
	f.readCalled = true
	return 0, io.EOF
}

func (f *failOnReadBody) Close() error { return nil }

func TestHealthAndReadyProbes(t *testing.T) {
	var ready atomic.Bool
	h := k8s.NewHealthHandler(&ready)

	// /healthz always 200 OK
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Fatalf("/healthz got %d %q", rec.Code, rec.Body.String())
	}

	// /readyz 503 before ready
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before ready got %d want 503", rec.Code)
	}

	// /readyz 200 once ready
	ready.Store(true)
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Fatalf("/readyz when ready got %d %q", rec.Code, rec.Body.String())
	}

	// POST to /healthz returns 405 RFC 9457
	req = httptest.NewRequest(http.MethodPost, "/healthz", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Content-Type") != paymos.ProblemMediaType {
		t.Fatalf("POST /healthz got %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// MEDIUM-2: Unknown paths on :8081 and :8080 return RFC 9457 404 (never Go text/plain 404).
	for _, unknownPath := range []string{"/", "/unknown", "/healthz/extra"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, unknownPath, nil))
		assertProblemResponse(t, "health_"+unknownPath, rec, http.StatusNotFound, "not_found")
	}

	mh := k8s.NewMetricsHandler(&k8s.Metrics{})
	for _, unknownPath := range []string{"/", "/unknown", "/metrics/extra"} {
		rec = httptest.NewRecorder()
		mh.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, unknownPath, nil))
		assertProblemResponse(t, "metrics_"+unknownPath, rec, http.StatusNotFound, "not_found")
	}
}

func TestVerifyEndpointAndPrometheusMetrics(t *testing.T) {
	const (
		primarySecret  = "whsec_verify_primary"
		previousSecret = "whsec_verify_prev"
		nowEpoch       = int64(1700000000)
	)

	store := k8s.NewEndpointStore()
	store.Upsert(k8s.ActiveEndpoint{
		Namespace:             "payments",
		Name:                  "checkout",
		Ready:                 true,
		VerifyEndpointEnabled: true,
		PrimarySecret:         primarySecret,
		PreviousSecret:        previousSecret,
		MaxAgeSeconds:         300,
		MaxFutureSkewSeconds:  300,
		MaxBodyBytes:          1024,
		AllowedEventTypes: map[string]struct{}{
			"invoice.paid": {},
		},
	})
	metrics := &k8s.Metrics{}
	metrics.IncReconciles()
	metrics.SetEndpoints(1, 1)

	verifyHandler := k8s.NewVerifyHandler(store, metrics, func() time.Time {
		return time.Unix(nowEpoch, 0)
	})

	validBody := []byte(`{"event_id":"evt_http_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}`)
	validSig, err := paymos.BuildWebhookSignatureHeader(primarySecret, nowEpoch, validBody, "")
	if err != nil {
		t.Fatalf("build sig: %v", err)
	}
	prevSig, err := paymos.BuildWebhookSignatureHeader(previousSecret, nowEpoch, validBody, "")
	if err != nil {
		t.Fatalf("build prev sig: %v", err)
	}

	// 1. Valid request on /verify/payments/checkout -> 200 OK
	req := httptest.NewRequest(http.MethodPost, "/verify/payments/checkout", bytes.NewReader(validBody))
	req.Header.Set(paymos.WebhookSignatureHeader, validSig)
	rec := httptest.NewRecorder()
	verifyHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid verify got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(k8s.HeaderVerified) != "true" {
		t.Fatalf("expected %s=true", k8s.HeaderVerified)
	}
	var vr k8s.VerifyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &vr); err != nil {
		t.Fatalf("decode VerifyResponse: %v", err)
	}
	if !vr.Verified || vr.EventID != "evt_http_1" || vr.MatchedSecret != "primary" {
		t.Fatalf("unexpected VerifyResponse: %+v", vr)
	}

	// 2. Valid request using rotating previous secret on default /verify -> 200 OK
	req = httptest.NewRequest(http.MethodPost, "/verify", bytes.NewReader(validBody))
	req.Header.Set(paymos.WebhookSignatureHeader, prevSig)
	rec = httptest.NewRecorder()
	verifyHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotating verify got %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &vr); err != nil || vr.MatchedSecret != "previous" {
		t.Fatalf("expected previous secret match, got %+v err=%v", vr, err)
	}

	// 3. Invalid / missing / duplicate signature -> 401 RFC 9457
	for _, tc := range []struct {
		name string
		hdrs []string
	}{
		{"missing", nil},
		{"tampered", []string{"t=1700000000,v1=" + strings.Repeat("0", 64)}},
		{"duplicate", []string{validSig, validSig}},
	} {
		req = httptest.NewRequest(http.MethodPost, "/verify/payments/checkout", bytes.NewReader(validBody))
		for _, h := range tc.hdrs {
			req.Header.Add(paymos.WebhookSignatureHeader, h)
		}
		rec = httptest.NewRecorder()
		verifyHandler.ServeHTTP(rec, req)
		assertProblemResponse(t, tc.name, rec, http.StatusUnauthorized, "invalid_signature", primarySecret, previousSecret)
	}

	// 4. Oversize body (> 1024 bytes configured) -> 413 RFC 9457 (both known Content-Length and chunked MaxBytesReader!)
	bigBody := bytes.Repeat([]byte("x"), 1025)
	req = httptest.NewRequest(http.MethodPost, "/verify/payments/checkout", bytes.NewReader(bigBody))
	req.Header.Set(paymos.WebhookSignatureHeader, validSig)
	rec = httptest.NewRecorder()
	verifyHandler.ServeHTTP(rec, req)
	assertProblemResponse(t, "oversize_known_cl", rec, http.StatusRequestEntityTooLarge, "payload_too_large", primarySecret, previousSecret)

	// MEDIUM-1: Chunked/unknown ContentLength (-1) triggers live http.MaxBytesReader -> 413!
	req = httptest.NewRequest(http.MethodPost, "/verify/payments/checkout", io.NopCloser(bytes.NewReader(bigBody)))
	req.ContentLength = -1
	req.Header.Set(paymos.WebhookSignatureHeader, validSig)
	rec = httptest.NewRecorder()
	verifyHandler.ServeHTTP(rec, req)
	assertProblemResponse(t, "oversize_chunked_maxbytes", rec, http.StatusRequestEntityTooLarge, "payload_too_large", primarySecret, previousSecret)

	// MEDIUM-1: Missing, malformed, or expired signature rejects BEFORE reading r.Body!
	expiredSig := "t=1699999000,v1=" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name string
		sig  string
	}{
		{"precheck_missing_sig", ""},
		{"precheck_malformed_sig", "not-a-signature"},
		{"precheck_expired_sig", expiredSig},
	} {
		bodyGuard := &failOnReadBody{}
		req = httptest.NewRequest(http.MethodPost, "/verify/payments/checkout", bodyGuard)
		req.ContentLength = -1
		if tc.sig != "" {
			req.Header.Set(paymos.WebhookSignatureHeader, tc.sig)
		}
		rec = httptest.NewRecorder()
		verifyHandler.ServeHTTP(rec, req)
		assertProblemResponse(t, tc.name, rec, http.StatusUnauthorized, "invalid_signature", primarySecret, previousSecret)
		if bodyGuard.readCalled {
			t.Fatalf("%s: request body was read before signature/timestamp header pre-check!", tc.name)
		}
	}

	// MEDIUM-2: Duplicate target headers, mixed path+headers, percent-encoded RawPath, and RFC 9457 404 catch-all.
	req = httptest.NewRequest(http.MethodPost, "/verify", bytes.NewReader(validBody))
	req.Header.Add(k8s.HeaderEndpointNamespace, "payments")
	req.Header.Add(k8s.HeaderEndpointNamespace, "other")
	req.Header.Set(k8s.HeaderEndpointName, "checkout")
	req.Header.Set(paymos.WebhookSignatureHeader, validSig)
	rec = httptest.NewRecorder()
	verifyHandler.ServeHTTP(rec, req)
	assertProblemResponse(t, "duplicate_ns_header", rec, http.StatusBadRequest, "invalid_endpoint_target", primarySecret, previousSecret)

	req = httptest.NewRequest(http.MethodPost, "/verify/payments/checkout", bytes.NewReader(validBody))
	req.Header.Set(k8s.HeaderEndpointNamespace, "payments")
	req.Header.Set(k8s.HeaderEndpointName, "checkout")
	req.Header.Set(paymos.WebhookSignatureHeader, validSig)
	rec = httptest.NewRecorder()
	verifyHandler.ServeHTTP(rec, req)
	assertProblemResponse(t, "mixed_path_and_headers", rec, http.StatusBadRequest, "invalid_endpoint_target", primarySecret, previousSecret)

	req = httptest.NewRequest(http.MethodPost, "/verify/payments/checkout", bytes.NewReader(validBody))
	req.URL = &url.URL{Path: "/verify/payments/checkout", RawPath: "/verify/payments%2Fother/checkout"}
	req.Header.Set(paymos.WebhookSignatureHeader, validSig)
	rec = httptest.NewRecorder()
	verifyHandler.ServeHTTP(rec, req)
	assertProblemResponse(t, "encoded_rawpath", rec, http.StatusBadRequest, "invalid_endpoint_target", primarySecret, previousSecret)

	for _, unknownPath := range []string{"/", "/unknown", "/verify/onlyone", "/verify/a/b/c"} {
		rec = httptest.NewRecorder()
		verifyHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, unknownPath, bytes.NewReader(validBody)))
		assertProblemResponse(t, "verify_404_"+unknownPath, rec, http.StatusNotFound, "not_found", primarySecret, previousSecret)
	}

	// 5. Signed non-JSON body -> 400 RFC 9457 (invalid_payload)
	badJSON := []byte(`not-valid-json`)
	badJSONSig, _ := paymos.BuildWebhookSignatureHeader(primarySecret, nowEpoch, badJSON, "")
	req = httptest.NewRequest(http.MethodPost, "/verify/payments/checkout", bytes.NewReader(badJSON))
	req.Header.Set(paymos.WebhookSignatureHeader, badJSONSig)
	rec = httptest.NewRecorder()
	verifyHandler.ServeHTTP(rec, req)
	assertProblemResponse(t, "bad_json", rec, http.StatusBadRequest, "invalid_payload", primarySecret, previousSecret)

	// 6. Signed disallowed event type -> 400 RFC 9457 (event_type_not_allowed)
	disallowedBody := []byte(`{"event_id":"evt_2","event_type":"invoice.expired","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_2"}}`)
	disallowedSig, _ := paymos.BuildWebhookSignatureHeader(primarySecret, nowEpoch, disallowedBody, "")
	req = httptest.NewRequest(http.MethodPost, "/verify/payments/checkout", bytes.NewReader(disallowedBody))
	req.Header.Set(paymos.WebhookSignatureHeader, disallowedSig)
	rec = httptest.NewRecorder()
	verifyHandler.ServeHTTP(rec, req)
	assertProblemResponse(t, "disallowed_event", rec, http.StatusBadRequest, "event_type_not_allowed", primarySecret, previousSecret)

	// 7. Method not allowed -> 405 RFC 9457
	req = httptest.NewRequest(http.MethodGet, "/verify", nil)
	rec = httptest.NewRecorder()
	verifyHandler.ServeHTTP(rec, req)
	assertProblemResponse(t, "get_method", rec, http.StatusMethodNotAllowed, "method_not_allowed", primarySecret, previousSecret)

	// 8. Unknown target -> 404 RFC 9457
	req = httptest.NewRequest(http.MethodPost, "/verify/payments/unknown", bytes.NewReader(validBody))
	req.Header.Set(paymos.WebhookSignatureHeader, validSig)
	rec = httptest.NewRecorder()
	verifyHandler.ServeHTTP(rec, req)
	assertProblemResponse(t, "not_found", rec, http.StatusNotFound, "endpoint_not_found", primarySecret, previousSecret)

	// 9. Verify Prometheus /metrics exposition output!
	metricsRec := httptest.NewRecorder()
	k8s.NewMetricsHandler(metrics).ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("/metrics got %d", metricsRec.Code)
	}
	metricsText := metricsRec.Body.String()
	for _, wantLine := range []string{
		"paymos_webhook_operator_reconciles_total 1",
		"paymos_webhook_operator_webhooks_verified_total 2",
		"paymos_webhook_operator_webhooks_rejected_total 15",
		"paymos_webhook_operator_endpoints_total 1",
		"paymos_webhook_operator_endpoints_ready 1",
	} {
		if !strings.Contains(metricsText, wantLine) {
			t.Fatalf("/metrics missing %q:\n%s", wantLine, metricsText)
		}
	}
}

func assertProblemResponse(t *testing.T, label string, rec *httptest.ResponseRecorder, wantStatus int, wantCode string, secrets ...string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("%s: status got %d want %d (body=%s)", label, rec.Code, wantStatus, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != paymos.ProblemMediaType {
		t.Fatalf("%s: Content-Type got %q want %q", label, ct, paymos.ProblemMediaType)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%s: missing nosniff header", label)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: missing no-store header", label)
	}
	var pd paymos.ProblemDetails
	if err := json.Unmarshal(rec.Body.Bytes(), &pd); err != nil {
		t.Fatalf("%s: decode ProblemDetails: %v", label, err)
	}
	if pd.Status != wantStatus || pd.Code != wantCode || pd.Type != paymos.ProblemTypeURL(wantCode) {
		t.Fatalf("%s: unexpected ProblemDetails: %+v", label, pd)
	}
	for _, sec := range secrets {
		if sec != "" && strings.Contains(rec.Body.String(), sec) {
			t.Fatalf("%s: secret leaked into HTTP error response", label)
		}
	}
}
