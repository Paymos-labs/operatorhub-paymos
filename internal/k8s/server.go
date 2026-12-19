package k8s

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Paymos-labs/operatorhub-paymos/internal/paymos"
)

const (
	// HeaderEndpointNamespace optionally selects the PaymosWebhookEndpoint namespace on POST /verify.
	HeaderEndpointNamespace = "X-Paymos-Endpoint-Namespace"

	// HeaderEndpointName optionally selects the PaymosWebhookEndpoint name on POST /verify.
	HeaderEndpointName = "X-Paymos-Endpoint-Name"

	// HeaderVerified is set to "true" on successful POST /verify responses.
	HeaderVerified = "X-Paymos-Verified"
)

// VerifyResponse is returned on HTTP 200 OK by POST /verify (zero secrets echoed).
type VerifyResponse struct {
	Verified          bool   `json:"verified"`
	EventID           string `json:"event_id"`
	EventType         string `json:"event_type"`
	Version           int    `json:"version"`
	OccurredAt        int64  `json:"occurred_at"`
	VerifiedTimestamp int64  `json:"verified_timestamp"`
	MatchedSecret     string `json:"matched_secret"`
}

// NewHTTPServer creates an http.Server with hardened timeouts and header limits.
func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10, // 16 KiB
	}
}

// NewHealthHandler exposes Kubernetes liveness (/healthz) and readiness (/readyz)
// probes with an RFC 9457 404 catch-all for unknown paths.
func NewHealthHandler(ready *atomic.Bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		paymos.WriteProblem(w, paymos.ProblemNotFound)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" || r.URL.RawPath != "" {
			paymos.WriteProblem(w, paymos.ProblemNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			paymos.WriteProblem(w, paymos.NewProblemDetails(
				http.StatusMethodNotAllowed,
				"method_not_allowed",
				"Method Not Allowed",
				"Only GET and HEAD requests are supported on /healthz.",
			))
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("ok\n"))
		}
	})

	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" || r.URL.RawPath != "" {
			paymos.WriteProblem(w, paymos.ProblemNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			paymos.WriteProblem(w, paymos.NewProblemDetails(
				http.StatusMethodNotAllowed,
				"method_not_allowed",
				"Method Not Allowed",
				"Only GET and HEAD requests are supported on /readyz.",
			))
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if ready == nil || !ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte("not ready\n"))
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("ok\n"))
		}
	})
	return mux
}

// NewMetricsHandler exposes Prometheus text exposition format metrics on /metrics
// with an RFC 9457 404 catch-all for unknown paths.
func NewMetricsHandler(metrics *Metrics) http.Handler {
	if metrics == nil {
		metrics = &Metrics{}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		paymos.WriteProblem(w, paymos.ProblemNotFound)
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" || r.URL.RawPath != "" {
			paymos.WriteProblem(w, paymos.ProblemNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			paymos.WriteProblem(w, paymos.NewProblemDetails(
				http.StatusMethodNotAllowed,
				"method_not_allowed",
				"Method Not Allowed",
				"Only GET and HEAD requests are supported on /metrics.",
			))
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(metrics.RenderPrometheus()))
		}
	})
	return mux
}

type targetParseStatus int

const (
	targetOK targetParseStatus = iota
	targetNotFound
	targetMalformed
)

// NewVerifyHandler exposes the fail-closed POST /verify (and POST /verify/{ns}/{name})
// Paymos webhook verification sidecar endpoint returning RFC 9457 Problem Details on error.
func NewVerifyHandler(store *EndpointStore, metrics *Metrics, nowFn func() time.Time) http.Handler {
	if store == nil {
		store = NewEndpointStore()
	}
	if metrics == nil {
		metrics = &Metrics{}
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ns, name, status := parseVerifyTarget(r)
		switch status {
		case targetNotFound:
			paymos.WriteProblem(w, paymos.ProblemNotFound)
			return
		case targetMalformed:
			metrics.IncWebhooksRejected()
			paymos.WriteProblem(w, paymos.ProblemBadTargetHeader)
			return
		}

		if r.Method != http.MethodPost {
			metrics.IncWebhooksRejected()
			w.Header().Set("Allow", http.MethodPost)
			paymos.WriteProblem(w, paymos.ProblemMethodNotAllowed)
			return
		}

		var (
			ep    ActiveEndpoint
			found bool
		)
		if ns != "" || name != "" {
			if !IsValidDNSLabel(ns) || !IsValidDNSSubdomain(name) {
				metrics.IncWebhooksRejected()
				paymos.WriteProblem(w, paymos.ProblemBadTargetHeader)
				return
			}
			ep, found = store.Get(ns, name)
		} else {
			ep, found = store.ResolveDefault()
		}

		if !found || !ep.VerifyEndpointEnabled {
			metrics.IncWebhooksRejected()
			paymos.WriteProblem(w, paymos.ProblemEndpointNotFound)
			return
		}
		if !ep.Ready || ep.PrimarySecret == "" {
			metrics.IncWebhooksRejected()
			paymos.WriteProblem(w, paymos.ProblemEndpointNotReady)
			return
		}

		maxBytes := ep.MaxBodyBytes
		if maxBytes < 1 || maxBytes > paymos.MaxWebhookPayloadBytes {
			maxBytes = paymos.MaxWebhookPayloadBytes
		}

		if r.ContentLength > maxBytes {
			metrics.IncWebhooksRejected()
			paymos.WriteProblem(w, paymos.ProblemPayloadTooLarge)
			return
		}

		// Pre-validate X-Webhook-Signature header syntax and timestamp replay window
		// BEFORE buffering request body bytes into memory (prevents unauthenticated DoS).
		sigValues := r.Header.Values(paymos.WebhookSignatureHeader)
		if len(sigValues) != 1 {
			metrics.IncWebhooksRejected()
			paymos.WriteProblem(w, paymos.ProblemInvalidSignature)
			return
		}
		parsedSig, err := paymos.ParseWebhookSignatureHeader(sigValues[0])
		if err != nil {
			metrics.IncWebhooksRejected()
			paymos.WriteProblem(w, paymos.ProblemInvalidSignature)
			return
		}
		nowUnix := nowFn().Unix()
		if nowUnix < 1 || nowUnix > paymos.MaxUnixTimestamp {
			metrics.IncWebhooksRejected()
			paymos.WriteProblem(w, paymos.ProblemInvalidSignature)
			return
		}
		age := nowUnix - parsedSig.Timestamp
		if age > ep.MaxAgeSeconds || -age > ep.MaxFutureSkewSeconds {
			metrics.IncWebhooksRejected()
			paymos.WriteProblem(w, paymos.ProblemInvalidSignature)
			return
		}

		var rawBody []byte
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			defer func() { _ = r.Body.Close() }()
			var readErr error
			rawBody, readErr = io.ReadAll(r.Body)
			if readErr != nil {
				metrics.IncWebhooksRejected()
				var maxErr *http.MaxBytesError
				if errors.As(readErr, &maxErr) {
					paymos.WriteProblem(w, paymos.ProblemPayloadTooLarge)
					return
				}
				paymos.WriteProblem(w, paymos.ProblemInvalidRequestBody)
				return
			}
			if int64(len(rawBody)) > maxBytes {
				metrics.IncWebhooksRejected()
				paymos.WriteProblem(w, paymos.ProblemPayloadTooLarge)
				return
			}
		}

		event, err := paymos.ConstructWebhookEvent(rawBody, sigValues[0], ep.PrimarySecret, paymos.VerifyOptions{
			PreviousSecret:       ep.PreviousSecret,
			MaxAgeSeconds:        paymos.Int64Ptr(ep.MaxAgeSeconds),
			MaxFutureSkewSeconds: paymos.Int64Ptr(ep.MaxFutureSkewSeconds),
			MaxPayloadBytes:      paymos.Int64Ptr(maxBytes),
			NowUnix:              paymos.Int64Ptr(nowUnix),
		})
		if err != nil {
			metrics.IncWebhooksRejected()
			var verErr *paymos.WebhookVerificationError
			if errors.As(err, &verErr) {
				if verErr.Reason == "payload_too_large" {
					paymos.WriteProblem(w, paymos.ProblemPayloadTooLarge)
					return
				}
				paymos.WriteProblem(w, paymos.ProblemInvalidSignature)
				return
			}
			paymos.WriteProblem(w, paymos.ProblemInvalidPayload)
			return
		}

		if len(ep.AllowedEventTypes) > 0 {
			if _, allowed := ep.AllowedEventTypes[event.EventType]; !allowed {
				metrics.IncWebhooksRejected()
				paymos.WriteProblem(w, paymos.ProblemEventTypeNotAllowed)
				return
			}
		}

		metrics.IncWebhooksVerified()
		payload, err := json.Marshal(VerifyResponse{
			Verified:          true,
			EventID:           event.EventID,
			EventType:         event.EventType,
			Version:           event.Version,
			OccurredAt:        event.OccurredAt,
			VerifiedTimestamp: event.VerifiedTimestamp,
			MatchedSecret:     event.MatchedSecret,
		})
		if err != nil {
			paymos.WriteProblem(w, paymos.NewProblemDetails(
				http.StatusInternalServerError,
				"internal_error",
				"Internal Server Error",
				"Unable to serialize verification result.",
			))
			return
		}

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set(HeaderVerified, "true")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})
}

func parseVerifyTarget(r *http.Request) (namespace, name string, status targetParseStatus) {
	p := r.URL.Path
	isVerifyRoute := p == "/verify" || strings.HasPrefix(p, "/verify/")
	if !isVerifyRoute {
		return "", "", targetNotFound
	}
	// Reject percent-encoded /verify paths (e.g., /verify/ns%2Fother/ep).
	if r.URL.RawPath != "" {
		return "", "", targetMalformed
	}

	nsVals := r.Header.Values(HeaderEndpointNamespace)
	nmVals := r.Header.Values(HeaderEndpointName)
	// Reject duplicate target headers to prevent header smuggling.
	if len(nsVals) > 1 || len(nmVals) > 1 {
		return "", "", targetMalformed
	}

	if p == "/verify" {
		if len(nsVals) == 0 && len(nmVals) == 0 {
			return "", "", targetOK
		}
		if len(nsVals) != 1 || len(nmVals) != 1 {
			return "", "", targetMalformed
		}
		ns := strings.TrimSpace(nsVals[0])
		nm := strings.TrimSpace(nmVals[0])
		if ns == "" || nm == "" {
			return "", "", targetMalformed
		}
		return ns, nm, targetOK
	}

	// Path form: /verify/{namespace}/{name} — must not combine with target headers.
	if len(nsVals) > 0 || len(nmVals) > 0 {
		return "", "", targetMalformed
	}
	rest := strings.TrimPrefix(p, "/verify/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		return "", "", targetNotFound
	}
	if parts[0] == "" || parts[1] == "" {
		return "", "", targetMalformed
	}
	return parts[0], parts[1], targetOK
}
