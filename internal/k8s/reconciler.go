package k8s

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Paymos-labs/operatorhub-paymos/internal/paymos"
)

// Metrics tracks Prometheus-compatible operator telemetry using lock-free atomics.
type Metrics struct {
	reconcilesTotal       atomic.Uint64
	reconcileErrorsTotal  atomic.Uint64
	webhooksVerifiedTotal atomic.Uint64
	webhooksRejectedTotal atomic.Uint64
	endpointsTotal        atomic.Int64
	endpointsReady        atomic.Int64
}

func (m *Metrics) IncReconciles()       { m.reconcilesTotal.Add(1) }
func (m *Metrics) IncReconcileErrors()  { m.reconcileErrorsTotal.Add(1) }
func (m *Metrics) IncWebhooksVerified() { m.webhooksVerifiedTotal.Add(1) }
func (m *Metrics) IncWebhooksRejected() { m.webhooksRejectedTotal.Add(1) }

func (m *Metrics) SetEndpoints(total, ready int64) {
	m.endpointsTotal.Store(total)
	m.endpointsReady.Store(ready)
}

func (m *Metrics) ReconcilesTotal() uint64       { return m.reconcilesTotal.Load() }
func (m *Metrics) ReconcileErrorsTotal() uint64  { return m.reconcileErrorsTotal.Load() }
func (m *Metrics) WebhooksVerifiedTotal() uint64 { return m.webhooksVerifiedTotal.Load() }
func (m *Metrics) WebhooksRejectedTotal() uint64 { return m.webhooksRejectedTotal.Load() }

// RenderPrometheus formats all operator metrics in Prometheus text exposition format 0.0.4.
func (m *Metrics) RenderPrometheus() string {
	var b strings.Builder
	b.WriteString("# HELP paymos_webhook_operator_reconciles_total Total PaymosWebhookEndpoint reconciliations performed.\n")
	b.WriteString("# TYPE paymos_webhook_operator_reconciles_total counter\n")
	fmt.Fprintf(&b, "paymos_webhook_operator_reconciles_total %d\n", m.reconcilesTotal.Load())

	b.WriteString("# HELP paymos_webhook_operator_reconcile_errors_total Total PaymosWebhookEndpoint reconciliation errors.\n")
	b.WriteString("# TYPE paymos_webhook_operator_reconcile_errors_total counter\n")
	fmt.Fprintf(&b, "paymos_webhook_operator_reconcile_errors_total %d\n", m.reconcileErrorsTotal.Load())

	b.WriteString("# HELP paymos_webhook_operator_webhooks_verified_total Total Paymos webhooks verified successfully.\n")
	b.WriteString("# TYPE paymos_webhook_operator_webhooks_verified_total counter\n")
	fmt.Fprintf(&b, "paymos_webhook_operator_webhooks_verified_total %d\n", m.webhooksVerifiedTotal.Load())

	b.WriteString("# HELP paymos_webhook_operator_webhooks_rejected_total Total Paymos webhooks rejected by verification.\n")
	b.WriteString("# TYPE paymos_webhook_operator_webhooks_rejected_total counter\n")
	fmt.Fprintf(&b, "paymos_webhook_operator_webhooks_rejected_total %d\n", m.webhooksRejectedTotal.Load())

	b.WriteString("# HELP paymos_webhook_operator_endpoints_total Current number of managed PaymosWebhookEndpoint resources.\n")
	b.WriteString("# TYPE paymos_webhook_operator_endpoints_total gauge\n")
	fmt.Fprintf(&b, "paymos_webhook_operator_endpoints_total %d\n", m.endpointsTotal.Load())

	b.WriteString("# HELP paymos_webhook_operator_endpoints_ready Current number of Ready PaymosWebhookEndpoint resources.\n")
	b.WriteString("# TYPE paymos_webhook_operator_endpoints_ready gauge\n")
	fmt.Fprintf(&b, "paymos_webhook_operator_endpoints_ready %d\n", m.endpointsReady.Load())
	return b.String()
}

// ActiveEndpoint holds validated, in-memory verification configuration for one CR.
type ActiveEndpoint struct {
	Namespace             string
	Name                  string
	Ready                 bool
	VerifyEndpointEnabled bool
	PrimarySecret         string
	PreviousSecret        string
	MaxAgeSeconds         int64
	MaxFutureSkewSeconds  int64
	MaxBodyBytes          int64
	AllowedEventTypes     map[string]struct{}
}

// EndpointStore stores reconciled PaymosWebhookEndpoint configurations safely across goroutines.
type EndpointStore struct {
	mu        sync.RWMutex
	endpoints map[string]ActiveEndpoint
}

// NewEndpointStore initializes an empty thread-safe EndpointStore.
func NewEndpointStore() *EndpointStore {
	return &EndpointStore{
		endpoints: make(map[string]ActiveEndpoint),
	}
}

// EndpointKey formats the canonical namespaced key "namespace/name".
func EndpointKey(namespace, name string) string {
	return namespace + "/" + name
}

// ReplaceAll atomically swaps the store's active endpoint snapshot.
func (s *EndpointStore) ReplaceAll(next map[string]ActiveEndpoint) {
	cp := make(map[string]ActiveEndpoint, len(next))
	for k, v := range next {
		cp[k] = v
	}
	s.mu.Lock()
	s.endpoints = cp
	s.mu.Unlock()
}

// Upsert inserts or updates a single active endpoint (useful for tests).
func (s *EndpointStore) Upsert(ep ActiveEndpoint) {
	s.mu.Lock()
	s.endpoints[EndpointKey(ep.Namespace, ep.Name)] = ep
	s.mu.Unlock()
}

// Get retrieves an endpoint by namespace and name.
func (s *EndpointStore) Get(namespace, name string) (ActiveEndpoint, bool) {
	s.mu.RLock()
	ep, ok := s.endpoints[EndpointKey(namespace, name)]
	s.mu.RUnlock()
	return ep, ok
}

// ResolveDefault returns the sole enabled endpoint when no explicit target was
// requested. Returns found=false when zero or multiple endpoints exist (fail-closed).
func (s *EndpointStore) ResolveDefault() (ActiveEndpoint, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var (
		chosen ActiveEndpoint
		count  int
	)
	for _, ep := range s.endpoints {
		if !ep.VerifyEndpointEnabled {
			continue
		}
		chosen = ep
		count++
		if count > 1 {
			return ActiveEndpoint{}, false
		}
	}
	if count == 1 {
		return chosen, true
	}
	return ActiveEndpoint{}, false
}

// ParseWatchNamespaces parses WATCH_NAMESPACE / OLM olm.targetNamespaces into
// unique target namespaces. Empty input returns [""] (watch all namespaces).
func ParseWatchNamespaces(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{""}, nil
	}
	seen := make(map[string]struct{})
	var namespaces []string
	for _, part := range strings.Split(trimmed, ",") {
		ns := strings.TrimSpace(part)
		if ns == "" {
			continue
		}
		if !IsValidDNSLabel(ns) {
			return nil, fmt.Errorf("invalid watch namespace %q", ns)
		}
		if _, dup := seen[ns]; !dup {
			seen[ns] = struct{}{}
			namespaces = append(namespaces, ns)
		}
	}
	if len(namespaces) == 0 {
		return []string{""}, nil
	}
	slices.Sort(namespaces)
	return namespaces, nil
}

// Reconciler reconciles PaymosWebhookEndpoint CRs and referenced Kubernetes Secrets.
type Reconciler struct {
	client     ClusterClient
	store      *EndpointStore
	metrics    *Metrics
	logger     *slog.Logger
	namespaces []string
	now        func() time.Time
}

// NewReconciler constructs a Reconciler for the given namespaces.
func NewReconciler(client ClusterClient, store *EndpointStore, metrics *Metrics, logger *slog.Logger, namespaces []string) *Reconciler {
	if store == nil {
		store = NewEndpointStore()
	}
	if metrics == nil {
		metrics = &Metrics{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	if len(namespaces) == 0 {
		namespaces = []string{""}
	}
	return &Reconciler{
		client:     client,
		store:      store,
		metrics:    metrics,
		logger:     logger,
		namespaces: append([]string(nil), namespaces...),
		now:        time.Now,
	}
}

// Run executes ReconcileOnce immediately and then on each interval until ctx is cancelled.
func (r *Reconciler) Run(ctx context.Context, interval time.Duration) {
	if interval < time.Second {
		interval = 15 * time.Second
	}
	if err := r.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
		r.logger.Warn("initial reconcile completed with error", "error", paymos.RedactSecrets(err.Error()))
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
				r.logger.Warn("reconcile pass completed with error", "error", paymos.RedactSecrets(err.Error()))
			}
		}
	}
}

// ReconcileOnce lists and reconciles all PaymosWebhookEndpoint CRs in watched namespaces.
func (r *Reconciler) ReconcileOnce(ctx context.Context) error {
	nextStore := make(map[string]ActiveEndpoint)
	var (
		totalCount int64
		readyCount int64
		firstErr   error
		allListed  = true
	)

	for _, ns := range r.namespaces {
		items, err := r.client.ListEndpoints(ctx, ns)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				// CRD not yet established or namespace empty — degrade gracefully without crashing.
				r.logger.Info("PaymosWebhookEndpoint CRD not yet available; waiting", "namespace", ns)
				continue
			}
			allListed = false
			r.metrics.IncReconcileErrors()
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		for i := range items {
			ep := items[i]
			totalCount++
			active, recErr := r.reconcileEndpoint(ctx, &ep)
			nextStore[EndpointKey(ep.Metadata.Namespace, ep.Metadata.Name)] = active
			if active.Ready {
				readyCount++
			}
			if recErr != nil && firstErr == nil {
				firstErr = recErr
			}
		}
	}

	if allListed {
		r.store.ReplaceAll(nextStore)
		r.metrics.SetEndpoints(totalCount, readyCount)
	}
	return firstErr
}

func (r *Reconciler) reconcileEndpoint(ctx context.Context, ep *PaymosWebhookEndpoint) (ActiveEndpoint, error) {
	r.metrics.IncReconciles()

	nowRFC3339 := r.now().UTC().Format(time.RFC3339)
	verifyEnabled := true
	if ep.Spec.VerifyEndpointEnabled != nil {
		verifyEnabled = *ep.Spec.VerifyEndpointEnabled
	}

	active := ActiveEndpoint{
		Namespace:             ep.Metadata.Namespace,
		Name:                  ep.Metadata.Name,
		Ready:                 false,
		VerifyEndpointEnabled: verifyEnabled,
		MaxAgeSeconds:         paymos.DefaultMaxAgeSeconds,
		MaxFutureSkewSeconds:  paymos.DefaultMaxFutureSkewSeconds,
		MaxBodyBytes:          paymos.MaxWebhookPayloadBytes,
	}

	newStatus := PaymosWebhookEndpointStatus{
		ObservedGeneration: ep.Metadata.Generation,
		Ready:              false,
		HasPreviousSecret:  false,
		LastValidatedTime:  nowRFC3339,
	}

	// 1. Validate spec fields fail-closed.
	secretKey := ep.Spec.SecretRef.SecretKey
	if secretKey == "" {
		secretKey = DefaultSecretKey
	}
	prevSecretKey := ep.Spec.SecretRef.PreviousSecretKey
	if prevSecretKey == "" {
		prevSecretKey = DefaultPreviousSecretKey
	}

	if !IsValidDNSSubdomain(ep.Spec.SecretRef.Name) {
		return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "InvalidSpec", "spec.secretRef.name must be a valid Kubernetes Secret name.")
	}
	if !IsValidSecretDataKey(secretKey) || !IsValidSecretDataKey(prevSecretKey) {
		return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "InvalidSpec", "spec.secretRef key names must be valid Kubernetes Secret data keys.")
	}
	if prevSecretKey == secretKey {
		return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "InvalidSpec", "spec.secretRef.previousSecretKey must differ from spec.secretRef.secretKey.")
	}

	if ep.Spec.MaxAgeSeconds != nil {
		if *ep.Spec.MaxAgeSeconds < paymos.MinWebhookWindowSeconds || *ep.Spec.MaxAgeSeconds > paymos.MaxWebhookWindowSeconds {
			return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "InvalidSpec", "spec.maxAgeSeconds must be between 0 and 86400.")
		}
		active.MaxAgeSeconds = *ep.Spec.MaxAgeSeconds
	}
	if ep.Spec.MaxFutureSkewSeconds != nil {
		if *ep.Spec.MaxFutureSkewSeconds < paymos.MinWebhookWindowSeconds || *ep.Spec.MaxFutureSkewSeconds > paymos.MaxWebhookWindowSeconds {
			return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "InvalidSpec", "spec.maxFutureSkewSeconds must be between 0 and 86400.")
		}
		active.MaxFutureSkewSeconds = *ep.Spec.MaxFutureSkewSeconds
	}
	if ep.Spec.MaxBodyBytes != nil {
		if *ep.Spec.MaxBodyBytes < 1 || *ep.Spec.MaxBodyBytes > paymos.MaxWebhookPayloadBytes {
			return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "InvalidSpec", "spec.maxBodyBytes must be between 1 and 1048576.")
		}
		active.MaxBodyBytes = *ep.Spec.MaxBodyBytes
	}
	if len(ep.Spec.AllowedEventTypes) > 0 {
		allowed := make(map[string]struct{}, len(ep.Spec.AllowedEventTypes))
		for _, evt := range ep.Spec.AllowedEventTypes {
			if !paymos.IsWebhookEventType(evt) {
				return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "InvalidEventTypes", "spec.allowedEventTypes contains an unsupported Paymos webhook event type.")
			}
			allowed[evt] = struct{}{}
		}
		active.AllowedEventTypes = allowed
	}

	// 2. Fetch referenced Kubernetes Secret strictly within the SAME namespace.
	sec, err := r.client.GetSecret(ctx, ep.Metadata.Namespace, ep.Spec.SecretRef.Name)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "SecretNotFound", "Referenced Kubernetes Secret was not found in the endpoint namespace.")
		}
		r.metrics.IncReconcileErrors()
		return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "SecretFetchError", "Failed to read referenced Kubernetes Secret from the API server.")
	}
	newStatus.SecretResourceVersion = sec.Metadata.ResourceVersion

	// 3. Decode and validate primary webhook secret (never echo secret values!).
	primarySecret, foundPrimary, err := DecodeSecretKey(sec, secretKey)
	if err != nil {
		return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "InvalidSecretEncoding", "Primary webhook secret key could not be decoded from Kubernetes Secret data.")
	}
	if !foundPrimary {
		return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "SecretKeyMissing", fmt.Sprintf("Required key %q is missing from referenced Kubernetes Secret.", secretKey))
	}
	if err := paymos.ValidateWebhookSecret(primarySecret); err != nil {
		return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "InvalidSecretFormat", fmt.Sprintf("Key %q failed Paymos webhook secret validation.", secretKey))
	}

	// 4. Decode and validate optional previous webhook secret for zero-downtime rotation.
	prevSecret, foundPrev, err := DecodeSecretKey(sec, prevSecretKey)
	if err != nil {
		return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "InvalidSecretEncoding", "Previous webhook secret key could not be decoded from Kubernetes Secret data.")
	}
	if foundPrev && prevSecret != "" {
		if err := paymos.ValidateWebhookSecret(prevSecret); err != nil {
			return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, false, "InvalidPreviousSecretFormat", fmt.Sprintf("Optional key %q failed Paymos webhook secret validation.", prevSecretKey))
		}
		active.PreviousSecret = prevSecret
		newStatus.HasPreviousSecret = true
	}

	active.PrimarySecret = primarySecret
	active.Ready = true
	newStatus.Ready = true

	msg := "Webhook signing secret validated and active."
	if newStatus.HasPreviousSecret {
		msg = "Primary and rotating previous webhook signing secrets validated and active."
	}
	return r.finalizeStatus(ctx, ep, active, newStatus, nowRFC3339, true, "Ready", msg)
}

func (r *Reconciler) finalizeStatus(
	ctx context.Context,
	ep *PaymosWebhookEndpoint,
	active ActiveEndpoint,
	newStatus PaymosWebhookEndpointStatus,
	nowRFC3339 string,
	ready bool,
	reason, message string,
) (ActiveEndpoint, error) {
	statusStr := "False"
	if ready {
		statusStr = "True"
	}

	// Defense in depth: ensure no secret material ever enters status condition messages.
	safeMessage := paymos.RedactSecrets(message, active.PrimarySecret, active.PreviousSecret)

	newStatus.Conditions = []Condition{
		buildCondition(ep.Status.Conditions, ConditionReady, statusStr, ep.Metadata.Generation, nowRFC3339, reason, safeMessage),
		buildCondition(ep.Status.Conditions, ConditionSecretValid, statusStr, ep.Metadata.Generation, nowRFC3339, reason, safeMessage),
	}

	if statusMateriallyChanged(ep.Status, newStatus) {
		updated := *ep
		updated.Status = newStatus
		if err := r.client.UpdateEndpointStatus(ctx, &updated); err != nil {
			r.metrics.IncReconcileErrors()
			r.logger.Warn("failed to update PaymosWebhookEndpoint status",
				"namespace", ep.Metadata.Namespace,
				"name", ep.Metadata.Name,
				"error", paymos.RedactSecrets(err.Error()),
			)
			return active, err
		}
	}

	r.logger.Info("reconciled PaymosWebhookEndpoint",
		"namespace", ep.Metadata.Namespace,
		"name", ep.Metadata.Name,
		"ready", ready,
		"reason", reason,
		"hasPreviousSecret", newStatus.HasPreviousSecret,
	)
	return active, nil
}

func buildCondition(existing []Condition, condType, status string, generation int64, nowRFC3339, reason, message string) Condition {
	transitionTime := nowRFC3339
	for _, c := range existing {
		if c.Type == condType && c.Status == status && c.LastTransitionTime != "" {
			transitionTime = c.LastTransitionTime
			break
		}
	}
	return Condition{
		Type:               condType,
		Status:             status,
		ObservedGeneration: generation,
		LastTransitionTime: transitionTime,
		Reason:             reason,
		Message:            message,
	}
}

func statusMateriallyChanged(prev, next PaymosWebhookEndpointStatus) bool {
	if prev.ObservedGeneration != next.ObservedGeneration ||
		prev.Ready != next.Ready ||
		prev.HasPreviousSecret != next.HasPreviousSecret ||
		prev.SecretResourceVersion != next.SecretResourceVersion ||
		len(prev.Conditions) != len(next.Conditions) {
		return true
	}
	for i := range next.Conditions {
		p := prev.Conditions[i]
		n := next.Conditions[i]
		if p.Type != n.Type ||
			p.Status != n.Status ||
			p.ObservedGeneration != n.ObservedGeneration ||
			p.Reason != n.Reason ||
			p.Message != n.Message {
			return true
		}
	}
	return false
}
