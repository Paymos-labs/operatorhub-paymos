// Package k8s implements a zero-dependency in-cluster Kubernetes REST client,
// PaymosWebhookEndpoint reconciler, Prometheus metrics registry, health probes,
// and optional webhook verification HTTP sidecar.
package k8s

import (
	"encoding/base64"
	"errors"
	"strings"
)

const (
	APIGroup                 = "payments.paymos.io"
	APIVersion               = "v1alpha1"
	CRDKind                  = "PaymosWebhookEndpoint"
	CRDPlural                = "paymoswebhookendpoints"
	DefaultSecretKey         = "webhook-secret"
	DefaultPreviousSecretKey = "previous-webhook-secret"

	ConditionReady       = "Ready"
	ConditionSecretValid = "SecretValid"
)

// ObjectMeta is the subset of Kubernetes ObjectMeta required by the operator.
type ObjectMeta struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace,omitempty"`
	UID             string            `json:"uid,omitempty"`
	ResourceVersion string            `json:"resourceVersion,omitempty"`
	Generation      int64             `json:"generation,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	Annotations     map[string]string `json:"annotations,omitempty"`
}

// SecretKeyReference points to a Kubernetes Secret in the same namespace.
type SecretKeyReference struct {
	// Name is the Kubernetes Secret name in the same namespace as the PaymosWebhookEndpoint.
	Name string `json:"name"`

	// SecretKey is the Secret data key holding the primary Paymos webhook secret
	// (defaults to "webhook-secret").
	SecretKey string `json:"secretKey,omitempty"`

	// PreviousSecretKey is the optional Secret data key holding the rotating
	// previous Paymos webhook secret (defaults to "previous-webhook-secret").
	PreviousSecretKey string `json:"previousSecretKey,omitempty"`
}

// PaymosWebhookEndpointSpec defines desired webhook verification settings.
type PaymosWebhookEndpointSpec struct {
	SecretRef             SecretKeyReference `json:"secretRef"`
	MaxAgeSeconds         *int64             `json:"maxAgeSeconds,omitempty"`
	MaxFutureSkewSeconds  *int64             `json:"maxFutureSkewSeconds,omitempty"`
	MaxBodyBytes          *int64             `json:"maxBodyBytes,omitempty"`
	AllowedEventTypes     []string           `json:"allowedEventTypes,omitempty"`
	VerifyEndpointEnabled *bool              `json:"verifyEndpointEnabled,omitempty"`
}

// Condition follows Kubernetes metav1.Condition conventions.
type Condition struct {
	Type               string `json:"type"`
	Status             string `json:"status"` // "True", "False", "Unknown"
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	LastTransitionTime string `json:"lastTransitionTime"`
	Reason             string `json:"reason"`
	Message            string `json:"message"`
}

// PaymosWebhookEndpointStatus reports non-sensitive reconciliation state.
// Secret values are NEVER written to status fields or condition messages.
type PaymosWebhookEndpointStatus struct {
	ObservedGeneration    int64       `json:"observedGeneration,omitempty"`
	Ready                 bool        `json:"ready"`
	HasPreviousSecret     bool        `json:"hasPreviousSecret"`
	SecretResourceVersion string      `json:"secretResourceVersion,omitempty"`
	LastValidatedTime     string      `json:"lastValidatedTime,omitempty"`
	Conditions            []Condition `json:"conditions,omitempty"`
}

// PaymosWebhookEndpoint is the payments.paymos.io/v1alpha1 custom resource.
type PaymosWebhookEndpoint struct {
	APIVersion string                      `json:"apiVersion"`
	Kind       string                      `json:"kind"`
	Metadata   ObjectMeta                  `json:"metadata"`
	Spec       PaymosWebhookEndpointSpec   `json:"spec"`
	Status     PaymosWebhookEndpointStatus `json:"status,omitempty"`
}

// ListMeta holds Kubernetes list pagination metadata.
type ListMeta struct {
	ResourceVersion string `json:"resourceVersion,omitempty"`
	Continue        string `json:"continue,omitempty"`
}

// PaymosWebhookEndpointList is the Kubernetes list wrapper for PaymosWebhookEndpoint.
type PaymosWebhookEndpointList struct {
	APIVersion string                  `json:"apiVersion"`
	Kind       string                  `json:"kind"`
	Metadata   ListMeta                `json:"metadata,omitempty"`
	Items      []PaymosWebhookEndpoint `json:"items"`
}

// Secret is the minimal Kubernetes core Secret wire representation.
type Secret struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   ObjectMeta        `json:"metadata"`
	Type       string            `json:"type,omitempty"`
	Data       map[string]string `json:"data,omitempty"`
}

// DecodeSecretKey base64-decodes a key from a Kubernetes Secret without ever
// returning secret content in error strings.
func DecodeSecretKey(secret *Secret, key string) (string, bool, error) {
	if secret == nil || len(secret.Data) == 0 {
		return "", false, nil
	}
	encoded, ok := secret.Data[key]
	if !ok {
		return "", false, nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", true, errors.New("secret key value is not valid base64")
	}
	return string(raw), true, nil
}

// IsValidDNSLabel checks RFC 1123 Kubernetes DNS label syntax (namespaces).
func IsValidDNSLabel(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' {
			return false
		}
		if (i == 0 || i == len(s)-1) && !isAlphaNum {
			return false
		}
	}
	return true
}

// IsValidDNSSubdomain checks RFC 1123 Kubernetes DNS subdomain syntax (Secrets, CR names).
func IsValidDNSSubdomain(s string) bool {
	if len(s) < 1 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !IsValidDNSLabel(label) {
			return false
		}
	}
	return true
}

// IsValidSecretDataKey checks Kubernetes Secret data key syntax ([-._a-zA-Z0-9]+).
func IsValidSecretDataKey(s string) bool {
	if len(s) < 1 || len(s) > 253 {
		return false
	}
	if s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}
