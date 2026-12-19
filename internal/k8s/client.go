package k8s

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Paymos-labs/operatorhub-paymos/internal/paymos"
)

const (
	serviceAccountTokenPath     = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	serviceAccountCAPath        = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	serviceAccountNamespacePath = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

	operatorUserAgent   = "paymos-webhook-operator/1.0.0"
	k8sTokenAuthPrefix  = "Bearer "
	maxK8sResponseBytes = int64(4 << 20) // 4 MiB
	maxListPages        = 100
	tokenRefreshWindow  = 60 * time.Second
)

// ErrNotFound indicates a Kubernetes API 404 Not Found response.
var ErrNotFound = errors.New("kubernetes resource not found")

// ClusterClient abstracts the Kubernetes API operations used by the reconciler.
type ClusterClient interface {
	ListEndpoints(ctx context.Context, namespace string) ([]PaymosWebhookEndpoint, error)
	GetSecret(ctx context.Context, namespace, name string) (*Secret, error)
	UpdateEndpointStatus(ctx context.Context, ep *PaymosWebhookEndpoint) error
}

// HTTPClient communicates directly with the Kubernetes API server over HTTPS
// using Go stdlib only and projected ServiceAccount credentials.
type HTTPClient struct {
	baseURL    string
	httpClient *http.Client

	tokenMu        sync.RWMutex
	token          string
	tokenFile      string
	tokenRefreshed time.Time
}

// NewInClusterClient builds an authenticated HTTPS client from standard
// Kubernetes in-cluster ServiceAccount files and environment variables.
func NewInClusterClient() (*HTTPClient, error) {
	return NewInClusterClientFromPaths(
		os.Getenv("KUBERNETES_SERVICE_HOST"),
		os.Getenv("KUBERNETES_SERVICE_PORT"),
		serviceAccountTokenPath,
		serviceAccountCAPath,
	)
}

// NewInClusterClientFromPaths builds an in-cluster client from explicit host,
// port, token file, and CA bundle file paths (facilitating deterministic tests).
func NewInClusterClientFromPaths(host, port, tokenPath, caPath string) (*HTTPClient, error) {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSpace(host[1 : len(host)-1])
	}
	port = strings.TrimSpace(port)
	if host == "" || port == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be set")
	}
	if !isValidNumericPort(port) {
		return nil, errors.New("KUBERNETES_SERVICE_PORT must be a numeric port between 1 and 65535")
	}

	tokenBytes, err := os.ReadFile(tokenPath)
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount token: %w", err)
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return nil, errors.New("serviceaccount token file is empty")
	}

	caBytes, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount ca.crt: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, errors.New("failed to parse serviceaccount ca.crt PEM certificates")
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		},
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
	}

	return &HTTPClient{
		baseURL: "https://" + net.JoinHostPort(host, port),
		httpClient: &http.Client{
			Transport:     transport,
			Timeout:       20 * time.Second,
			CheckRedirect: refuseRedirects,
		},
		token:          token,
		tokenFile:      tokenPath,
		tokenRefreshed: time.Now(),
	}, nil
}

// NewHTTPClient creates a Kubernetes REST client with an explicit base URL,
// ServiceAccount token, and http.Client (for testing or custom transports).
func NewHTTPClient(baseURL, token string, client *http.Client) (*HTTPClient, error) {
	trimmedURL := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmedURL == "" {
		return nil, errors.New("kubernetes baseURL must not be empty")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("kubernetes serviceaccount token must not be empty")
	}
	var safeClient http.Client
	if client != nil {
		safeClient = *client
	} else {
		safeClient = http.Client{Timeout: 20 * time.Second}
	}
	safeClient.CheckRedirect = refuseRedirects
	return &HTTPClient{
		baseURL:    trimmedURL,
		httpClient: &safeClient,
		token:      strings.TrimSpace(token),
	}, nil
}

func refuseRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func isValidNumericPort(raw string) bool {
	if len(raw) == 0 || len(raw) > 5 || raw[0] == '0' {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(raw)
	return err == nil && n >= 1 && n <= 65535
}

// ReadInClusterNamespace returns the pod's namespace from the mounted
// ServiceAccount namespace file, or empty string if unavailable.
func ReadInClusterNamespace() string {
	raw, err := os.ReadFile(serviceAccountNamespacePath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (c *HTTPClient) currentToken() string {
	c.tokenMu.RLock()
	tok := c.token
	file := c.tokenFile
	refreshed := c.tokenRefreshed
	c.tokenMu.RUnlock()

	if file == "" || time.Since(refreshed) < tokenRefreshWindow {
		return tok
	}

	raw, err := os.ReadFile(file)
	if err != nil {
		return tok
	}
	updated := strings.TrimSpace(string(raw))
	if updated == "" {
		return tok
	}

	c.tokenMu.Lock()
	c.token = updated
	c.tokenRefreshed = time.Now()
	c.tokenMu.Unlock()
	return updated
}

// ListEndpoints lists PaymosWebhookEndpoint CRs in namespace (or across all
// namespaces when namespace is empty), following Kubernetes metadata.continue pagination.
func (c *HTTPClient) ListEndpoints(ctx context.Context, namespace string) ([]PaymosWebhookEndpoint, error) {
	var basePath string
	if namespace == "" {
		basePath = strings.Join([]string{"", "apis", APIGroup, APIVersion, CRDPlural}, "/")
	} else {
		if !IsValidDNSLabel(namespace) {
			return nil, errors.New("invalid namespace name")
		}
		basePath = strings.Join([]string{"", "apis", APIGroup, APIVersion, "namespaces", url.PathEscape(namespace), CRDPlural}, "/")
	}

	var (
		allItems      []PaymosWebhookEndpoint
		continueToken string
		seenTokens    = make(map[string]struct{})
	)

	for page := 0; page < maxListPages; page++ {
		reqPath := basePath
		if continueToken != "" {
			reqPath = basePath + "?continue=" + url.QueryEscape(continueToken)
		}
		var list PaymosWebhookEndpointList
		if err := c.doJSON(ctx, http.MethodGet, reqPath, nil, &list); err != nil {
			return nil, err
		}
		allItems = append(allItems, list.Items...)
		nextToken := strings.TrimSpace(list.Metadata.Continue)
		if nextToken == "" {
			return allItems, nil
		}
		if _, dup := seenTokens[nextToken]; dup {
			return nil, errors.New("kubernetes list returned a repeated continue pagination token")
		}
		seenTokens[nextToken] = struct{}{}
		continueToken = nextToken
	}

	return nil, errors.New("kubernetes list exceeded maximum pagination page limit")
}

// GetSecret reads a Kubernetes Secret from namespace by name.
func (c *HTTPClient) GetSecret(ctx context.Context, namespace, name string) (*Secret, error) {
	if !IsValidDNSLabel(namespace) || !IsValidDNSSubdomain(name) {
		return nil, errors.New("invalid secret namespace or name")
	}
	secretPath := strings.Join([]string{"", "api", "v1", "namespaces", url.PathEscape(namespace), "secrets", url.PathEscape(name)}, "/")
	var sec Secret
	if err := c.doJSON(ctx, http.MethodGet, secretPath, nil, &sec); err != nil {
		return nil, err
	}
	return &sec, nil
}

// UpdateEndpointStatus updates the /status subresource of a PaymosWebhookEndpoint.
func (c *HTTPClient) UpdateEndpointStatus(ctx context.Context, ep *PaymosWebhookEndpoint) error {
	if ep == nil || !IsValidDNSLabel(ep.Metadata.Namespace) || !IsValidDNSSubdomain(ep.Metadata.Name) {
		return errors.New("invalid endpoint metadata for status update")
	}
	statusPath := strings.Join([]string{
		"",
		"apis",
		APIGroup,
		APIVersion,
		"namespaces",
		url.PathEscape(ep.Metadata.Namespace),
		CRDPlural,
		url.PathEscape(ep.Metadata.Name),
		"status",
	}, "/")

	payload := PaymosWebhookEndpoint{
		APIVersion: APIGroup + "/" + APIVersion,
		Kind:       CRDKind,
		Metadata: ObjectMeta{
			Name:            ep.Metadata.Name,
			Namespace:       ep.Metadata.Namespace,
			ResourceVersion: ep.Metadata.ResourceVersion,
		},
		Status: ep.Status,
	}
	return c.doJSON(ctx, http.MethodPut, statusPath, payload, nil)
}

func (c *HTTPClient) doJSON(ctx context.Context, method, reqPath string, reqBody any, dst any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal kubernetes request: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+reqPath, bodyReader)
	if err != nil {
		return fmt.Errorf("build kubernetes request: %w", err)
	}
	tok := c.currentToken()
	req.Header.Set("Authorization", k8sTokenAuthPrefix+tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", operatorUserAgent)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("kubernetes API %s %s failed: %s", method, reqPath, paymos.RedactSecrets(err.Error(), tok))
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxK8sResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read kubernetes API response: %w", err)
	}
	if int64(len(raw)) > maxK8sResponseBytes {
		return errors.New("kubernetes API response exceeded 4 MiB safety limit")
	}

	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("kubernetes API %s %s returned HTTP %d", method, reqPath, resp.StatusCode)
	}

	if dst != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("decode kubernetes API response: %w", err)
		}
	}
	return nil
}
