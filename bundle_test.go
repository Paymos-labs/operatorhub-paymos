package operatorhub_test

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Paymos-labs/operatorhub-paymos/internal/paymos"
)

func TestZeroExternalDependencies(t *testing.T) {
	raw, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, "module github.com/Paymos-labs/operatorhub-paymos") {
		t.Fatalf("unexpected module path in go.mod: %s", text)
	}
	if strings.Contains(text, "require ") || strings.Contains(text, "require(") {
		t.Fatalf("go.mod must have zero third-party module dependencies:\n%s", text)
	}
}

func TestOLMBundleManifestsAndSecurityContext(t *testing.T) {
	// 1. bundle/ci.yaml
	ciRaw, err := os.ReadFile(filepath.Join("bundle", "ci.yaml"))
	if err != nil {
		t.Fatalf("read bundle/ci.yaml: %v", err)
	}
	ciText := string(ciRaw)
	for _, want := range []string{"reviewers:", "- paymos-dev", "updateGraph: semver-mode"} {
		if !strings.Contains(ciText, want) {
			t.Fatalf("bundle/ci.yaml missing %q", want)
		}
	}

	// 2. bundle/1.0.0/metadata/annotations.yaml
	annRaw, err := os.ReadFile(filepath.Join("bundle", "1.0.0", "metadata", "annotations.yaml"))
	if err != nil {
		t.Fatalf("read annotations.yaml: %v", err)
	}
	annText := string(annRaw)
	for _, want := range []string{
		"operators.operatorframework.io.bundle.mediatype.v1: registry+v1",
		"operators.operatorframework.io.bundle.manifests.v1: manifests/",
		"operators.operatorframework.io.bundle.metadata.v1: metadata/",
		"operators.operatorframework.io.bundle.package.v1: paymos-webhook-operator",
		"operators.operatorframework.io.bundle.channels.v1: alpha",
		"operators.operatorframework.io.bundle.channel.default.v1: alpha",
	} {
		if !strings.Contains(annText, want) {
			t.Fatalf("annotations.yaml missing %q", want)
		}
	}

	// 3. CRD manifest
	crdRaw, err := os.ReadFile(filepath.Join("bundle", "1.0.0", "manifests", "payments.paymos.io_paymoswebhookendpoints.yaml"))
	if err != nil {
		t.Fatalf("read CRD: %v", err)
	}
	crdText := string(crdRaw)
	for _, want := range []string{
		"apiVersion: apiextensions.k8s.io/v1",
		"kind: CustomResourceDefinition",
		"name: paymoswebhookendpoints.payments.paymos.io",
		"group: payments.paymos.io",
		"kind: PaymosWebhookEndpoint",
		"subresources:",
		"status: {}",
	} {
		if !strings.Contains(crdText, want) {
			t.Fatalf("CRD missing %q", want)
		}
	}
	// Ensure all 18 canonical Paymos webhook event types are listed in CRD OpenAPI enum.
	for _, evt := range paymos.WebhookEventTypes() {
		if !strings.Contains(crdText, "- "+evt) {
			t.Fatalf("CRD schema enum missing canonical webhook event %q", evt)
		}
	}

	// 4. ClusterServiceVersion manifest
	csvRaw, err := os.ReadFile(filepath.Join("bundle", "1.0.0", "manifests", "paymos-webhook-operator.clusterserviceversion.yaml"))
	if err != nil {
		t.Fatalf("read CSV: %v", err)
	}
	csvText := string(csvRaw)
	for _, want := range []string{
		"apiVersion: operators.coreos.com/v1alpha1",
		"kind: ClusterServiceVersion",
		"name: paymos-webhook-operator.v1.0.0",
		"capabilities: Basic Install",
		"categories: Integration & Delivery",
		"containerImage: quay.io/paymoslabs/paymos-webhook-operator:1.0.0",
		"repository: https://github.com/Paymos-labs/operatorhub-paymos",
		"support: Paymos Labs",
		"mediatype: image/svg+xml",
		"email: support@paymos.io",
		"name: Paymos Labs",
		"url: https://paymos.io",
		"url: https://paymos.io/docs/webhooks/verify",
		"url: https://paymos.io/docs/overview",
		"url: https://paymos.io/docs/supported-currencies",
		"permissions:",
		"runAsNonRoot: true",
		"allowPrivilegeEscalation: false",
		"readOnlyRootFilesystem: true",
		"type: RuntimeDefault",
		"- ALL",
		"path: /healthz",
		"path: /readyz",
		"port: 8081",
		"image: quay.io/paymoslabs/paymos-webhook-operator:1.0.0",
		"version: 1.0.0",
	} {
		if !strings.Contains(csvText, want) {
			t.Fatalf("CSV missing %q", want)
		}
	}

	// HIGH-5 & LOW-5: Least-privilege namespace-scoped RBAC and OpenShift SCC portability.
	for _, forbidden := range []string{
		"clusterPermissions:",
		"- events",
		"runAsUser:",
		"runAsGroup:",
	} {
		if strings.Contains(csvText, forbidden) {
			t.Fatalf("CSV must not contain %q (least-privilege RBAC / OpenShift SCC portability)", forbidden)
		}
	}
	secretsBlockRe := regexp.MustCompile(`(?s)- secrets\r?\n\s+verbs:\r?\n((?:\s+- [a-z]+\r?\n)+)`)
	secretsMatch := secretsBlockRe.FindStringSubmatch(csvText)
	if len(secretsMatch) < 2 || strings.TrimSpace(secretsMatch[1]) != "- get" {
		t.Fatalf("core/secrets RBAC verbs must be strictly [get], got: %q", secretsMatch)
	}
	statusBlockRe := regexp.MustCompile(`(?s)- paymoswebhookendpoints/status\r?\n\s+verbs:\r?\n((?:\s+- [a-z]+\r?\n)+)`)
	statusMatch := statusBlockRe.FindStringSubmatch(csvText)
	if len(statusMatch) < 2 || strings.Contains(statusMatch[1], "- patch") || !strings.Contains(statusMatch[1], "- get") || !strings.Contains(statusMatch[1], "- update") {
		t.Fatalf("paymoswebhookendpoints/status RBAC verbs must be strictly [get, update], got: %q", statusMatch)
	}

	// LOW-5: Verify CI workflow pins operator-sdk SHA-256 checksum.
	ciWorkflowRaw, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read .github/workflows/ci.yml: %v", err)
	}
	ciWorkflowText := string(ciWorkflowRaw)
	if !strings.Contains(ciWorkflowText, "28fc8298a3202cb61fcae941e607f1cab705c9595ca9a7cf2d6d9f54a6b34641") || !strings.Contains(ciWorkflowText, "sha256sum -c") {
		t.Fatalf("CI workflow must verify operator-sdk v1.39.2 SHA-256 checksum")
	}
	if strings.Count(ciWorkflowText, "--select-optional") != 1 || !strings.Contains(ciWorkflowText, "--select-optional suite=operatorframework") {
		t.Fatalf("CI workflow must pass exactly one --select-optional suite=operatorframework flag")
	}

	// Verify alm-examples is valid JSON array containing 1 PaymosWebhookEndpoint example.
	almRe := regexp.MustCompile(`(?s)alm-examples:\s*\|-\r?\n(.*?)\r?\n    capabilities:`)
	almMatch := almRe.FindStringSubmatch(csvText)
	if len(almMatch) < 2 {
		t.Fatalf("could not extract alm-examples block from CSV")
	}
	var examples []map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(almMatch[1])), &examples); err != nil {
		t.Fatalf("alm-examples is not valid JSON array: %v", err)
	}
	if len(examples) != 1 || examples[0]["kind"] != "PaymosWebhookEndpoint" || examples[0]["apiVersion"] != "payments.paymos.io/v1alpha1" {
		t.Fatalf("unexpected alm-examples entry: %#v", examples)
	}

	// Verify base64 icon decodes cleanly to valid Paymos SVG.
	iconRe := regexp.MustCompile(`base64data:\s*([A-Za-z0-9+/=]+)`)
	iconMatch := iconRe.FindStringSubmatch(csvText)
	if len(iconMatch) < 2 {
		t.Fatalf("could not extract spec.icon base64data from CSV")
	}
	svgBytes, err := base64.StdEncoding.DecodeString(iconMatch[1])
	if err != nil {
		t.Fatalf("CSV icon base64 decode failed: %v", err)
	}
	svgText := string(svgBytes)
	if !strings.HasPrefix(svgText, "<svg ") || !strings.HasSuffix(svgText, "</svg>") {
		t.Fatalf("decoded CSV icon is not valid SVG")
	}
}
