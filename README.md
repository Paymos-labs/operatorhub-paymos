# Paymos Webhook Operator (`paymos-webhook-operator`)

A zero-external-dependency Kubernetes Operator and OperatorHub.io OLM bundle (`v1.0.0`) for fail-closed [Paymos](https://paymos.io) `X-Webhook-Signature` HMAC-SHA256 verification, zero-downtime webhook secret rotation, and canonical Paymos Merchant API v1 compliance.

## About Paymos

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset.

- **Supported assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI` — 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places).
- **Supported networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).
- **Invoicing currencies:** 45 ISO 4217 fiat currencies (`0` decimals for `JPY`, `KRW`, `VND`, `CLP`; `3` decimals for `BHD`, `KWD`; `2` decimals for the remaining 39) or crypto.
- **Pricing:** 1.0% standard incoming processing fee (configurable 0–100% payer pass-through; reduced down to 0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed subsidised network fee only). See [Pricing](https://paymos.io/pricing).
- **Single API origin:** Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) share `https://api.paymos.io`.

## Architecture

- **Zero third-party Go dependencies:** Built purely on Go 1.23 stdlib (`CGO_ENABLED=0`), producing a compact static binary in `gcr.io/distroless/static-debian12:nonroot` (`USER 65532:65532`).
- **Kubernetes Reconciler (`internal/k8s/`):** Watches/reconciles `payments.paymos.io/v1alpha1` `PaymosWebhookEndpoint` custom resources in `WATCH_NAMESPACE` (or cluster-wide when empty), validates referenced same-namespace Kubernetes Secrets (`webhook-secret` and optional `previous-webhook-secret`), and updates `.status.conditions` via the `/status` subresource without ever logging or storing secret material in status fields.
- **Canonical Paymos Core (`internal/paymos/`):**
  - Exact Paymos Merchant API HMAC-SHA256 wire signing (`Authorization: HMAC-SHA256 {key}:{base64}`, `X-Request-Timestamp: {unix}`, empty body hashed as `""`, RFC 3986 sorted query, strict `https://api.paymos.io` origin lock, dot-segment and percent-encoded traversal rejection).
  - Fail-closed constant-time `X-Webhook-Signature` verifier (`hmac.Equal` across all `(secret, v1)` pairs with no early exit, dual-`v1=` rotation via `previous-webhook-secret`, rejects `now <= 0`, `t <= 0`, leading-zero `t=`, uppercase hex, CRLF, `>16` `v1=`, `>4096`-byte header, and `>1 MiB` payload).
  - Complete canonical catalogs: exact 9 `InvoiceStatus`, exact 18 canonical webhook events, 4 stablecoins separate from gold-backed `XAUT`, 13 deposit / 11 withdrawal networks, and exact 45 ISO 4217 fiat currencies & minor units.
  - Strict RFC 9457 `ProblemDetails` envelopes (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) and linear-time ReDoS-safe secret redaction.
  - Strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).

## HTTP Endpoints

| Port | Path | Purpose |
| ---- | ---- | ------- |
| `:8081` | `GET /healthz`, `GET /readyz` | Kubernetes liveness and readiness probes (`200 OK`) |
| `:8080` | `GET /metrics` | Prometheus metrics (`paymos_webhook_operator_reconciles_total`, `paymos_webhook_operator_webhooks_verified_total`, `paymos_webhook_operator_webhooks_rejected_total`) |
| `:8082` | `POST /verify` or `POST /verify/{namespace}/{name}` | Optional fail-closed webhook verification sidecar returning `200 OK` or RFC 9457 Problem Details (`400`/`401`/`404`/`405`/`413`/`503`) |

## Kubernetes Deployment

### 1. Create the Webhook Secret

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: paymos-webhook-secret
  namespace: payments
type: Opaque
stringData:
  webhook-secret: "whsec_replace_with_your_secret"
  # Optional during 24-hour key rotation:
  previous-webhook-secret: "whsec_replace_with_previous_secret"
```

### 2. Create a `PaymosWebhookEndpoint`

```yaml
apiVersion: payments.paymos.io/v1alpha1
kind: PaymosWebhookEndpoint
metadata:
  name: checkout-webhooks
  namespace: payments
spec:
  secretRef:
    name: paymos-webhook-secret
    secretKey: webhook-secret
    previousSecretKey: previous-webhook-secret
  maxAgeSeconds: 300
  maxFutureSkewSeconds: 300
  maxBodyBytes: 1048576
  verifyEndpointEnabled: true
  allowedEventTypes:
    - invoice.paid
    - invoice.paid_over
    - invoice.expired
    - withdrawal.completed
    - payment_channel.deposit.confirmed
```

### 3. Verify Incoming Deliveries via the Operator Sidecar

Send the exact raw UTF-8 webhook body and `X-Webhook-Signature` header to `POST /verify/payments/checkout-webhooks` (or `POST /verify` with `X-Paymos-Endpoint-Namespace` and `X-Paymos-Endpoint-Name` headers):

```json
{
  "verified": true,
  "event_id": "evt_123",
  "event_type": "invoice.paid",
  "version": 1,
  "occurred_at": 1700000000,
  "verified_timestamp": 1700000000,
  "matched_secret": "primary"
}
```

Invalid signatures return `HTTP 401` with `Content-Type: application/problem+json; charset=utf-8` (`type: https://paymos.io/docs/errors/codes#invalid_signature`).

### 4. Recommended `NetworkPolicy` for `:8082`

Keep the verification sidecar port (`:8082`) cluster-internal and restrict ingress exclusively to your trusted webhook gateway or application pods (or disable it completely with `--verify-bind-address=disabled`):

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-trusted-webhook-verify
  namespace: operators
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: paymos-webhook-operator
      control-plane: controller-manager
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: payments
          podSelector:
            matchLabels:
              app.kubernetes.io/role: webhook-receiver
      ports:
        - protocol: TCP
          port: 8082
```

## Development & Verification

```bash
# Vet and run unit, reconciler, HTTP, bundle, and 20/20 conformance tests
go vet ./...
go test -race -count=1 -v ./...

# Build the static non-root container image
docker build -t quay.io/paymoslabs/paymos-webhook-operator:1.0.0 .

# Validate the OperatorHub.io OLM bundle (all 5 operatorframework validators including operatorhubv2)
operator-sdk bundle validate ./bundle/1.0.0 \
  --select-optional suite=operatorframework
```

## Documentation Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhook Events](https://paymos.io/docs/webhooks)
- [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Terms](https://paymos.io/terms) · [Privacy](https://paymos.io/privacy)

## License

MIT — Copyright (c) 2026 Paymos Labs.
