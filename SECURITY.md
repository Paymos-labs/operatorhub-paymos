# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** rather than opening a public GitHub issue.

Include:
- Affected version and container image digest (`quay.io/paymoslabs/paymos-webhook-operator:1.0.0`)
- Reproduction steps or proof-of-concept manifest / request
- Expected vs. observed security boundary behavior

Paymos Labs aims to acknowledge security reports within 2 business days and coordinate disclosure after a fix is published.

## Security Design Guarantees

- **Zero third-party Go module dependencies:** Compiled statically (`CGO_ENABLED=0`) from Go 1.23 stdlib only, eliminating external dependency supply-chain bloat.
- **Hardened non-root runtime (Kubernetes & OpenShift SCC portable):** Runs on `gcr.io/distroless/static-debian12:nonroot` (`USER 65532:65532` in the container image) with `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, and `seccompProfile: RuntimeDefault`, omitting hardcoded UID/GID overrides in the CSV so OpenShift `restricted-v2` SCC assigns UIDs cleanly.
- **Least-privilege RBAC:** Requests namespace-scoped `permissions` (promoted by OLM only when installed in `AllNamespaces` mode), strictly `get` on `core/secrets` (no `list`/`watch`), `get`/`list`/`watch` on `paymoswebhookendpoints`, and `get`/`update` on `paymoswebhookendpoints/status`.
- **Network isolation for `:8082`:** Do not expose port `8082` (`POST /verify`) directly to the public internet. Apply a Kubernetes `NetworkPolicy` restricting ingress on `:8082` strictly to trusted ingress/webhook receiver pods (see `README.md`), or set `--verify-bind-address=disabled` when only running CR/Secret reconciliation.
- **Fail-closed constant-time webhook verification:** Verifies `X-Webhook-Signature` using `crypto/hmac.Equal` across all `(secret, v1)` pairs with no early exit, supports zero-downtime dual-`v1=` rotation via `previous-webhook-secret`, rejects `now <= 0` / `t <= 0` / leading-zero `t=` / uppercase hex / CRLF / `>16` `v1=` / `>4096`-byte headers / `>1 MiB` payloads.
- **Same-namespace Secret isolation:** Each `PaymosWebhookEndpoint` can only reference a Kubernetes `Secret` in its own namespace. Secret values are never logged or written to `.status.conditions`.
- **RFC 9457 error hygiene:** Every HTTP error response returns `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, with zero raw internal error leaks.
- **ReDoS-safe secret redaction:** All structured logs pass through a linear-time secret redactor stripping HMAC credentials, webhook `v1` digests, and Paymos key prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`).
- **Strict origin & traversal locks:** Outbound Paymos API helpers lock exclusively to `https://api.paymos.io` and reject dot-segment or percent-encoded path traversal; checkout URL validation strictly allows `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
