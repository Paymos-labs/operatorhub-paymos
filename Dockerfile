# syntax=docker/dockerfile:1

FROM golang:1.23-alpine AS builder

WORKDIR /workspace

COPY go.mod ./
COPY cmd/ cmd/
COPY internal/ internal/

ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/paymos-webhook-operator ./cmd/operator

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="Paymos Webhook Operator" \
      org.opencontainers.image.description="Zero-dependency Kubernetes Operator for fail-closed Paymos X-Webhook-Signature verification and secret rotation." \
      org.opencontainers.image.url="https://paymos.io" \
      org.opencontainers.image.source="https://github.com/Paymos-labs/operatorhub-paymos" \
      org.opencontainers.image.documentation="https://paymos.io/docs/webhooks/verify" \
      org.opencontainers.image.vendor="Paymos Labs" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /
COPY --from=builder /out/paymos-webhook-operator /paymos-webhook-operator

USER 65532:65532

EXPOSE 8080 8081 8082

ENTRYPOINT ["/paymos-webhook-operator"]
