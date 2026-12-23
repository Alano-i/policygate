# Standalone equivalent of docker build --target gateway . (repository root context)
FROM --platform=$BUILDPLATFORM golang:1.23-bookworm AS go-builder
WORKDIR /src/gateway
COPY gateway/go.mod gateway/go.sum ./
RUN go mod download
COPY gateway/cmd/policygate ./cmd/policygate
COPY gateway/internal ./internal
COPY gateway/pkg ./pkg
ARG TARGETARCH
ARG AGENT_VERSION=2.0.1
ARG POLICYGATE_VERSION=${AGENT_VERSION}
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH}" go build -trimpath \
    -ldflags="-s -w -X main.version=${POLICYGATE_VERSION}" -o /out/policygate ./cmd/policygate

FROM --platform=$BUILDPLATFORM golang:1.23-bookworm AS singbox-fetcher
ARG TARGETARCH
COPY gateway/singbox-checksums.txt gateway/scripts/fetch-singbox.sh /tmp/

FROM singbox-fetcher AS gateway-kernel
ARG SINGBOX_VERSION=1.14.9
ARG SINGBOX_SHA256
RUN sh /tmp/fetch-singbox.sh

FROM --platform=$BUILDPLATFORM golang:1.23-bookworm AS nexttrace-fetcher
ARG TARGETARCH
ARG INCLUDE_NEXTTRACE=1
ARG NEXTTRACE_VERSION=1.7.7
COPY gateway/nexttrace-checksums.txt gateway/scripts/fetch-nexttrace.sh /tmp/
RUN sh /tmp/fetch-nexttrace.sh

FROM alpine:3.21 AS runtime
RUN apk add --no-cache ca-certificates tzdata && \
    ln -s /usr/local/bin/policygate /usr/local/bin/policygate-render
COPY --from=go-builder /out/policygate /usr/local/bin/policygate
STOPSIGNAL SIGTERM

FROM runtime AS gateway-base
RUN apk add --no-cache iproute2 nftables && \
    mkdir -p /var/lib/policygate-gateway /run/policygate /run/secrets/gateway-ctl && \
    chmod 0750 /var/lib/policygate-gateway /run/policygate /run/secrets/gateway-ctl && \
    ln -s /usr/local/bin/policygate /usr/local/bin/gateway-ctl
COPY gateway/bootstrap-config.json /etc/policygate-gateway/bootstrap-config.json
COPY --chmod=0755 gateway/scripts/policygate-dataplane.sh /usr/local/libexec/policygate-dataplane.sh
RUN sh -n /usr/local/libexec/policygate-dataplane.sh
ENV POLICYGATE_ROLE=gateway GATEWAY_NETWORK_MODE=none GATEWAY_PROXY_ENGINE=tproxy \
    GATEWAY_DATAPLANE_SCRIPT=/usr/local/libexec/policygate-dataplane.sh \
    SINGBOX_BIN=/usr/local/bin/sing-box
EXPOSE 1053/udp 1053/tcp 7890 7895 9095

FROM gateway-base AS gateway
COPY --from=nexttrace-fetcher /out/ /usr/local/
COPY --from=gateway-kernel /out-sing-box /usr/local/bin/sing-box
RUN sing-box check -c /etc/policygate-gateway/bootstrap-config.json
HEALTHCHECK --interval=15s --timeout=4s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/gateway-ctl", "-healthcheck"]
ENTRYPOINT ["/usr/local/bin/gateway-ctl"]
