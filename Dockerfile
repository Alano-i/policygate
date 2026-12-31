ARG INCLUDE_MIHOMO=0

FROM --platform=$BUILDPLATFORM node:22-slim AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.23-bookworm AS go-builder
WORKDIR /src/gateway
COPY gateway/go.mod gateway/go.sum ./
RUN go mod download
COPY gateway/cmd/policygate ./cmd/policygate
COPY gateway/internal ./internal
COPY gateway/pkg ./pkg
ARG TARGETOS
ARG TARGETARCH
ARG AGENT_VERSION=2.6.0
ARG POLICYGATE_VERSION=${AGENT_VERSION}
ARG COMMIT=unknown
ARG BUILD_TIME=unknown
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath \
    -ldflags="-s -w -X main.version=${POLICYGATE_VERSION} -X main.commit=${COMMIT} -X main.buildTime=${BUILD_TIME}" -o /out/policygate ./cmd/policygate

FROM --platform=$BUILDPLATFORM golang:1.23-bookworm AS singbox-fetcher
ARG TARGETARCH
COPY gateway/singbox-checksums.txt gateway/scripts/fetch-singbox.sh /tmp/

FROM --platform=$BUILDPLATFORM singbox-fetcher AS gateway-kernel
ARG SINGBOX_VERSION=1.14.9
ARG SINGBOX_SHA256
RUN sh /tmp/fetch-singbox.sh

# Both stack gateway and AIO builds prefer repository pins and accept explicit
# official digests for unlisted releases without allowing pin overrides.
FROM --platform=$BUILDPLATFORM singbox-fetcher AS aio-kernel
ARG SINGBOX_VERSION=1.14.9
ARG SINGBOX_SHA256
RUN sh /tmp/fetch-singbox.sh

FROM --platform=$BUILDPLATFORM golang:1.23-bookworm AS nexttrace-fetcher
ARG TARGETARCH
ARG INCLUDE_NEXTTRACE=1
ARG NEXTTRACE_VERSION=1.7.7
COPY gateway/nexttrace-checksums.txt gateway/scripts/fetch-nexttrace.sh /tmp/
RUN sh /tmp/fetch-nexttrace.sh

# Select a build stage so default builds never pull the optional validator.
FROM scratch AS mihomo-0
WORKDIR /out
FROM metacubex/mihomo:latest AS mihomo-source
FROM scratch AS mihomo-1
COPY --from=mihomo-source --chmod=0755 /mihomo /out/mihomo
FROM mihomo-${INCLUDE_MIHOMO} AS mihomo-optional

FROM alpine:3.21 AS runtime
RUN apk add --no-cache ca-certificates tzdata && \
    ln -s /usr/local/bin/policygate /usr/local/bin/policygate-render
COPY --from=go-builder /out/policygate /usr/local/bin/policygate
STOPSIGNAL SIGTERM

FROM runtime AS panel
COPY --from=mihomo-optional /out/ /usr/local/bin/
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist
ENV POLICYGATE_ROLE=panel FRONTEND_DIST_DIR=/app/frontend/dist
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=4s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/policygate", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/policygate", "--role=panel"]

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
HEALTHCHECK --interval=15s --timeout=4s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/gateway-ctl", "-healthcheck"]
ENTRYPOINT ["/usr/local/bin/gateway-ctl"]

FROM gateway-base AS aio
COPY --from=nexttrace-fetcher /out/ /usr/local/
COPY --from=aio-kernel /out-sing-box /usr/local/bin/sing-box
COPY --from=mihomo-optional /out/ /usr/local/bin/
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist
ENV POLICYGATE_ROLE=aio FRONTEND_DIST_DIR=/app/frontend/dist DATA_DIR=/data SECRETS_DIR=/secrets \
    GATEWAY_BUILTIN_DNS_ENABLED=1 GATEWAY_API_URL=http://127.0.0.1:9095
EXPOSE 8080 53/udp 53/tcp
HEALTHCHECK --interval=15s --timeout=4s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/policygate", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/policygate", "--role=aio"]
