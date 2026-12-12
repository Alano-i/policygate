# Stage 1: Build zero-dependency static gateway-ctl binary
FROM --platform=$BUILDPLATFORM golang:1.23-bookworm AS ctl-builder
ARG TARGETARCH
ARG AGENT_VERSION=0.2.0

WORKDIR /src/gateway
COPY gateway/go.mod ./
COPY gateway/cmd ./cmd

RUN CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH}" \
    go build -trimpath -ldflags="-s -w -X main.version=${AGENT_VERSION}" \
    -o /out/gateway-ctl ./cmd/gateway-ctl

# Stage 2: Download and strictly SHA256-verify official sing-box binary
FROM debian:bookworm-slim AS singbox-fetcher
ARG TARGETARCH
ARG SINGBOX_VERSION=1.14.9
ARG SINGBOX_SHA256=""

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl tar && \
    rm -rf /var/lib/apt/lists/*

COPY gateway/singbox-checksums.txt /tmp/singbox-checksums.txt

RUN set -eux; \
    TARBALL="sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}.tar.gz"; \
    if [ -n "${SINGBOX_SHA256}" ]; then \
      EXPECTED_SHA="${SINGBOX_SHA256}"; \
    else \
      EXPECTED_SHA="$(awk -v f="${TARBALL}" '$1 !~ /^#/ && $2 == f {print $1}' /tmp/singbox-checksums.txt)"; \
    fi; \
    if [ -z "${EXPECTED_SHA}" ]; then \
      echo "ERROR: Missing SHA256 checksum for ${TARBALL} (provide SINGBOX_SHA256 build-arg or add entry to gateway/singbox-checksums.txt)" >&2; \
      exit 1; \
    fi; \
    curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/${TARBALL}" -o "/tmp/${TARBALL}"; \
    echo "${EXPECTED_SHA}  /tmp/${TARBALL}" | sha256sum -c -; \
    tar -xzf "/tmp/${TARBALL}" -C /tmp; \
    install -m 0755 "/tmp/sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}/sing-box" /usr/local/bin/sing-box; \
    /usr/local/bin/sing-box version; \
    rm -rf "/tmp/${TARBALL}" "/tmp/sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}" /tmp/singbox-checksums.txt

# Stage 3: Minimal production runtime (no SSH, no Python, no Node.js)
FROM debian:bookworm-slim

ENV GATEWAY_CTL_SOCKET=/run/policygate/gateway-ctl.sock \
    GATEWAY_CTL_TOKEN_FILE=/run/secrets/gateway-ctl/token \
    GATEWAY_CONFIG_PATH=/var/lib/policygate-gateway/config.json \
    GATEWAY_BOOTSTRAP_CONFIG=/etc/policygate-gateway/bootstrap-config.json \
    SINGBOX_BIN=/usr/local/bin/sing-box \
    GATEWAY_DATAPLANE_SCRIPT=/usr/local/libexec/policygate-dataplane.sh \
    GATEWAY_NETWORK_MODE=none \
    GATEWAY_PROXY_ENGINE=tproxy

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      iproute2 \
      nftables \
      tzdata && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /etc/policygate-gateway /var/lib/policygate-gateway /run/policygate /run/secrets/gateway-ctl /usr/local/libexec && \
    chmod 0750 /var/lib/policygate-gateway /run/policygate /run/secrets/gateway-ctl

COPY --from=ctl-builder /out/gateway-ctl /usr/local/bin/gateway-ctl
COPY --from=singbox-fetcher /usr/local/bin/sing-box /usr/local/bin/sing-box
COPY gateway/bootstrap-config.json /etc/policygate-gateway/bootstrap-config.json
COPY gateway/scripts/policygate-dataplane.sh /usr/local/libexec/policygate-dataplane.sh

RUN chmod 0755 /usr/local/bin/gateway-ctl /usr/local/bin/sing-box /usr/local/libexec/policygate-dataplane.sh && \
    chmod 0644 /etc/policygate-gateway/bootstrap-config.json && \
    sh -n /usr/local/libexec/policygate-dataplane.sh && \
    /usr/local/bin/sing-box check -c /etc/policygate-gateway/bootstrap-config.json

EXPOSE 1053/udp 1053/tcp 7890 7895 9095

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=15s --timeout=4s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/gateway-ctl", "-healthcheck"]

ENTRYPOINT ["/usr/local/bin/gateway-ctl"]
