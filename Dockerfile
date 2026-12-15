# Stage 1: Build React + Vite + Tailwind frontend
FROM node:22-slim AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2: Extract official Mihomo binary
FROM metacubex/mihomo:latest AS mihomo-stage

# Stage 3: Download official sing-box 1.12.25 binary
FROM debian:bookworm-slim AS singbox-stage
ARG TARGETARCH
ARG SINGBOX_VERSION=1.12.25
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates tar && \
    curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}.tar.gz" \
      | tar -xz -C /tmp && \
    mv "/tmp/sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}/sing-box" /usr/local/bin/sing-box && \
    chmod +x /usr/local/bin/sing-box && \
    /usr/local/bin/sing-box version

# Stage 4: Static Go renderer for the target platform
FROM --platform=$BUILDPLATFORM golang:1.23-bookworm AS render-builder
ARG TARGETARCH
WORKDIR /build/gateway
COPY gateway/go.mod ./
COPY gateway/pkg/render ./pkg/render
COPY gateway/cmd/policygate-render ./cmd/policygate-render
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/policygate-render ./cmd/policygate-render

# Stage 5: Python API, renderer, validation kernels and gateway tools
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    SECRETS_DIR=/secrets \
    FRONTEND_DIST_DIR=/app/frontend/dist \
    RENDER_BIN=/usr/local/bin/policygate-render \
    MIHOMO_BIN=/usr/local/bin/mihomo \
    SINGBOX_BIN=/usr/local/bin/sing-box

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      git \
      openssh-client \
      ca-certificates \
      curl && \
    rm -rf /var/lib/apt/lists/*

COPY --from=render-builder /out/policygate-render /usr/local/bin/policygate-render
COPY --from=mihomo-stage /mihomo /usr/local/bin/mihomo
COPY --from=singbox-stage /usr/local/bin/sing-box /usr/local/bin/sing-box
RUN chmod +x /usr/local/bin/mihomo /usr/local/bin/sing-box

WORKDIR /app

# Install Python backend dependencies
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

# Copy backend code and built frontend
COPY backend/app /app/backend/app
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist

RUN mkdir -p /data /secrets && chmod 700 /secrets

WORKDIR /app/backend
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
