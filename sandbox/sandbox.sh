#!/usr/bin/env bash
# PolicyGate Full-Stack Isolated Sandbox Runner.
#
# Supported matrix combinations:
#   1. --mode lite        --driver native_agent  (default; unprivileged native gateway + UDS)
#   2. --mode full        --driver native_agent  (pbr_return + Exclude-NAT + TProxy + panel-down test)
#   3. --mode side-router --driver native_agent  (single-NIC side_router + TProxy + send_redirects=0)
#   4. --mode full        --driver legacy_ssh    (legacy OpenWrt/SSH compatibility regression)
#   5. --mode ha-pbr / ha-side-router (dual native gateways, Compose only)
#   (also supports --mode lite --driver legacy_ssh)
#
# Usage:
#   ./sandbox.sh up     [--mode lite|full|side-router|ha-pbr|ha-side-router] [--driver native_agent|legacy_ssh]
#   ./sandbox.sh smoke  [--mode lite|full|side-router|ha-pbr|ha-side-router] [--driver native_agent|legacy_ssh]
#   ./sandbox.sh status
#   ./sandbox.sh logs   [container]
#   ./sandbox.sh down
#
# Environment overrides:
#   SANDBOX_PORT=18080        Host loopback port (bound strictly to 127.0.0.1)
#   SANDBOX_ENGINE=auto       auto | compose | docker
set -euo pipefail

SANDBOX_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SANDBOX_DIR/.." && pwd)"
RUNTIME_DIR="$SANDBOX_DIR/.runtime"
SANDBOX_PORT="${SANDBOX_PORT:-18080}"
SANDBOX_ENGINE="${SANDBOX_ENGINE:-auto}"

LAN_NET="policygate_sandbox_lan"
TRANSIT_NET="policygate_sandbox_transit"
NATIVE_STATE_VOL="policygate-sandbox_sandbox-gateway-state"
NATIVE_CTL_VOL="policygate-sandbox_sandbox-gateway-ctl-run"

ALL_CONTAINERS=(
  sandbox-client
  sandbox-router
  sandbox-policygate
  sandbox-agh
  sandbox-gateway
  sandbox-mock-proxy
  sandbox-mock-services
)

usage() {
  cat <<'EOF'
PolicyGate Isolated Sandbox

Usage:
  ./sandbox.sh up    [--mode lite|full|side-router|ha-pbr|ha-side-router] [--driver native_agent|legacy_ssh]
  ./sandbox.sh smoke [--mode lite|full|side-router|ha-pbr|ha-side-router] [--driver native_agent|legacy_ssh]
  ./sandbox.sh status
  ./sandbox.sh logs [container]
  ./sandbox.sh down

Defaults:
  --mode   lite
  --driver native_agent

Environment:
  SANDBOX_PORT=18080                     Loopback UI port (127.0.0.1:<port>)
  SANDBOX_ENGINE=auto                    auto | compose | docker
EOF
}

detect_engine() {
  if [[ "$SANDBOX_ENGINE" == "compose" ]]; then
    if ! docker compose version >/dev/null 2>&1; then
      echo "ERROR: SANDBOX_ENGINE=compose requested, but 'docker compose' is unavailable." >&2
      exit 1
    fi
    echo "compose"
    return
  fi
  if [[ "$SANDBOX_ENGINE" == "docker" ]]; then
    echo "docker"
    return
  fi
  if docker compose version >/dev/null 2>&1; then
    echo "compose"
  else
    echo "docker"
  fi
}

validate_matrix() {
  local mode="$1"
  local driver="$2"
  case "$mode" in
    lite|full|side-router|ha-pbr|ha-side-router) ;;
    *)
      echo "ERROR: Invalid --mode '$mode'." >&2
      exit 1
      ;;
  esac
  case "$driver" in
    native_agent|legacy_ssh) ;;
    *)
      echo "ERROR: Invalid --driver '$driver' (expected 'native_agent' or 'legacy_ssh')." >&2
      exit 1
      ;;
  esac
  if [[ ( "$mode" == "side-router" || "$mode" == ha-* ) && "$driver" == "legacy_ssh" ]]; then
    echo "ERROR: --mode $mode requires --driver native_agent." >&2
    exit 1
  fi
}

ha_compose() {
  docker compose -p pg-ha-sandbox -f "$SANDBOX_DIR/docker-compose.ha.yml" "$@"
}

cleanup_containers_and_networks() {
  if [[ -f "$RUNTIME_DIR/mode" && "$(cat "$RUNTIME_DIR/mode")" == ha-* ]]; then
    ha_compose down -v --remove-orphans
    return
  fi
  if docker compose version >/dev/null 2>&1; then
    docker compose \
      -f "$SANDBOX_DIR/docker-compose.sandbox.yml" \
      -f "$SANDBOX_DIR/docker-compose.native.yml" \
      -f "$SANDBOX_DIR/docker-compose.full.yml" \
      -f "$SANDBOX_DIR/docker-compose.side-router.yml" \
      --profile full \
      --profile side-router \
      down --remove-orphans -v >/dev/null 2>&1 || true
  fi
  for c in "${ALL_CONTAINERS[@]}"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  docker network rm "$TRANSIT_NET" >/dev/null 2>&1 || true
  docker network rm "$LAN_NET" >/dev/null 2>&1 || true
  docker volume rm "$NATIVE_STATE_VOL" >/dev/null 2>&1 || true
  docker volume rm "$NATIVE_CTL_VOL" >/dev/null 2>&1 || true
}

prepare_runtime() {
  local mode="$1"
  local driver="$2"
  rm -rf "$RUNTIME_DIR"
  mkdir -p \
    "$RUNTIME_DIR/ssh" \
    "$RUNTIME_DIR/tls" \
    "$RUNTIME_DIR/gateway" \
    "$RUNTIME_DIR/agh/conf" \
    "$RUNTIME_DIR/agh/work" \
    "$RUNTIME_DIR/policygate/data" \
    "$RUNTIME_DIR/policygate/secrets"

  printf '%s\n' "$mode" > "$RUNTIME_DIR/mode"
  printf '%s\n' "$driver" > "$RUNTIME_DIR/driver"

  # Generate ephemeral sandbox-only Root CA + leaf cert for offline https://www.gstatic.com/generate_204 delay probes
  if command -v openssl >/dev/null 2>&1; then
    cat > "$RUNTIME_DIR/tls/ca.ext" <<'EOF'
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
EOF
    cat > "$RUNTIME_DIR/tls/gstatic.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:www.gstatic.com,DNS:gstatic.com,IP:172.28.10.60
EOF
    openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
      -keyout "$RUNTIME_DIR/tls/ca.key" \
      -out "$RUNTIME_DIR/tls/ca.crt" \
      -subj "/CN=PolicyGate Sandbox Root CA" >/dev/null 2>&1
    openssl req -new -newkey rsa:2048 -nodes \
      -keyout "$RUNTIME_DIR/tls/gstatic.key" \
      -out "$RUNTIME_DIR/tls/gstatic.csr" \
      -subj "/CN=www.gstatic.com" >/dev/null 2>&1
    openssl x509 -req -days 7 \
      -in "$RUNTIME_DIR/tls/gstatic.csr" \
      -CA "$RUNTIME_DIR/tls/ca.crt" \
      -CAkey "$RUNTIME_DIR/tls/ca.key" \
      -CAcreateserial \
      -extfile "$RUNTIME_DIR/tls/gstatic.ext" \
      -out "$RUNTIME_DIR/tls/gstatic.crt" >/dev/null 2>&1
    chmod 600 "$RUNTIME_DIR/tls/ca.key" "$RUNTIME_DIR/tls/gstatic.key"
    chmod 644 "$RUNTIME_DIR/tls/ca.crt" "$RUNTIME_DIR/tls/gstatic.crt"
    rm -f "$RUNTIME_DIR/tls/gstatic.csr" "$RUNTIME_DIR/tls/ca.srl" "$RUNTIME_DIR/tls/ca.ext" "$RUNTIME_DIR/tls/gstatic.ext"
  else
    echo "ERROR: openssl is required to generate ephemeral sandbox TLS certificates." >&2
    exit 1
  fi

  # Seed AdGuard Home configuration
  cp "$SANDBOX_DIR/agh/AdGuardHome.yaml" "$RUNTIME_DIR/agh/conf/AdGuardHome.yaml"
  chmod 644 "$RUNTIME_DIR/agh/conf/AdGuardHome.yaml"

  # Seed PolicyGate data & secrets
  cp "$SANDBOX_DIR/seed/policy.yaml" "$RUNTIME_DIR/policygate/data/policy.yaml"
  cp "$SANDBOX_DIR/seed/client-overlay.json" "$RUNTIME_DIR/policygate/secrets/client-overlay.json"
  cp "$SANDBOX_DIR/seed/tokens.json" "$RUNTIME_DIR/policygate/secrets/tokens.json"

  if [[ "$driver" == "native_agent" ]]; then
    # Generate ephemeral 32-byte hex Bearer token for gateway-ctl UDS auth (zero SSH)
    openssl rand -hex 32 > "$RUNTIME_DIR/policygate/secrets/gateway-ctl.token"
    chmod 600 "$RUNTIME_DIR/policygate/secrets/gateway-ctl.token"

    # Native gateway bootstrap config: binds Clash API on 0.0.0.0:9095 for sandbox bridge reachability
    cat > "$RUNTIME_DIR/gateway/bootstrap-config.json" <<'EOF'
{
  "log": {
    "level": "info",
    "timestamp": true
  },
  "dns": {
    "servers": [
      {
        "type": "udp",
        "tag": "local",
        "server": "172.28.10.60",
        "server_port": 5353
      }
    ],
    "final": "local",
    "strategy": "ipv4_only"
  },
  "inbounds": [
    {
      "type": "tproxy",
      "tag": "tproxy-in",
      "listen": "::",
      "listen_port": 7895
    },
    {
      "type": "direct",
      "tag": "dns-in",
      "listen": "::",
      "listen_port": 1053
    },
    {
      "type": "mixed",
      "tag": "mixed-in",
      "listen": "0.0.0.0",
      "listen_port": 7890
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "🎯 全球直连"
    }
  ],
  "route": {
    "auto_detect_interface": true,
    "default_mark": 512,
    "default_domain_resolver": "local",
    "rules": [
      {
        "inbound": "dns-in",
        "action": "hijack-dns"
      },
      {
        "protocol": "dns",
        "action": "hijack-dns"
      }
    ],
    "final": "🎯 全球直连"
  },
  "experimental": {
    "cache_file": {
      "enabled": true,
      "path": "/var/lib/policygate-gateway/cache.db"
    },
    "clash_api": {
      "external_controller": "0.0.0.0:9095",
      "secret": "sandbox-clash-secret"
    }
  }
}
EOF
    chmod 644 "$RUNTIME_DIR/gateway/bootstrap-config.json"

    # Native gateway overlay: uses /var/lib/policygate-gateway/cache.db and default_mark=512 (0x0200)
    python3 - "$SANDBOX_DIR/seed/singbox-overlay.json" "$RUNTIME_DIR/policygate/secrets/singbox-overlay.json" <<'PYEOF'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
with open(src, "r", encoding="utf-8") as fh:
    data = json.load(fh)
data["native_gateway"] = True
data["default_mark"] = 512
data.setdefault("experimental", {}).setdefault("cache_file", {})["path"] = "/var/lib/policygate-gateway/cache.db"
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(data, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
PYEOF
  else
    # Legacy SSH driver: generate ephemeral sandbox-only SSH keypair (never committed, deleted on down)
    if command -v ssh-keygen >/dev/null 2>&1; then
      ssh-keygen -q -t ed25519 -N "" -f "$RUNTIME_DIR/ssh/id_ed25519" -C "policygate-sandbox"
    else
      echo "ERROR: ssh-keygen is required to generate ephemeral sandbox SSH keys." >&2
      exit 1
    fi
    chmod 600 "$RUNTIME_DIR/ssh/id_ed25519"
    cp "$RUNTIME_DIR/ssh/id_ed25519.pub" "$RUNTIME_DIR/ssh/authorized_keys"
    chmod 644 "$RUNTIME_DIR/ssh/authorized_keys"
    mkdir -m 700 "$RUNTIME_DIR/policygate/secrets/ssh"
    cp "$RUNTIME_DIR/ssh/id_ed25519" "$RUNTIME_DIR/ssh/id_ed25519.pub" "$RUNTIME_DIR/policygate/secrets/ssh/"
    cp "$SANDBOX_DIR/seed/singbox-overlay.json" "$RUNTIME_DIR/policygate/secrets/singbox-overlay.json"
  fi

  chmod 700 "$RUNTIME_DIR/policygate/secrets"
  chmod 600 "$RUNTIME_DIR/policygate/secrets/"*.json
}

start_ha() {
  (umask 077
   openssl rand -hex 32 > "$RUNTIME_DIR/gateway/standby.token"
   openssl rand -hex 32 > "$RUNTIME_DIR/gateway/admin.token")
  HA_SANDBOX_ADMIN="$(cat "$RUNTIME_DIR/gateway/admin.token")"
  export HA_SANDBOX_ADMIN
  if [[ "$1" == ha-pbr ]]; then
    export GATEWAY_NETWORK_MODE=pbr_return GATEWAY_TRANSIT_IFACE=eth1 GATEWAY_PBR_GW=172.28.90.254
    export ROUTER_LAN_IP=172.28.10.254
  else
    export GATEWAY_NETWORK_MODE=side_router GATEWAY_TRANSIT_IFACE="" GATEWAY_PBR_GW=""
    export ROUTER_LAN_IP=172.28.10.250
  fi
  ha_compose up -d --build --wait --wait-timeout 75
}

start_with_compose() {
  local mode="$1"
  local driver="$2"
  export SANDBOX_PORT
  export SANDBOX_MODE="$mode"
  export SANDBOX_DRIVER="$driver"

  local compose_args=(-f "$SANDBOX_DIR/docker-compose.sandbox.yml")
  local profile_args=()

  if [[ "$driver" == "native_agent" ]]; then
    compose_args+=(-f "$SANDBOX_DIR/docker-compose.native.yml")
    export GATEWAY_PROXY_ENGINE="tproxy"
    export GATEWAY_LAN_IFACE="auto"
    export DIAG_PBR_PROBE_ENABLED="1"
    if [[ "$mode" == "full" ]]; then
      export GATEWAY_NETWORK_MODE="pbr_return"
      export GATEWAY_TRANSIT_IFACE="auto"
      export GATEWAY_PBR_GW="172.28.90.254"
      compose_args+=(-f "$SANDBOX_DIR/docker-compose.full.yml")
      profile_args+=(--profile full)
    elif [[ "$mode" == "side-router" ]]; then
      export GATEWAY_NETWORK_MODE="side_router"
      export GATEWAY_TRANSIT_IFACE=""
      export GATEWAY_PBR_GW=""
      compose_args+=(-f "$SANDBOX_DIR/docker-compose.side-router.yml")
      profile_args+=(--profile side-router)
    else
      export GATEWAY_NETWORK_MODE="none"
      export GATEWAY_TRANSIT_IFACE=""
      export GATEWAY_PBR_GW=""
    fi
  else
    if [[ "$mode" == "full" ]]; then
      export DIAG_PBR_PROBE_ENABLED="1"
      compose_args+=(-f "$SANDBOX_DIR/docker-compose.full.yml")
      profile_args+=(--profile full)
    else
      export DIAG_PBR_PROBE_ENABLED="0"
    fi
  fi

  docker compose "${compose_args[@]}" ${profile_args[@]+"${profile_args[@]}"} up -d --build
}

start_with_native_docker() {
  local mode="$1"
  local driver="$2"
  local diag_pbr="0"
  if [[ "$mode" == "full" || "$driver" == "native_agent" ]]; then
    diag_pbr="1"
  fi

  echo "==> Building sandbox images (native docker engine, driver=${driver})..."
  docker build -t policygate-sandbox-mock-services:local "$SANDBOX_DIR/mock-services"
  docker build -t policygate-sandbox-mock-proxy:local "$SANDBOX_DIR/mock-proxy"
  if [[ "$driver" == "native_agent" ]]; then
    docker build -t policygate-sandbox-gateway-native:local -f "$REPO_ROOT/gateway/Dockerfile" "$REPO_ROOT"
  else
    docker build -t policygate-sandbox-gateway:local "$SANDBOX_DIR/gateway"
  fi
  docker build --target panel -t policygate-sandbox-panel:local -f "$REPO_ROOT/Dockerfile" "$REPO_ROOT"
  if [[ "$mode" == "full" ]]; then
    docker build -t policygate-sandbox-router:local "$SANDBOX_DIR/router"
    docker build -t policygate-sandbox-client:local "$SANDBOX_DIR/client"
  elif [[ "$mode" == "side-router" ]]; then
    docker build -t policygate-sandbox-client:local "$SANDBOX_DIR/client"
  fi

  echo "==> Creating isolated Docker networks..."
  docker network create --driver bridge --subnet 172.28.10.0/24 --gateway 172.28.10.1 "$LAN_NET" >/dev/null
  if [[ "$mode" == "full" ]]; then
    docker network create --driver bridge --subnet 172.28.90.0/24 --gateway 172.28.90.1 "$TRANSIT_NET" >/dev/null
  fi

  echo "==> Starting sandbox containers (mode=${mode}, driver=${driver})..."
  docker run -d \
    --name sandbox-mock-services \
    --network "$LAN_NET" --ip 172.28.10.60 \
    -v "$RUNTIME_DIR/tls/gstatic.crt:/sandbox-tls/gstatic.crt:ro" \
    -v "$RUNTIME_DIR/tls/gstatic.key:/sandbox-tls/gstatic.key:ro" \
    policygate-sandbox-mock-services:local >/dev/null

  docker run -d \
    --name sandbox-mock-proxy \
    --network "$LAN_NET" --ip 172.28.10.61 \
    policygate-sandbox-mock-proxy:local >/dev/null

  if [[ "$driver" == "native_agent" ]]; then
    docker volume create "$NATIVE_STATE_VOL" >/dev/null
    docker volume create "$NATIVE_CTL_VOL" >/dev/null

    local gw_net_mode="none"
    local gw_transit_if=""
    local gw_pbr_gw=""
    local gw_extra_args=(--cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add NET_RAW)
    if [[ "$mode" == "full" ]]; then
      gw_net_mode="pbr_return"
      gw_transit_if="auto"
      gw_pbr_gw="172.28.90.254"
      gw_extra_args+=(
        --cap-add NET_ADMIN
        --sysctl net.ipv4.ip_forward=1
        --sysctl net.ipv4.conf.all.rp_filter=0
        --sysctl net.ipv4.conf.default.rp_filter=0
      )
    elif [[ "$mode" == "side-router" ]]; then
      gw_net_mode="side_router"
      gw_extra_args+=(
        --cap-add NET_ADMIN
        --sysctl net.ipv4.ip_forward=1
        --sysctl net.ipv4.conf.all.rp_filter=0
        --sysctl net.ipv4.conf.default.rp_filter=0
        --sysctl net.ipv4.conf.all.send_redirects=0
        --sysctl net.ipv4.conf.default.send_redirects=0
      )
    fi

    docker create \
      --name sandbox-gateway \
      --network "$LAN_NET" --ip 172.28.10.2 \
      --stop-timeout 15 \
      "${gw_extra_args[@]}" \
      -e SSL_CERT_FILE="/sandbox-tls/ca.crt" \
      -e GATEWAY_CTL_SOCKET="/run/policygate/gateway-ctl.sock" \
      -e GATEWAY_CTL_TOKEN_FILE="/run/secrets/gateway-ctl/token" \
      -e GATEWAY_CONFIG_PATH="/var/lib/policygate-gateway/config.json" \
      -e GATEWAY_BOOTSTRAP_CONFIG="/etc/policygate-gateway/sandbox-bootstrap.json" \
      -e GATEWAY_DATAPLANE_SCRIPT="/usr/local/libexec/policygate-dataplane.sh" \
      -e GATEWAY_NETWORK_MODE="$gw_net_mode" \
      -e GATEWAY_PROXY_ENGINE="tproxy" \
      -e GATEWAY_LAN_IFACE="auto" \
      -e GATEWAY_TRANSIT_IFACE="$gw_transit_if" \
      -e GATEWAY_PBR_GW="$gw_pbr_gw" \
      -e GATEWAY_LAN_SUBNET="172.28.10.0/24" \
      -e GATEWAY_LAN_IP="172.28.10.2" \
      -e GATEWAY_DNS_PORT="1053" \
      -e GATEWAY_TPROXY_PORT="7895" \
      -e GATEWAY_DNS_BYPASS_IPS="172.28.10.3" \
      -e GATEWAY_INTERCEPT_EXT_DNS="1" \
      -e GATEWAY_BYPASS_CIDRS="127.0.0.0/8,172.28.0.0/16,224.0.0.0/4,255.255.255.255" \
      -v "${NATIVE_STATE_VOL}:/var/lib/policygate-gateway" \
      -v "${NATIVE_CTL_VOL}:/run/policygate" \
      -v "$RUNTIME_DIR/policygate/secrets/gateway-ctl.token:/run/secrets/gateway-ctl/token:ro" \
      -v "$RUNTIME_DIR/gateway/bootstrap-config.json:/etc/policygate-gateway/sandbox-bootstrap.json:ro" \
      -v "$RUNTIME_DIR/tls/ca.crt:/sandbox-tls/ca.crt:ro" \
      policygate-sandbox-gateway-native:local >/dev/null
    if [[ "$mode" == "full" ]]; then
      docker network connect --ip 172.28.90.2 "$TRANSIT_NET" sandbox-gateway
    fi
    docker start sandbox-gateway >/dev/null
  else
    if [[ "$mode" == "full" ]]; then
      docker create \
        --name sandbox-gateway \
        --network "$LAN_NET" --ip 172.28.10.2 \
        --cap-add NET_ADMIN --cap-add NET_RAW \
        --sysctl net.ipv4.ip_forward=1 \
        --sysctl net.ipv4.conf.all.rp_filter=0 \
        --sysctl net.ipv4.conf.default.rp_filter=0 \
        -e SANDBOX_MODE=full \
        -e POLICYGATE_SUB_URL="http://172.28.10.50:8080/sub?token=sandbox-local-sub-token&target=singbox" \
        -v "$RUNTIME_DIR/ssh/authorized_keys:/sandbox-ssh/authorized_keys:ro" \
        -v "$RUNTIME_DIR/tls/ca.crt:/sandbox-tls/ca.crt:ro" \
        policygate-sandbox-gateway:local >/dev/null
      docker network connect --ip 172.28.90.2 "$TRANSIT_NET" sandbox-gateway
      docker start sandbox-gateway >/dev/null
    else
      docker run -d \
        --name sandbox-gateway \
        --network "$LAN_NET" --ip 172.28.10.2 \
        -e SANDBOX_MODE=lite \
        -e POLICYGATE_SUB_URL="http://172.28.10.50:8080/sub?token=sandbox-local-sub-token&target=singbox" \
        -v "$RUNTIME_DIR/ssh/authorized_keys:/sandbox-ssh/authorized_keys:ro" \
        -v "$RUNTIME_DIR/tls/ca.crt:/sandbox-tls/ca.crt:ro" \
        policygate-sandbox-gateway:local >/dev/null
    fi
  fi

  docker run -d \
    --name sandbox-agh \
    --network "$LAN_NET" --ip 172.28.10.3 \
    -v "$RUNTIME_DIR/agh/conf:/opt/adguardhome/conf" \
    -v "$RUNTIME_DIR/agh/work:/opt/adguardhome/work" \
    adguard/adguardhome:v0.107.75 >/dev/null

  if [[ "$driver" == "native_agent" ]]; then
    docker run -d \
      --name sandbox-policygate \
      --network "$LAN_NET" --ip 172.28.10.50 \
      -p "127.0.0.1:${SANDBOX_PORT}:8080" \
      --cap-drop ALL \
      --security-opt no-new-privileges:true \
      -e DATA_DIR=/data \
      -e SECRETS_DIR=/secrets \
      -e TZ="${TZ:-Asia/Shanghai}" \
      -e SUB_BASE_URL="http://172.28.10.50:8080" \
      -e GATEWAY_DRIVER=native_agent \
      -e GATEWAY_CTL_SOCKET="/run/policygate/gateway-ctl.sock" \
      -e GATEWAY_CTL_TOKEN_FILE="/run/secrets/gateway-ctl/token" \
      -e GATEWAY_API_URL="http://172.28.10.2:9095" \
      -e ROUTER_SSH="" \
      -e GATEWAY_RELOAD_CMD="" \
      -e SUBSCRIPTION_ALLOW_PRIVATE_CIDRS="172.28.10.60/32" \
      -e SUB_FETCH_PROXY="http://172.28.10.2:7890" \
      -e CONN_AGENTS="172.28.10.50=http://172.28.10.60:9105" \
      -e DELAY_TEST_URL="http://echo.sandbox.test/generate_204" \
      -e DIAG_DOMESTIC_DOMAIN="domestic.sandbox.test" \
      -e DIAG_OVERSEAS_DOMAIN="overseas.sandbox.test" \
      -e DIAG_DNS_SERVER="172.28.10.3:53" \
      -e DIAG_PBR_PROBE_ENABLED="$diag_pbr" \
      -e AUTO_WARMUP_RULESETS=0 \
      -e RULESET_AUTO_REFRESH=0 \
      -e VPS_AUTO_REFRESH=0 \
      -e SUB_AUTO_REFRESH=0 \
      -e TRAFFIC_COLLECTOR_ENABLED=1 \
      -v "$RUNTIME_DIR/policygate/data:/data" \
      -v "$RUNTIME_DIR/policygate/secrets:/secrets" \
      -v "${NATIVE_CTL_VOL}:/run/policygate" \
      -v "$RUNTIME_DIR/policygate/secrets/gateway-ctl.token:/run/secrets/gateway-ctl/token:ro" \
      policygate-sandbox-panel:local >/dev/null
  else
    docker run -d \
      --name sandbox-policygate \
      --network "$LAN_NET" --ip 172.28.10.50 \
      -p "127.0.0.1:${SANDBOX_PORT}:8080" \
      -e DATA_DIR=/data \
      -e SECRETS_DIR=/secrets \
      -e TZ="${TZ:-Asia/Shanghai}" \
      -e SUB_BASE_URL="http://172.28.10.50:8080" \
      -e GATEWAY_DRIVER=legacy_ssh \
      -e GATEWAY_API_URL="http://172.28.10.2:9095" \
      -e ROUTER_SSH="root@172.28.10.2" \
      -e GATEWAY_RELOAD_CMD="/usr/local/bin/gateway-reload" \
      -e GATEWAY_LOCAL_CHECK_URL="http://127.0.0.1:9095/version" \
      -e SUBSCRIPTION_ALLOW_PRIVATE_CIDRS="172.28.10.60/32" \
      -e SUB_FETCH_PROXY="http://172.28.10.2:7890" \
      -e CONN_AGENTS="172.28.10.50=http://172.28.10.60:9105" \
      -e DELAY_TEST_URL="http://echo.sandbox.test/generate_204" \
      -e DIAG_DOMESTIC_DOMAIN="domestic.sandbox.test" \
      -e DIAG_OVERSEAS_DOMAIN="overseas.sandbox.test" \
      -e DIAG_DNS_SERVER="172.28.10.3:53" \
      -e DIAG_PBR_PROBE_ENABLED="$diag_pbr" \
      -e AUTO_WARMUP_RULESETS=0 \
      -e RULESET_AUTO_REFRESH=0 \
      -e VPS_AUTO_REFRESH=0 \
      -e SUB_AUTO_REFRESH=0 \
      -e TRAFFIC_COLLECTOR_ENABLED=1 \
      -v "$RUNTIME_DIR/policygate/data:/data" \
      -v "$RUNTIME_DIR/policygate/secrets:/secrets" \
      policygate-sandbox-panel:local >/dev/null
  fi

  if [[ "$mode" == "full" ]]; then
    docker create \
      --name sandbox-router \
      --network "$LAN_NET" --ip 172.28.10.254 \
      --cap-add NET_ADMIN --cap-add NET_RAW \
      --sysctl net.ipv4.ip_forward=1 \
      --sysctl net.ipv4.conf.all.rp_filter=0 \
      --sysctl net.ipv4.conf.default.rp_filter=0 \
      --sysctl net.ipv4.conf.all.send_redirects=0 \
      policygate-sandbox-router:local >/dev/null
    docker network connect --ip 172.28.90.254 "$TRANSIT_NET" sandbox-router
    docker start sandbox-router >/dev/null

    docker run -d \
      --name sandbox-client \
      --network "$LAN_NET" --ip 172.28.10.88 \
      --cap-add NET_ADMIN \
      --dns 172.28.10.3 \
      policygate-sandbox-client:local >/dev/null
  elif [[ "$mode" == "side-router" ]]; then
    docker run -d \
      --name sandbox-client \
      --network "$LAN_NET" --ip 172.28.10.88 \
      --cap-add NET_ADMIN \
      -e ROUTER_LAN_IP="172.28.10.2" \
      -e AGH_IP="172.28.10.3" \
      --dns 172.28.10.3 \
      policygate-sandbox-client:local >/dev/null
  fi
}

wait_ready() {
  local base_url="http://127.0.0.1:${SANDBOX_PORT}"
  echo "==> Waiting for PolicyGate (${base_url}/health) and gateway Clash API..."
  for i in $(seq 1 60); do
    if curl -fsS --max-time 2 "${base_url}/health" >/dev/null 2>&1 \
      && curl -fsS --max-time 2 "${base_url}/api/clash/version" >/dev/null 2>&1; then
      echo "==> Sandbox ready at ${base_url}"
      return 0
    fi
    sleep 1
  done
  echo "ERROR: Sandbox did not become ready within 60s." >&2
  docker ps -a --filter "name=sandbox-" >&2 || true
  docker logs --tail 40 sandbox-policygate >&2 || true
  docker logs --tail 40 sandbox-gateway >&2 || true
  exit 1
}

do_up() {
  local mode="$1"
  local driver="$2"
  validate_matrix "$mode" "$driver"
  local engine
  engine="$(detect_engine)"
  if [[ "$mode" == ha-* ]]; then
    if [[ "$engine" != compose ]]; then
      echo "ERROR: HA modes require Docker Compose." >&2
      exit 1
    fi
    case "${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}" in
      unix://*|npipe://*) ;;
      *) echo "ERROR: HA smoke requires a local Docker socket." >&2; exit 1 ;;
    esac
  fi
  echo "==> Starting PolicyGate sandbox (mode=${mode}, driver=${driver}, engine=${engine})"
  if [[ "$mode" != ha-* || -f "$RUNTIME_DIR/mode" ]]; then
    cleanup_containers_and_networks
  fi
  prepare_runtime "$mode" "$driver"
  if [[ "$mode" == ha-* ]]; then
    start_ha "$mode"
    return
  fi
  if [[ "$engine" == "compose" ]]; then
    start_with_compose "$mode" "$driver"
  else
    start_with_native_docker "$mode" "$driver"
  fi
  wait_ready
  if [[ "$driver" == "legacy_ssh" ]]; then
    # Pin the fixture key from the gateway itself before the first remote check.
    local host_key
    host_key="$(docker exec sandbox-gateway cat /etc/ssh/ssh_host_ed25519_key.pub)"
    printf '172.28.10.2 %s\n' "$host_key" > "$RUNTIME_DIR/policygate/secrets/ssh/known_hosts"
  fi
}

is_matching_sandbox_running() {
  local want_mode="$1"
  local want_driver="$2"
  [[ -f "$RUNTIME_DIR/mode" && -f "$RUNTIME_DIR/driver" ]] || return 1
  local cur_mode cur_driver
  cur_mode="$(cat "$RUNTIME_DIR/mode" 2>/dev/null || true)"
  cur_driver="$(cat "$RUNTIME_DIR/driver" 2>/dev/null || true)"
  [[ "$cur_mode" == "$want_mode" && "$cur_driver" == "$want_driver" ]] || return 1
  local pg_state gw_state
  pg_state="$(docker inspect --format '{{.State.Running}}' sandbox-policygate 2>/dev/null || true)"
  gw_state="$(docker inspect --format '{{.State.Running}}' sandbox-gateway 2>/dev/null || true)"
  [[ "$pg_state" == "true" && "$gw_state" == "true" ]]
}

cmd="${1:-}"
if [[ -z "$cmd" || "$cmd" == "-h" || "$cmd" == "--help" ]]; then
  usage
  exit 0
fi
shift

MODE=""
DRIVER=""
EXTRA_ARG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="${2:-}"
      shift 2
      ;;
    --mode=*)
      MODE="${1#*=}"
      shift
      ;;
    --driver)
      DRIVER="${2:-}"
      shift 2
      ;;
    --driver=*)
      DRIVER="${1#*=}"
      shift
      ;;
    *)
      EXTRA_ARG="$1"
      shift
      ;;
  esac
done

case "$cmd" in
  up)
    MODE="${MODE:-lite}"
    DRIVER="${DRIVER:-native_agent}"
    do_up "$MODE" "$DRIVER"
    ;;
  down)
    echo "==> Tearing down PolicyGate sandbox..."
    cleanup_containers_and_networks
    rm -rf "$RUNTIME_DIR"
    echo "==> Sandbox stopped and .runtime/ cleaned."
    ;;
  status)
    cur_mode="stopped"
    cur_driver="none"
    if [[ -f "$RUNTIME_DIR/mode" ]]; then
      cur_mode="$(cat "$RUNTIME_DIR/mode")"
    fi
    if [[ -f "$RUNTIME_DIR/driver" ]]; then
      cur_driver="$(cat "$RUNTIME_DIR/driver")"
    fi
    if [[ "$cur_mode" == ha-* ]]; then
      echo "Sandbox mode: ${cur_mode}, driver: ${cur_driver} (internal bridges only)"
    else
      echo "Sandbox mode: ${cur_mode}, driver: ${cur_driver} (port: 127.0.0.1:${SANDBOX_PORT})"
    fi
    docker ps -a --filter "name=sandbox-" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
    ;;
  logs)
    if [[ -n "$EXTRA_ARG" ]]; then
      docker logs -f --tail 100 "$EXTRA_ARG"
    else
      for c in "${ALL_CONTAINERS[@]}" sandbox-gateway-a sandbox-gateway-b sandbox-upstream; do
        if docker inspect "$c" >/dev/null 2>&1; then
          echo "===== ${c} ====="
          docker logs --tail 30 "$c" 2>&1 || true
        fi
      done
    fi
    ;;
  smoke)
    if [[ -z "$MODE" ]]; then
      if [[ -f "$RUNTIME_DIR/mode" ]]; then
        MODE="$(cat "$RUNTIME_DIR/mode")"
      else
        MODE="lite"
      fi
    fi
    if [[ -z "$DRIVER" ]]; then
      if [[ -f "$RUNTIME_DIR/driver" ]]; then
        DRIVER="$(cat "$RUNTIME_DIR/driver")"
      else
        DRIVER="native_agent"
      fi
    fi
    validate_matrix "$MODE" "$DRIVER"
    if [[ "$MODE" == ha-* ]]; then
      # Enrollment and fault injection need an unused cluster on every run.
      do_up "$MODE" "$DRIVER"
      exec python3 -u "$SANDBOX_DIR/ha_smoke_test.py" --mode "$MODE"
    fi
    if ! is_matching_sandbox_running "$MODE" "$DRIVER"; then
      echo "==> Matching sandbox (mode=${MODE}, driver=${DRIVER}) not running; starting automatically..."
      do_up "$MODE" "$DRIVER"
    fi
    python3 "$SANDBOX_DIR/smoke_test.py" \
      --mode "$MODE" \
      --driver "$DRIVER" \
      --base-url "http://127.0.0.1:${SANDBOX_PORT}" \
      --runtime-dir "$RUNTIME_DIR"
    ;;
  *)
    echo "ERROR: Unknown command '$cmd'" >&2
    usage
    exit 1
    ;;
esac
