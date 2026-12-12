#!/usr/bin/env bash
# ==============================================================================
# PolicyGate Native Gateway Safe Kernel Upgrade & Rollback Guard
# ==============================================================================
# Upgrades ONLY the immutable `policygate-gateway` image tag with:
#   1. Zero-impact read-only preflight (`docker run --rm --network none|host --cap-drop ALL ... sing-box check`)
#      against the live `gateway-state` volume before touching any running container.
#   2. State recording (`.gateway-upgrade.prev`) and gateway-only rollout
#      (`docker compose ... up -d --no-deps gateway`, never touching `panel` or `dns`).
#   3. Automatic health verification (`healthy` within `--health-timeout` seconds)
#      with instant automatic rollback to the previous image tag on failure.
#   4. One-click manual rollback via `--rollback`.
# ==============================================================================
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.stack.yml}"
COMPOSE_FILES=()
OVERRIDE_FILES=()
RESOLVED_COMPOSE_FILES=()
ENV_FILE="${ENV_FILE:-.env}"
IMAGE_REPO="${GATEWAY_IMAGE:-}"
TARGET_TAG=""
STATE_VOLUME="${GATEWAY_STATE_VOLUME:-}"
CONFIG_PATH="/var/lib/policygate-gateway/config.json"
PREFLIGHT_NETWORK="${GATEWAY_PREFLIGHT_NETWORK:-auto}"
HEALTH_TIMEOUT=15
STATE_FILE=".gateway-upgrade.prev"
SKIP_PULL=0
DRY_RUN=0
ROLLBACK_MODE=0
SERVICE_NAME="gateway"

usage() {
  cat <<'EOF'
Usage:
  scripts/upgrade-gateway.sh --target-tag <tag> [options]
  scripts/upgrade-gateway.sh <tag> [options]
  scripts/upgrade-gateway.sh --rollback [options]

Options:
  --target-tag <tag>                Target gateway image tag (e.g. singbox-1.14.9)
  --rollback                        Roll back gateway to the previous tag recorded in state file
  --image <repo>                    Gateway image repository (default: GATEWAY_IMAGE from env file or policygate-gateway)
  -f, --compose-file <path>         Docker Compose file path (repeatable; default: docker-compose.stack.yml)
  --override-file <path>            Additional Compose override file path (repeatable; e.g. docker-compose.lxc-override.yml)
  --env-file <path>                 Compose env file path (default: .env)
  --state-volume <vol>              Docker volume name or host path mounted at /var/lib/policygate-gateway
  --config-path <path>              Config path inside container (default: /var/lib/policygate-gateway/config.json)
  --preflight-network <auto|none|host>
                                    Network mode for read-only sing-box check preflight (default: auto;
                                    tries none first and falls back to host on Docker 29 + unprivileged LXC sysctl restriction)
  --health-timeout <sec>            Seconds to wait for healthy status (default: 15)
  --state-file <path>               Previous-tag state record path (default: .gateway-upgrade.prev)
  --skip-pull                       Skip `docker pull` (use local image)
  --dry-run                         Run read-only preflight check only without switching containers
  -h, --help                        Show this help message
EOF
}

log_info() {
  printf '[upgrade-gateway] %s\n' "$*"
}

log_err() {
  printf '[upgrade-gateway] ERROR: %s\n' "$*" >&2
}

read_env_var() {
  local file="$1"
  local key="$2"
  if [[ ! -f "$file" ]]; then
    return 0
  fi
  local line
  line="$(grep -E "^[[:space:]]*${key}=" "$file" | tail -n 1 || true)"
  if [[ -z "$line" ]]; then
    return 0
  fi
  local val="${line#*=}"
  val="${val%$'\r'}"
  # Strip optional matching single/double quotes
  if [[ "$val" =~ ^\"(.*)\"$ ]]; then
    val="${BASH_REMATCH[1]}"
  elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
    val="${BASH_REMATCH[1]}"
  fi
  printf '%s' "$val"
}

write_env_var() {
  local file="$1"
  local key="$2"
  local val="$3"
  local dir
  dir="$(dirname "$file")"
  mkdir -p "$dir"
  local tmp
  tmp="$(mktemp "${dir}/.env.upgrade.XXXXXX")"
  if [[ -f "$file" ]]; then
    awk -v k="$key" -v v="$val" '
      BEGIN { updated = 0 }
      $0 ~ "^[[:space:]]*" k "=" {
        print k "=" v
        updated = 1
        next
      }
      { print }
      END {
        if (!updated) {
          print k "=" v
        }
      }
    ' "$file" > "$tmp"
  else
    printf '%s=%s\n' "$key" "$val" > "$tmp"
  fi
  mv "$tmp" "$file"
}

resolve_compose_files() {
  RESOLVED_COMPOSE_FILES=()
  if (( ${#COMPOSE_FILES[@]} > 0 )); then
    RESOLVED_COMPOSE_FILES+=("${COMPOSE_FILES[@]}")
  else
    RESOLVED_COMPOSE_FILES+=("$COMPOSE_FILE")
  fi
  if (( ${#OVERRIDE_FILES[@]} > 0 )); then
    RESOLVED_COMPOSE_FILES+=("${OVERRIDE_FILES[@]}")
  fi
}

all_compose_files_exist() {
  local f
  if (( ${#RESOLVED_COMPOSE_FILES[@]} == 0 )); then
    return 1
  fi
  for f in "${RESOLVED_COMPOSE_FILES[@]}"; do
    if [[ ! -f "$f" ]]; then
      return 1
    fi
  done
  return 0
}

require_compose_files() {
  local f
  for f in "${RESOLVED_COMPOSE_FILES[@]}"; do
    if [[ ! -f "$f" ]]; then
      log_err "Compose file not found: ${f}"
      exit 1
    fi
  done
}

compose_cmd() {
  local args=(docker compose)
  local f
  for f in "${RESOLVED_COMPOSE_FILES[@]}"; do
    args+=(-f "$f")
  done
  if [[ -f "$ENV_FILE" ]]; then
    args+=(--env-file "$ENV_FILE")
  fi
  "${args[@]}" "$@"
}

detect_gateway_container_id() {
  local cid=""
  if all_compose_files_exist; then
    cid="$(compose_cmd ps -q "$SERVICE_NAME" 2>/dev/null | head -n 1 || true)"
  fi
  if [[ -z "$cid" ]]; then
    cid="$(docker ps -q --filter "name=^/policygate-gateway$" 2>/dev/null | head -n 1 || true)"
  fi
  printf '%s' "$cid"
}

detect_state_volume() {
  if [[ -n "$STATE_VOLUME" ]]; then
    printf '%s' "$STATE_VOLUME"
    return 0
  fi
  local cid
  cid="$(detect_gateway_container_id)"
  if [[ -n "$cid" ]]; then
    local mount_name
    mount_name="$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/policygate-gateway"}}{{if .Name}}{{.Name}}{{else}}{{.Source}}{{end}}{{end}}{{end}}' "$cid" 2>/dev/null || true)"
    if [[ -n "$mount_name" ]]; then
      printf '%s' "$mount_name"
      return 0
    fi
  fi
  local vol_candidate
  vol_candidate="$(docker volume ls --format '{{.Name}}' 2>/dev/null | grep -E '(^|_)gateway-state$' | head -n 1 || true)"
  if [[ -n "$vol_candidate" ]]; then
    printf '%s' "$vol_candidate"
    return 0
  fi
  return 1
}

detect_current_tag() {
  local tag_from_env
  tag_from_env="$(read_env_var "$ENV_FILE" "GATEWAY_IMAGE_TAG")"
  if [[ -n "$tag_from_env" ]]; then
    printf '%s' "$tag_from_env"
    return 0
  fi
  local sb_ver
  sb_ver="$(read_env_var "$ENV_FILE" "SINGBOX_VERSION")"
  if [[ -n "$sb_ver" ]]; then
    printf 'singbox-%s' "$sb_ver"
    return 0
  fi
  local cid
  cid="$(detect_gateway_container_id)"
  if [[ -n "$cid" ]]; then
    local img
    img="$(docker inspect --format '{{.Config.Image}}' "$cid" 2>/dev/null || true)"
    if [[ "$img" == *:* ]]; then
      printf '%s' "${img##*:}"
      return 0
    fi
  fi
  printf 'singbox-1.12.25'
}

wait_gateway_healthy() {
  local timeout_sec="$1"
  local elapsed=0
  local cid=""
  while (( elapsed < timeout_sec )); do
    cid="$(detect_gateway_container_id)"
    if [[ -n "$cid" ]]; then
      local state_str health_str
      state_str="$(docker inspect --format '{{.State.Status}}' "$cid" 2>/dev/null || true)"
      health_str="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid" 2>/dev/null || true)"
      if [[ "$health_str" == "healthy" ]]; then
        log_info "Gateway container (${cid:0:12}) is healthy after ${elapsed}s."
        return 0
      fi
      if [[ "$state_str" == "exited" || "$state_str" == "dead" ]]; then
        log_err "Gateway container (${cid:0:12}) terminated unexpectedly (status=${state_str})."
        docker logs --tail 30 "$cid" >&2 || true
        return 1
      fi
    fi
    sleep 1
    elapsed=$((elapsed + 1))
  done
  log_err "Gateway container did not become healthy within ${timeout_sec}s."
  if [[ -n "$cid" ]]; then
    docker logs --tail 30 "$cid" >&2 || true
  fi
  return 1
}

run_singbox_check_container() {
  local net_mode="$1"
  local full_image="$2"
  local volume_src="$3"
  local cfg_path="$4"

  docker run --rm \
    --network "$net_mode" \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --entrypoint /usr/local/bin/sing-box \
    -v "${volume_src}:/var/lib/policygate-gateway:ro" \
    "$full_image" \
    check -c "$cfg_path"
}

run_preflight_check() {
  local full_image="$1"
  local volume_src="$2"
  local cfg_path="$3"

  if (( SKIP_PULL == 0 )); then
    log_info "Pulling target gateway image: ${full_image}"
    docker pull "$full_image"
  else
    log_info "Skipping docker pull (--skip-pull); verifying local image ${full_image}"
  fi

  if ! docker image inspect "$full_image" >/dev/null 2>&1; then
    log_err "Target image not found locally: ${full_image}"
    return 1
  fi

  if [[ "$volume_src" != /* ]]; then
    if ! docker volume inspect "$volume_src" >/dev/null 2>&1; then
      log_err "Docker state volume not found: ${volume_src}"
      return 1
    fi
  elif [[ ! -d "$volume_src" ]]; then
    log_err "Host state directory not found: ${volume_src}"
    return 1
  fi

  if [[ "$PREFLIGHT_NETWORK" == "none" || "$PREFLIGHT_NETWORK" == "host" ]]; then
    log_info "Running zero-impact read-only preflight: sing-box check -c ${cfg_path} (volume=${volume_src}, network=${PREFLIGHT_NETWORK})"
    if ! run_singbox_check_container "$PREFLIGHT_NETWORK" "$full_image" "$volume_src" "$cfg_path"; then
      log_err "Preflight sing-box check FAILED for ${full_image}. Production gateway was NOT touched."
      return 1
    fi
    log_info "Preflight sing-box check PASSED for ${full_image}."
    return 0
  fi

  # auto mode: try --network none first; fall back to --network host ONLY on Docker 29 + unprivileged LXC sysctl restriction.
  log_info "Running zero-impact read-only preflight: sing-box check -c ${cfg_path} (volume=${volume_src}, network=none [auto])"
  local out=""
  local rc=0
  set +e
  out="$(run_singbox_check_container "none" "$full_image" "$volume_src" "$cfg_path" 2>&1)"
  rc=$?
  set -e

  if (( rc == 0 )); then
    if [[ -n "$out" ]]; then
      printf '%s\n' "$out"
    fi
    log_info "Preflight sing-box check PASSED for ${full_image}."
    return 0
  fi

  if printf '%s' "$out" | grep -Eiq 'ip_unprivileged_port_start|reopen fd'; then
    log_info "Detected Docker 29 / unprivileged LXC network namespace sysctl restriction (ip_unprivileged_port_start / reopen fd)."
    log_info "Retrying zero-privilege read-only static preflight with --network host --cap-drop ALL --security-opt no-new-privileges:true (sing-box check binds no ports)."
    if ! run_singbox_check_container "host" "$full_image" "$volume_src" "$cfg_path"; then
      log_err "Preflight sing-box check FAILED for ${full_image} (network=host fallback). Production gateway was NOT touched."
      return 1
    fi
    log_info "Preflight sing-box check PASSED for ${full_image} (via network=host fallback)."
    return 0
  fi

  if [[ -n "$out" ]]; then
    printf '%s\n' "$out" >&2
  fi
  log_err "Preflight sing-box check FAILED for ${full_image}. Production gateway was NOT touched."
  return 1
}

# ---------------- Argument Parsing ----------------

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-tag)
      [[ $# -ge 2 ]] || { log_err "--target-tag requires a value"; exit 2; }
      TARGET_TAG="$2"
      shift 2
      ;;
    --rollback)
      ROLLBACK_MODE=1
      shift
      ;;
    --image)
      [[ $# -ge 2 ]] || { log_err "--image requires a value"; exit 2; }
      IMAGE_REPO="$2"
      shift 2
      ;;
    -f|--compose-file)
      [[ $# -ge 2 ]] || { log_err "$1 requires a value"; exit 2; }
      COMPOSE_FILES+=("$2")
      shift 2
      ;;
    --override-file)
      [[ $# -ge 2 ]] || { log_err "--override-file requires a value"; exit 2; }
      OVERRIDE_FILES+=("$2")
      shift 2
      ;;
    --env-file)
      [[ $# -ge 2 ]] || { log_err "--env-file requires a value"; exit 2; }
      ENV_FILE="$2"
      shift 2
      ;;
    --state-volume)
      [[ $# -ge 2 ]] || { log_err "--state-volume requires a value"; exit 2; }
      STATE_VOLUME="$2"
      shift 2
      ;;
    --config-path)
      [[ $# -ge 2 ]] || { log_err "--config-path requires a value"; exit 2; }
      CONFIG_PATH="$2"
      shift 2
      ;;
    --preflight-network)
      [[ $# -ge 2 ]] || { log_err "--preflight-network requires a value"; exit 2; }
      PREFLIGHT_NETWORK="$2"
      shift 2
      ;;
    --health-timeout)
      [[ $# -ge 2 ]] || { log_err "--health-timeout requires a value"; exit 2; }
      HEALTH_TIMEOUT="$2"
      shift 2
      ;;
    --state-file)
      [[ $# -ge 2 ]] || { log_err "--state-file requires a value"; exit 2; }
      STATE_FILE="$2"
      shift 2
      ;;
    --skip-pull)
      SKIP_PULL=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      log_err "Unknown option: $1"
      usage >&2
      exit 2
      ;;
    *)
      if [[ -z "$TARGET_TAG" ]]; then
        TARGET_TAG="$1"
        shift
      else
        log_err "Unexpected positional argument: $1"
        usage >&2
        exit 2
      fi
      ;;
  esac
done

if ! [[ "$HEALTH_TIMEOUT" =~ ^[0-9]+$ ]] || (( HEALTH_TIMEOUT < 1 )); then
  log_err "--health-timeout must be a positive integer (got: ${HEALTH_TIMEOUT})"
  exit 2
fi

case "$PREFLIGHT_NETWORK" in
  auto|none|host) ;;
  *)
    log_err "--preflight-network must be one of auto, none, host (got: ${PREFLIGHT_NETWORK})"
    exit 2
    ;;
esac

resolve_compose_files

if ! command -v docker >/dev/null 2>&1; then
  log_err "docker CLI is required but not found in PATH."
  exit 1
fi

if [[ -z "$IMAGE_REPO" ]]; then
  IMAGE_REPO="$(read_env_var "$ENV_FILE" "GATEWAY_IMAGE")"
fi
if [[ -z "$IMAGE_REPO" ]]; then
  IMAGE_REPO="policygate-gateway"
fi

# ---------------- Rollback Mode ----------------

if (( ROLLBACK_MODE == 1 )); then
  if [[ ! -f "$STATE_FILE" ]]; then
    log_err "Rollback state file not found: ${STATE_FILE}"
    exit 1
  fi
  PREV_TAG="$(tr -d '[:space:]' < "$STATE_FILE")"
  if [[ -z "$PREV_TAG" ]]; then
    log_err "Rollback state file is empty: ${STATE_FILE}"
    exit 1
  fi
  require_compose_files
  log_info "Rolling back gateway to previous tag: ${IMAGE_REPO}:${PREV_TAG}"
  write_env_var "$ENV_FILE" "GATEWAY_IMAGE" "$IMAGE_REPO"
  write_env_var "$ENV_FILE" "GATEWAY_IMAGE_TAG" "$PREV_TAG"
  compose_cmd up -d --no-deps "$SERVICE_NAME"
  wait_gateway_healthy "$HEALTH_TIMEOUT"
  log_info "Rollback to ${IMAGE_REPO}:${PREV_TAG} succeeded."
  exit 0
fi

# ---------------- Upgrade Mode ----------------

if [[ -z "$TARGET_TAG" ]]; then
  log_err "Either --target-tag <tag> or --rollback is required."
  usage >&2
  exit 2
fi

RESOLVED_VOLUME="$(detect_state_volume || true)"
if [[ -z "$RESOLVED_VOLUME" ]]; then
  log_err "Unable to auto-detect gateway state volume; pass --state-volume <volume-or-host-path>."
  exit 1
fi

TARGET_FULL_IMAGE="${IMAGE_REPO}:${TARGET_TAG}"

# Step 1: Zero-impact read-only preflight check
run_preflight_check "$TARGET_FULL_IMAGE" "$RESOLVED_VOLUME" "$CONFIG_PATH"

if (( DRY_RUN == 1 )); then
  log_info "Dry-run complete (--dry-run): preflight passed; no containers or env files were modified."
  exit 0
fi

require_compose_files

# Step 2: Record previous tag and roll out ONLY `gateway`
PREV_TAG="$(detect_current_tag)"
printf '%s\n' "$PREV_TAG" > "$STATE_FILE"
log_info "Recorded previous gateway tag '${PREV_TAG}' -> ${STATE_FILE}"

write_env_var "$ENV_FILE" "GATEWAY_IMAGE" "$IMAGE_REPO"
write_env_var "$ENV_FILE" "GATEWAY_IMAGE_TAG" "$TARGET_TAG"

log_info "Rolling out gateway ONLY (panel & dns untouched): ${TARGET_FULL_IMAGE}"
if ! compose_cmd up -d --no-deps "$SERVICE_NAME"; then
  log_err "docker compose up failed; attempting automatic rollback to ${PREV_TAG}."
  write_env_var "$ENV_FILE" "GATEWAY_IMAGE_TAG" "$PREV_TAG"
  compose_cmd up -d --no-deps "$SERVICE_NAME" || true
  exit 1
fi

# Step 3: Health check & automatic rollback on failure
if wait_gateway_healthy "$HEALTH_TIMEOUT"; then
  log_info "Gateway upgrade to ${TARGET_FULL_IMAGE} completed and verified healthy."
  exit 0
fi

log_err "New gateway failed health verification; rolling back automatically to ${IMAGE_REPO}:${PREV_TAG}..."
write_env_var "$ENV_FILE" "GATEWAY_IMAGE_TAG" "$PREV_TAG"
if compose_cmd up -d --no-deps "$SERVICE_NAME" && wait_gateway_healthy "$HEALTH_TIMEOUT"; then
  log_err "Automatic rollback to ${IMAGE_REPO}:${PREV_TAG} succeeded. Upgrade aborted."
else
  log_err "CRITICAL: Automatic rollback to ${IMAGE_REPO}:${PREV_TAG} also failed health check; manual intervention required."
fi
exit 1
