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
#      with instant automatic rollback to the previous image ID and Compose inputs on failure.
#   4. One-click manual rollback via `--rollback`.
# ==============================================================================
set -euo pipefail
umask 077
PROJECT=""

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.stack.yml}"
COMPOSE_FILES=()
RESOLVED_COMPOSE_FILES=()
ENV_FILE="${ENV_FILE:-.env}"
IMAGE_REPO=""
TARGET_TAG=""
STATE_VOLUME="${GATEWAY_STATE_VOLUME:-}"
CONFIG_PATH="/var/lib/policygate-gateway/config.json"
PREFLIGHT_NETWORK="${GATEWAY_PREFLIGHT_NETWORK:-auto}"
HEALTH_TIMEOUT=45
STATE_FILE=".gateway-upgrade.prev"
SKIP_PULL=0
DRY_RUN=0
ROLLBACK_MODE=0
SERVICE_NAME="gateway"

usage() {
  cat <<'EOF'
Usage:
  scripts/upgrade-gateway.sh --target-tag <tag> [options]
  scripts/upgrade-gateway.sh --image <repository:tag> [options]
  scripts/upgrade-gateway.sh <tag> [options]
  scripts/upgrade-gateway.sh --rollback [options]

Options:
  --target-tag <tag>                Target gateway image tag (e.g. 2.0.1)
  --rollback                        Roll back gateway to the snapshot recorded in state file
  --image <ref>                     Tagged image or repository with --target-tag (default: GATEWAY_IMAGE or ghcr.io/jsl9208/policygate-gateway)
  -f, --compose-file <path>         Docker Compose file path (repeatable; default: docker-compose.stack.yml)
  --override-file <path>            Additional Compose override file path (repeatable; e.g. docker-compose.lxc-override.yml)
  --env-file <path>                 Compose env file path (default: .env)
  --state-volume <vol>              Docker volume name or host path mounted at /var/lib/policygate-gateway
  --config-path <path>              Config path inside container (default: /var/lib/policygate-gateway/config.json)
  --preflight-network <auto|none|host>
                                    Network mode for read-only sing-box check preflight (default: auto;
                                    tries none first and falls back to host on Docker 29 + unprivileged LXC sysctl restriction)
  --health-timeout <sec>            Seconds to wait for readiness (default: 45)
  --state-file <path>               Private snapshot pointer record path (default: .gateway-upgrade.prev)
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
  if [[ -n "$PROJECT" ]]; then args+=(-p "$PROJECT"); fi
  local f
  for f in "${RESOLVED_COMPOSE_FILES[@]}"; do
    args+=(-f "$f")
  done
  if [[ -f "$ENV_FILE" ]]; then
    args+=(--env-file "$ENV_FILE")
  fi
  "${args[@]}" "$@"
}

detect_state_volume() {
  if [[ -n "$STATE_VOLUME" ]]; then
    printf '%s' "$STATE_VOLUME"
    return 0
  fi
  local cid mount_name
  cid="$(gateway_id)" || return 1
  mount_name="$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/policygate-gateway"}}{{if .Name}}{{.Name}}{{else}}{{.Source}}{{end}}{{end}}{{end}}' "$cid")" || return 1
  [[ -n "$mount_name" ]] || return 1
  printf '%s' "$mount_name"
}

# A rollout must operate on exactly the Compose service that supplied the
# preflight volume. Never accept an unrelated container found by name.
gateway_id() {
  local cid
  cid="$(compose_cmd ps -q "$SERVICE_NAME")" || return 1
  [[ -n "$cid" && "$cid" != *$'\n'* ]] || return 1
  printf '%s' "$cid"
}

verify_rendered_image() {
  local rendered
  rendered="$(compose_cmd config --images "$SERVICE_NAME")" || return 1
  if [[ "$rendered" != "$1" ]]; then
    log_err "Rendered gateway image '$rendered' differs from '$1'. Check overrides and exported variables."
    return 1
  fi
}

wait_gateway_healthy() {
  local expected="$1" expected_ref="$2" cid id ref health
  local deadline=$((SECONDS + HEALTH_TIMEOUT))
  while (( SECONDS < deadline )); do
    if cid="$(gateway_id)"; then
      id="$(docker inspect --format '{{.Image}}' "$cid")" || return 1
      ref="$(docker inspect --format '{{.Config.Image}}' "$cid")" || return 1
      if [[ "$ref" != "$expected_ref" ]]; then
        log_err "Running gateway reference $ref differs from $expected_ref."
        return 1
      fi
      if [[ "$id" != "$expected" ]]; then
        log_err "Running gateway image ID $id differs from expected $expected."
        return 1
      fi
      health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid")" || return 1
      # Check /v1/readyz now as well as Docker's cached health result.
      if [[ "$health" == healthy ]] && docker exec "$cid" /usr/local/bin/gateway-ctl -healthcheck; then
        log_info "Gateway $cid ready with image $expected."
        return 0
      fi
    fi
    sleep 1
  done
  log_err "Gateway readiness timed out after ${HEALTH_TIMEOUT}s."
  return 1
}

absolute_path() {
  local dir
  dir="$(cd "$(dirname "$1")" && pwd -P)" || return 1
  printf '%s/%s\n' "$dir" "$(basename "$1")"
}

save_snapshot() {
  local root tmp f i=0
  # Keep env contents outside the project, build context and panel mounts.
  root="${XDG_STATE_HOME:-$HOME/.local/state}/policygate"
  mkdir -p "$root"
  SNAPSHOT="$(mktemp -d "$root/gateway.XXXXXXXX")"
  printf '%s\n' "$OLD_REF" > "$SNAPSHOT/ref"
  printf '%s\n' "$OLD_ID" > "$SNAPSHOT/id"
  printf '%s\n' "$PROJECT" > "$SNAPSHOT/project"
  absolute_path "$ENV_FILE" > "$SNAPSHOT/env-path"
  if [[ -f "$ENV_FILE" ]]; then cp -p "$ENV_FILE" "$SNAPSHOT/env"; fi
  for f in "${RESOLVED_COMPOSE_FILES[@]}"; do
    absolute_path "$f" >> "$SNAPSHOT/files"
    cp -p "$f" "$SNAPSHOT/compose.$i"
    i=$((i + 1))
  done
  # Keep the original layers reachable after the old container is removed,
  # even for a same-tag replacement.
  docker image tag "$OLD_ID" "policygate-rollback:${OLD_ID#sha256:}"
  tmp="$(mktemp "${STATE_FILE}.XXXXXX")"
  printf '%s\n' "$SNAPSHOT" > "$tmp"
  mv "$tmp" "$STATE_FILE"
  log_info "Saved gateway $OLD_REF ($OLD_ID) and Compose inputs in $SNAPSHOT."
}

restore_file() {
  local tmp
  if cmp -s "$1" "$2"; then return 0; fi
  tmp="$(mktemp "${2}.XXXXXX")" || return 1
  cp -p "$1" "$tmp" && mv "$tmp" "$2"
}

restore_snapshot() {
  local f i=0 actual
  OLD_REF="$(cat "$SNAPSHOT/ref")" || return 1
  OLD_ID="$(cat "$SNAPSHOT/id")" || return 1
  PROJECT="$(cat "$SNAPSHOT/project")" || return 1
  ENV_FILE="$(cat "$SNAPSHOT/env-path")" || return 1
  [[ -n "$OLD_REF" && -n "$OLD_ID" && -n "$PROJECT" && -n "$ENV_FILE" ]] || return 1
  RESOLVED_COMPOSE_FILES=()
  while IFS= read -r f; do
    restore_file "$SNAPSHOT/compose.$i" "$f" || return 1
    RESOLVED_COMPOSE_FILES+=("$f")
    i=$((i + 1))
  done < "$SNAPSHOT/files" || return 1
  (( i > 0 )) || return 1
  if [[ -f "$SNAPSHOT/env" ]]; then
    restore_file "$SNAPSHOT/env" "$ENV_FILE" || return 1
  else
    rm -f "$ENV_FILE" || return 1
  fi
  actual="$(docker image inspect --format '{{.Id}}' "$OLD_REF" 2>/dev/null)" || actual=""
  if [[ "$actual" != "$OLD_ID" ]]; then
    docker image tag "$OLD_ID" "$OLD_REF" || return 1
  fi
  [[ "$(docker image inspect --format '{{.Id}}' "$OLD_REF")" == "$OLD_ID" ]] || return 1
  # The previous deployment may have used shell interpolation differing from
  # the saved env. Pin its actual reference without editing the restored files.
  actual="$(compose_cmd config --images "$SERVICE_NAME")" || return 1
  if [[ "$actual" != "$OLD_REF" ]]; then
    printf 'services:\n  gateway:\n    image: "%s"\n' "$OLD_REF" > "$SNAPSHOT/image.yml" || return 1
    RESOLVED_COMPOSE_FILES+=("$SNAPSHOT/image.yml")
  fi
  verify_rendered_image "$OLD_REF" || return 1
  compose_cmd up -d --no-deps --no-build --pull never --force-recreate "$SERVICE_NAME" || return 1
  wait_gateway_healthy "$OLD_ID" "$OLD_REF" || return 1
  log_info "Restored $OLD_REF ($OLD_ID)."
}

abort_rollout() {
  trap - EXIT INT TERM
  log_err "Upgrade failed. Restoring the original deployment."
  if ! restore_snapshot; then
    log_err "CRITICAL: rollback failed. Inspect $SNAPSHOT and gateway readiness."
    exit 2
  fi
  exit 1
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

  if ! TARGET_ID="$(docker image inspect --format '{{.Id}}' "$full_image")" || [[ -z "$TARGET_ID" ]]; then
    log_err "Target image not found locally: ${full_image}"
    return 1
  fi

  full_image="$TARGET_ID"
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
      if (( ${#COMPOSE_FILES[@]} == 0 )); then COMPOSE_FILES+=("$COMPOSE_FILE"); fi
      COMPOSE_FILES+=("$2")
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

# A port in a registry address is not an image tag.
if [[ -z "$IMAGE_REPO" ]]; then
  IMAGE_REPO="${GATEWAY_IMAGE:-$(read_env_var "$ENV_FILE" "GATEWAY_IMAGE")}"
  IMAGE_REPO="${IMAGE_REPO:-ghcr.io/jsl9208/policygate-gateway}"
  IMAGE_REPO="${IMAGE_REPO%@*}"
elif [[ "${IMAGE_REPO##*/}" == *:* ]]; then
  if [[ -n "$TARGET_TAG" && "$TARGET_TAG" != "${IMAGE_REPO##*:}" ]]; then
    log_err "Conflicting --image and --target-tag."
    exit 2
  fi
  TARGET_TAG="${IMAGE_REPO##*:}"
fi
if [[ "${IMAGE_REPO##*/}" == *:* ]]; then
  IMAGE_REPO="${IMAGE_REPO%:*}"
fi

# Use the env file consistently for both config rendering and recreation.
unset GATEWAY_IMAGE GATEWAY_IMAGE_TAG
if (( ROLLBACK_MODE == 1 )); then
  SNAPSHOT="$(cat "$STATE_FILE")"
  if [[ ! -d "$SNAPSHOT" || ! -O "$SNAPSHOT" ]] || ! restore_snapshot; then
    log_err "Rollback failed. Check snapshot $STATE_FILE and gateway readiness."
    exit 2
  fi
  exit 0
fi

if [[ -z "$TARGET_TAG" ]]; then
  log_err "Supply --target-tag <tag>, --image <repository:tag> or --rollback."
  exit 2
fi
TARGET_FULL_IMAGE="${IMAGE_REPO}:${TARGET_TAG}"

if (( DRY_RUN == 0 )); then
  require_compose_files
  CID="$(gateway_id)" || { log_err "Expected one running Compose gateway."; exit 1; }
  OLD_REF="$(docker inspect --format '{{.Config.Image}}' "$CID")"
  OLD_ID="$(docker inspect --format '{{.Image}}' "$CID")"
  PROJECT="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$CID")"
  [[ -n "$OLD_REF" && -n "$OLD_ID" && -n "$PROJECT" ]] || { log_err "Cannot identify running deployment."; exit 1; }
  # Reject a pinned override before even pulling a mutable tag.
  GATEWAY_IMAGE="$TARGET_FULL_IMAGE" GATEWAY_IMAGE_TAG="$TARGET_TAG" verify_rendered_image "$TARGET_FULL_IMAGE"
  # A forgotten override changes more than the image. Require the actual
  # deployment's ordered inputs before saving a rollback snapshot.
  DEPLOYED_FILES="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$CID")"
  REQUESTED_FILES=""
  for f in "${RESOLVED_COMPOSE_FILES[@]}"; do
    REQUESTED_FILES="${REQUESTED_FILES}${REQUESTED_FILES:+,}$(absolute_path "$f")"
  done
  if [[ -n "$DEPLOYED_FILES" && "$DEPLOYED_FILES" != "$REQUESTED_FILES" && "$DEPLOYED_FILES" != "$REQUESTED_FILES,"*/gateway.*/image.yml ]]; then
    log_err "Compose inputs differ from the running deployment. Supply the original ordered -f files: $DEPLOYED_FILES"
    exit 1
  fi
fi

RESOLVED_VOLUME="$(detect_state_volume)" || { log_err "Cannot identify gateway state. Pass --state-volume."; exit 1; }
run_preflight_check "$TARGET_FULL_IMAGE" "$RESOLVED_VOLUME" "$CONFIG_PATH"
if (( DRY_RUN == 1 )); then
  log_info "Dry-run complete. Preflight passed."
  exit 0
fi

[[ "$(gateway_id)" == "$CID" ]] || { log_err "Gateway changed during preflight."; exit 1; }
save_snapshot
trap abort_rollout EXIT
trap 'exit 1' INT TERM
write_env_var "$ENV_FILE" GATEWAY_IMAGE "$TARGET_FULL_IMAGE"
write_env_var "$ENV_FILE" GATEWAY_IMAGE_TAG "$TARGET_TAG"
verify_rendered_image "$TARGET_FULL_IMAGE"
[[ "$(docker image inspect --format '{{.Id}}' "$TARGET_FULL_IMAGE")" == "$TARGET_ID" ]] || { log_err "Target tag moved after preflight."; exit 1; }
compose_cmd up -d --no-deps --no-build --pull never --force-recreate "$SERVICE_NAME"
wait_gateway_healthy "$TARGET_ID" "$TARGET_FULL_IMAGE"
trap - EXIT INT TERM
log_info "Gateway upgrade to $TARGET_FULL_IMAGE verified."
