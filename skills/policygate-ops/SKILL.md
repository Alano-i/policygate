---
name: policygate-ops
description: Deploy, upgrade, migrate, configure multi-gateway HA pools, integrate routers, and troubleshoot PolicyGate v3.0 (native systemd, 2-container split stack, standalone standby gateway, AIO, or client-only) with strict non-destructive triage and [NEED_HUMAN] safety gates.
---

# PolicyGate Operations Skill (`policygate-ops`)

Use this skill when operating a user's self-hosted PolicyGate deployment: initial setup, choosing between native systemd, 2-container split (`docker-compose.stack.yml`), AIO (`docker-compose.aio.yml`), or `client_only`, zero-drop `panel` upgrades, legacy 3+1 upgrade transitions, lossless AIO-to-split migrations, per-router integration, or offline/live troubleshooting.

## Hard Safety Rules (Non-Negotiable)

1. **Never collect or print secrets**: Never ask the user to paste subscription URLs, `ADMIN_TOKEN`, `clash_api.secret`, AdGuard Home credentials, UniFi API keys, iKuai credentials, OpenWrt SSH credentials, ASUS router SSH/WebUI credentials, or SSH private keys in chat. Never print `./secrets/*`, `.env`, `.env.aio`, or `.env.stack`.
2. **Never edit tracked Compose files**: Keep `docker-compose.yml`, `docker-compose.aio.yml`, and `docker-compose.stack.yml` untouched. Customize only via untracked `.env*` or `docker-compose.override.yml`.
3. **Always gate traffic-disrupting changes behind `[NEED_HUMAN]`**: Before modifying router DHCP/PBR/WAN/NAT settings, writing host `sysctl` / firewall rules, stopping/restarting the data-plane `gateway` container, or applying `extras/pbr-return`, present the exact change plan and complete rollback procedure (including DNS restoration if DHCP Option 6 changes), and wait for explicit human confirmation.
4. **Never guess network parameters**: Discover interfaces, IPs, and listening ports via read-only inspection or ask the user first.
5. **Canary before full cutover**: For any router integration, follow `backup -> 1 test device canary (e.g. 192.168.1.100, keeping DNS scoped to the canary) -> verify domestic/overseas/DNS -> full cutover`.

---

## Native Linux with systemd

For Debian or Ubuntu VM/LXC without Docker, follow the [systemd runbook](../../docs/SYSTEMD-INSTALL.md) in place of Compose workflows. Keep the router safety rules above.

1. Verify the installer and archive against the release SHA256SUMS. Run `sudo bash policygate-systemd.sh preflight`. Report port 53 owners, LXC capability gaps and sysctl changes. Offer `--disable-dns` to preserve the existing resolver.
2. After approval for host changes, use `sudo bash policygate-systemd.sh install --mode stack` and check `sudo policygate-manage status`. Keep the network mode at `none` until interfaces and return routes are confirmed. Never display `/etc/policygate` credentials.
3. Use `sudo policygate-manage upgrade --panel-only` for a split panel update. Compare gateway and sing-box PIDs and verify DNS. Schedule `upgrade --full` or `rollback` during maintenance. Failed activation triggers automatic recovery. Keep data with `uninstall --keep-data` after removing upstream traffic steering.
4. Native systemd installs also ship on-demand `policygate-updater.path` / `policygate-updater.service` units for Web UI self-updates (`System Settings -> System Update`, backed by admin-only `/api/system/update*` endpoints). Web upgrades run `upgrade --full` with independent root-side official `SHA256SUMS` verification and briefly restart gateway/panel; inspect `journalctl -u policygate-updater` when troubleshooting. Docker deployments stay read-only in this drawer and only check releases / show the Compose pull command.
5. **Decoupled `sing-box` kernel updates (native systemd only)**: Native installs store `sing-box` slots under `/opt/policygate/kernel/v<X.Y.Z>/` with an atomic `current` symlink (retaining up to 5 deduplicated versions) so main-app `upgrade` / `rollback` never overwrites the kernel. Use `sudo policygate-manage kernel-list`, `sudo policygate-manage kernel-install --file <sing-box-bin> --version <X.Y.Z> [--sha256 <hex>]`, or `sudo policygate-manage kernel-rollback --version <X.Y.Z>` on the host, or trigger manual updates/rollbacks in the Web UI drawer via admin-only CSRF-protected `POST /api/system/kernel/{check,apply,rollback}` (requires `upgrade --full` so the updater carries the kernel capability marker; `stack` mode restarts only `policygate-gateway.service`, while `aio` mode restarts `policygate-aio.service`). Set `SYSUPDATE_KERNEL_ENABLED=0` to disable online kernel checks; Docker and remote-gateway deployments remain strictly read-only.

## Workflow 1: Pre-Flight Host & Router Environment Detection (`[AUTO]` Read-Only)

Run read-only checks first to determine host readiness and detect existing services:

```bash
docker --version && docker compose version
uname -r
lsmod 2>/dev/null | grep -E 'nf_tables|nft_tproxy|nf_tproxy_ipv4|nf_conntrack' || true
ip -4 -o addr show
ip -4 route show default
sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.all.send_redirects 2>/dev/null || true
if command -v ss >/dev/null 2>&1 && ports=$(ss -lntu); then
  printf '%s\n' "$ports" | grep -E ':(53|1053|3000|7890|7895|8080|9095)[[:space:]]' || true
elif command -v netstat >/dev/null 2>&1 && ports=$(netstat -lntu); then
  printf '%s\n' "$ports" | grep -E ':(53|1053|3000|7890|7895|8080|9095)[[:space:]]' || true
else
  echo "ss/netstat unavailable; verify ports manually" >&2
fi
docker ps -a --filter name=policygate --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
```

Identify and report to the user:
- Whether Docker Compose v2 is ready and whether an existing PolicyGate instance (`policygate` AIO, 2-container split, or legacy 3+1 with `policygate-dns`) is already running;
- Whether host TCP/UDP `:53` is occupied (e.g. `systemd-resolved` stub listener, `dnsmasq`, or external AdGuard Home);
- Whether `ip_forward=1`, `rp_filter=0`, and `send_redirects=0` (required for `side_router`) are already set;
- Which router platform the user runs (`UniFi`, `iKuai`, `OpenWrt`, `RouterOS`, `OPNsense/pfSense`, or consumer router) and desired networking mode (`client_only`, `side_router`, or `pbr_return`).

---

## Workflow 2: Deployment Selection & Launch

Choose the deployment architecture with the user:

| Architecture | Compose File | Containers | Best For |
| :--- | :--- | :--- | :--- |
| **Recommended: 2-Container Split** | `docker-compose.stack.yml` | `gateway` (built-in `:53` DNS + TProxy) + `panel` (`cap_drop: [ALL]`) | Production transparent gateway; zero-drop `panel` upgrades without interrupting forwarding/DNS. Optional `--profile agh` or `--profile conn-agent`. |
| **Single-Container AIO** | `docker-compose.aio.yml` | `policygate` (`--role=aio`, in-process control + built-in `:53` DNS) | Simplest single-container host install; container restart briefly interrupts forwarding and DNS. |
| **Client-Only / External Panel** | `docker-compose.yml` | `policygate` (`--role=panel` only) | Multi-client subscription hosting (`client_only`) or connecting to an existing external OpenWrt/Linux gateway via SSH. |

### Recommended 2-Container Split (`docker-compose.stack.yml`)

1. `[AUTO]` Prepare directories, `0600` control token (never print it), and `.env.stack`:
   ```bash
   umask 077
   mkdir -p ./data ./secrets && chmod 700 ./secrets
   if [ ! -f ./secrets/gateway-ctl.token ]; then
     openssl rand -hex 32 > ./secrets/gateway-ctl.token
     chmod 600 ./secrets/gateway-ctl.token
   fi
   cp -n .env.stack.example .env.stack
   ```
   Fill non-secret network fields (`SUB_BASE_URL`, `GATEWAY_NETWORK_MODE`, `GATEWAY_LAN_IFACE`, `GATEWAY_LAN_SUBNET`, `GATEWAY_LAN_IP`, and for `pbr_return`: `GATEWAY_TRANSIT_IFACE`, `GATEWAY_PBR_GW`, optional `PBR_PEER_IP`, plus `GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS=223.5.5.5,119.29.29.29`). Keep `GATEWAY_BUILTIN_DNS_ENABLED=1` and `AGH_URL=` for default 2-container mode.
2. `[NEED_HUMAN]` If `GATEWAY_NETWORK_MODE` is `side_router` or `pbr_return` (or host `sysctl` / `:53` changes are needed), display exact changes and rollback command (`GATEWAY_NETWORK_MODE=none` or `docker compose -f docker-compose.stack.yml --env-file .env.stack down`) and obtain explicit approval before starting.
3. `[AUTO]` Validate and start ONLY the 2 default containers (`gateway` + `panel`):
   ```bash
   docker compose -f docker-compose.stack.yml --env-file .env.stack config -q
   docker compose -f docker-compose.stack.yml --env-file .env.stack config --services
   # Default GHCR 2.7.0 images, no compilation (~17 s in the ARM64 drill).
   docker compose -f docker-compose.stack.yml --env-file .env.stack up -d
   # Local source build instead: docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build
   curl -fsS http://127.0.0.1:8080/health
   ```
   - Optional external AdGuard Home: set `GATEWAY_BUILTIN_DNS_ENABLED=0`, `GATEWAY_DNS_PORT=1053`, `AGH_URL=http://host.docker.internal:3000` and append `--profile agh`.
   - Optional container attribution probe: append `--profile conn-agent`.

### Single-Container AIO (`docker-compose.aio.yml`)

Start safely with `GATEWAY_NETWORK_MODE=none` first, let the user complete Web UI onboarding & initial publish, then gate enabling `side_router` / `pbr_return` behind `[NEED_HUMAN]`:

```bash
umask 077
mkdir -p ./data ./secrets && chmod 700 ./secrets
cp -n .env.aio.example .env.aio
docker compose --env-file .env.aio -f docker-compose.aio.yml config -q
# Default GHCR 2.7.0 images, no compilation (~17 s in the ARM64 drill).
docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --wait
# Local source build instead: docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --build --wait
docker exec policygate policygate healthcheck
```

---

## Workflow 3: Zero-Drop Panel Upgrade, Legacy 3+1 Transition & AIO-to-Split Migration

### Zero-Drop Panel-Only Upgrade (Split Stack)

Upgrading `panel` NEVER interrupts data-plane `gateway` forwarding or built-in `:53` DNS. **ALWAYS preserve `--env-file .env.stack` and any custom `-f` override files** (e.g. `-f docker-compose.lxc-override.yml`) so `ADMIN_TOKEN`, bind ports, and image tags are never dropped:

```bash
# Prebuilt GHCR image upgrade (or set PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> in .env.stack):
PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
  docker compose -f docker-compose.stack.yml --env-file .env.stack pull panel && \
PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
  docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --no-deps --force-recreate panel

# Local source build upgrade:
docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build --no-deps --force-recreate panel
```

Verify `curl -fsS http://127.0.0.1:8080/health` returns `{"status":"ok"}` and `docker ps` shows `policygate-gateway` uptime unchanged.

> `[NEED_HUMAN]` Gate: Upgrading or restarting the `gateway` data-plane container DOES briefly interrupt active traffic. Always confirm a maintenance window and run read-only preflight with an explicit target tag first:
> ```bash
> ./scripts/upgrade-gateway.sh --compose-file docker-compose.stack.yml --env-file .env.stack --target-tag 2.7.0 --dry-run
> ```

Use a published PolicyGate release tag such as `2.7.0` for GHCR. A saved `GATEWAY_IMAGE` selects the repository. For a custom local build use `--image policygate-gateway:singbox-1.14.9 --skip-pull` instead of `--target-tag`.

### Upgrading Legacy 3+1 Split Installations (External AdGuard Home)

Because `dns` is now gated under `profiles: ["agh"]`, restarting a legacy 3+1 stack without `--profile agh` will leave port `:53` unserved unless migrated. Confirm with `[NEED_HUMAN]` which path to take:
- **Path A (Keep external AdGuard Home)**: Keep `GATEWAY_BUILTIN_DNS_ENABLED=0` and `AGH_URL` in `.env.stack`, and always include `--profile agh`:
  ```bash
  docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh up -d
  ```
- **Path B (Consolidate to 2-container built-in `:53` DNS)**:
  1. Stop and remove legacy `dns` container (`docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh stop dns && docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh rm -f dns`);
  2. Set `GATEWAY_BUILTIN_DNS_ENABLED=1`, clear `AGH_URL=`, remove any explicit `GATEWAY_DNS_PORT=1053` in `.env.stack`, and start default 2-container `gateway` + `panel`;
  3. Reconcile saved panel DNS provider / AGH settings in Web UI (`secrets/runtime_settings.json` and `secrets/agh.env`), then verify `dig +short +time=2 @127.0.0.1 www.baidu.com`.

### Lossless Migration: AIO (`docker-compose.aio.yml`) -> 2-Container Split (`docker-compose.stack.yml`)

`[NEED_HUMAN]` Confirm brief cutover window (tens of seconds while switching containers and releasing `:53` / `:7895` / `:8080`), then execute:

1. Back up `./data`, `./secrets`, and `.env.aio`:
   ```bash
   tar -czf policygate-aio-backup-$(date +%Y%m%d).tar.gz ./data ./secrets .env.aio
   ```
2. Prepare `.env.stack` matching existing network mode/interfaces and create `./secrets/gateway-ctl.token` (`0600`):
   ```bash
   cp -n .env.stack.example .env.stack
   if [ ! -f ./secrets/gateway-ctl.token ]; then
     openssl rand -hex 32 > ./secrets/gateway-ctl.token
     chmod 600 ./secrets/gateway-ctl.token
   fi
   ```
   **Clash API reachability check**: Default `clash_api` listens on `127.0.0.1:9095` only, which a Linux bridge `panel` cannot reach via `host.docker.internal`. Either run `panel` on `network_mode: host` (with `cap_drop: [ALL]`, `ADMIN_TOKEN`, and `GATEWAY_API_URL=http://127.0.0.1:9095`) or switch `clash_api` to a protected bridge/LAN listener with a strong secret and matching `GATEWAY_API_URL`.
3. Stop AIO and launch the 2-container split stack preserving `./data` and `./secrets`:
   ```bash
   # Default GHCR 2.7.0 images, no compilation (~17 s in the ARM64 drill).
   docker compose -f docker-compose.stack.yml --env-file .env.stack config -q &&
   docker compose -f docker-compose.stack.yml --env-file .env.stack pull &&
   docker compose -f docker-compose.aio.yml --env-file .env.aio down &&
   docker compose -f docker-compose.stack.yml --env-file .env.stack up -d
   # Local source build instead: docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build
   ```
4. Verify `curl -fsS http://127.0.0.1:8080/health`, confirm **System Settings** displays the `分离部署` badge, and test Clash API connectivity. If **Publish** shows gateway out-of-sync, click **Reapply** (or call `POST /api/publish/reapply?sha=<live_commit_sha>` with the current live SHA from `GET /api/status`) to push the existing live artifact atomically.

---

## Workflow 4: Per-Router Integration Playbooks

Consult the matching detailed guide before proposing any router change:
- Master illustrated overview: `docs/NETWORKING-GUIDE.md`
- UniFi (UCG / UDM / Gateway): `docs/routers/unifi.md`
- iKuai: `docs/routers/ikuai.md`
- OpenWrt (including built-in pure-Go SSH read-only device name sync): `docs/routers/openwrt.md`
- MikroTik RouterOS (v7): `docs/routers/routeros.md`
- OPNsense / pfSense: `docs/routers/opnsense.md`
- Consumer Routers (ASUS / TP-Link / Xiaomi / Huawei; built-in ASUS read-only SSH & HTTP(S) WebUI device name sync): `docs/routers/consumer-router.md`

Standard 5-stage rollout contract for EVERY router:
1. **`[NEED_HUMAN]` Backup**: Export/backup current router configuration (and record current DHCP options & IPv6 RA/DHCPv6 settings) before editing anything.
2. **Verify host static routing & PolicyGate `.env.stack` alignment**: For `side_router`, configure the PolicyGate host itself with a static IP and default gateway fixed to the main router (`192.168.1.1`) before changing LAN DHCP (a MAC reservation alone still inherits LAN Option 3!). Match `GATEWAY_NETWORK_MODE`, `GATEWAY_LAN_IP` (`192.168.1.2`), `GATEWAY_TRANSIT_IFACE`, `GATEWAY_PBR_GW` / `PBR_PEER_IP` (`10.0.0.1`), and `GATEWAY_BUILTIN_DNS_ENABLED=1`.
3. **`[NEED_HUMAN]` Single-device canary**: Apply side-router or PBR rule to ONLY 1 test host (`192.168.1.100`), keeping DNS changes scoped ONLY to that canary device before touching LAN-wide DHCP Option 6. Exclude PolicyGate itself (`192.168.1.2`) and verify Exclude NAT + LAN-ingress mangle & FastTrack exclusion (RouterOS) + non-destructive inverted-local PBR ordering (OPNsense) + IPv6 RA closure when `GATEWAY_ENABLE_IPV6=0`.
4. **`[AUTO]` 3-command verification**:
   ```bash
   dig +short +time=2 @192.168.1.2 www.baidu.com
   curl -I --max-time 5 https://www.baidu.com
   curl -I --max-time 5 https://www.google.com
   ```
   Confirm real client source IP (`192.168.1.100`) appears in PolicyGate Connections / DNS query log.
5. **`[NEED_HUMAN]` Full cutover or complete rollback**: Expand scope only after canary passes; always provide the complete rollback from the matching `docs/routers/*.md` guide (disable PBR or restore DHCP gateway; if DHCP Option 6 pointed solely to a stopped PolicyGate, restore working DNS on the router, renew client lease, and confirm with `dig +short www.baidu.com`).

---

## Workflow 5: Non-Destructive Triage (`[AUTO]` Read-Only)

When diagnosing outages, DNS errors, or routing issues, run read-only probes first without restarting `gateway`:

```bash
# 1. Container health & recent logs (read-only)
docker ps -a --filter name=policygate
docker logs --tail=60 policygate-gateway 2>&1 || true
docker logs --tail=60 policygate-panel 2>&1 || true

# 2. Control plane & dataplane status (read-only)
curl -fsS http://127.0.0.1:8080/health || echo "panel health unreachable"
docker exec policygate-gateway /usr/local/libexec/policygate-dataplane.sh status 2>&1 || true

# 3. DNS & local proxy probes (read-only)
if command -v ss >/dev/null 2>&1 && ports=$(ss -lntu); then
  printf '%s\n' "$ports" | grep -E ':(53|1053|7890|7895|8080|9095)[[:space:]]' || true
elif command -v netstat >/dev/null 2>&1 && ports=$(netstat -lntu); then
  printf '%s\n' "$ports" | grep -E ':(53|1053|7890|7895|8080|9095)[[:space:]]' || true
else
  echo "ss/netstat unavailable; verify ports manually" >&2
fi
dig +time=2 @127.0.0.1 www.baidu.com
dig +time=2 -p 1053 @127.0.0.1 www.baidu.com
curl -I --max-time 5 -x http://127.0.0.1:7890 https://www.google.com || true

# 4. Panel 5-point chain diagnostics (when unauthenticated on loopback)
curl -fsS -X POST http://127.0.0.1:8080/api/diagnostics/run || true
```

If an outage requires restoring connectivity immediately, instruct the human on the complete bypass first: disable the PBR rule on the main router (or restore DHCP gateway to `192.168.1.1` for side-router), AND if LAN DHCP Option 6 pointed solely to an unreachable PolicyGate, restore the main router/ISP DNS, renew client leases, and confirm with a normal hostname lookup (`dig +short www.baidu.com`), then investigate root cause from captured logs.

---

## Workflow 6: Multi-Gateway Pool & Built-in Data-Plane HA

Follow the dedicated HA runbook [`docs/HA-BY-AGENT.md`](../../docs/HA-BY-AGENT.md) whenever expanding a single native gateway into a 2-gateway Active/Standby Floating VIP cluster. Never install external `keepalived`: the built-in pure-Go **PGHA authenticated unicast UDP `:5394` election protocol** (VRRP-like floating VIP mechanism, no external RFC VRRP wire interop), atomic multi-NIC VIP bindings, 3-burst GARP announcements, L2 router ARP witness reachability checks (reduces split-brain risk; not mathematical quorum), and UDP `:53` `IP_PKTINFO` source-IP pinning all run natively inside the gateway daemon.

1. **`[NEED_HUMAN]` Prerequisites**: Verify same L2 LAN broadcast domain (and same Transit VLAN for `pbr_return`), 3 static IPs per segment (e.g., Primary `192.168.1.2`, Standby `192.168.1.3`, LAN VIP `192.168.1.250`; plus Transit `10.0.0.2` / `10.0.0.3` / VIP `10.0.0.250`), `NET_ADMIN`/`NET_RAW`/`NET_BIND_SERVICE` with host networking, firewall allowance for UDP `5394` between gateways (plus TCP `9096`/`9095` from Panel host only), and router PBR exclusion of **both** `192.168.1.2` and `192.168.1.3`. On NAS hosts, recommend a lightweight Linux VM for the standby gateway.
2. **`[NEED_HUMAN]` Deploy standby-only gateway**:
   - **Docker**: Use [`docker-compose.gateway.yml`](../../docker-compose.gateway.yml) and explicitly pin an HA-capable `v3.0+` `GATEWAY_IMAGE` (do not rely on the legacy `2.7.0` default) OR build from checkout (`docker compose -f docker-compose.gateway.yml --env-file .env.gateway up -d --build`). Run all Docker CLI checks inside `policygate-gateway` via `docker exec`.
   - **Linux `systemd`**: Explicitly pass matching network mode (`sudo bash policygate-systemd.sh install --mode gateway --gateway-network-mode side-router` or `--gateway-network-mode pbr-return --pbr-gw 10.0.0.1`), and invoke `/opt/policygate/current/bin/policygate` with `GATEWAY_CTL_TOKEN_FILE=/etc/policygate/gateway-ctl.token` (and `/etc/policygate/policygate.env` for local checks). Never run a second `panel` on the standby host.
3. **`[AUTO]` Join Token enrollment, Clash API verification & diagnostics**: Issue a short-lived single-use Join Token (`POST /api/gateways/join-token` or WebUI **System Settings -> Gateway Pool**) and enroll from the standby host via stdin without echoing secrets:
   ```bash
   # Native systemd:
   printf '%s\n' "$POLICYGATE_JOIN_TOKEN" | sudo env GATEWAY_CTL_TOKEN_FILE=/etc/policygate/gateway-ctl.token /opt/policygate/current/bin/policygate gateway join --panel http://192.168.1.2:8080 --ctl-url http://192.168.1.3:9096 --api-url http://192.168.1.3:9095 --token-stdin --json
   # Docker:
   printf '%s\n' "$POLICYGATE_JOIN_TOKEN" | docker exec -i policygate-gateway policygate gateway join --panel http://192.168.1.2:8080 --ctl-url http://192.168.1.3:9096 --api-url http://192.168.1.3:9095 --token-stdin --json
   ```
   Capture the dynamic returned `gateway_id` (`<STANDBY_ID>`, never hardcode `gw-standby-1`), confirm BOTH `initial_config_synced: true` and `initial_dns_synced: true`, verify a protected reachable standby Clash API listener + matching secret with a `/version` probe from the Panel host (required before drilling), and run independent 5-ring diagnostics (`POST /api/diagnostics/run?gateway_id=<STANDBY_ID>`, allowing legitimate `skipped` checks for unconfigured `conn_agents` and `side_router` `pbr_return`). A newly enrolled standby starts `disabled` and enters `shadow_standby` only after saving cluster config (`PUT /api/ha/config`).
4. **`[AUTO]` Save shadow config & run 13-category preflight**: Save the HA cluster config (`PUT /api/ha/config`, multi-NIC VIP group + L2 witness IP `192.168.1.1`) and confirm both nodes report `shadow_standby` (0 VIPs bound), then run Panel preflight (`POST /api/ha/preflight`) covering all **13 check categories** including cross-node config/DNS/mode/kernel parity (`ready_to_activate: true`). For local single-node CLI checks, set `--peer` to the opposite node (e.g. on primary `192.168.1.2`, run `ha-preflight --json --vip 192.168.1.250/24@eth0 --vip 10.0.0.250/24@eth0.90 --witness 192.168.1.1 --peer 192.168.1.3:5394 --network-mode pbr_return`). Fix every `fail` item before activation.
5. **`[NEED_HUMAN]` Activate, canary (`192.168.1.100`), then controlled failover drill**: Confirm VIPs and activate (`POST /api/ha/activate`; only preflight-rejection HTTP 409 carries `preflight`, and if mid-activation cleanup is uncertain, retry `POST /api/ha/deactivate` until release is confirmed on both nodes). Point 1 canary device (`192.168.1.100`) to `192.168.1.250` (and PBR next-hop `10.0.0.250`), verify `dig @192.168.1.250` reply source IP, then run `POST /api/ha/failover-test` (`{"revert_after_verify": true}`). Always inspect the JSON body even on HTTP 200: require `ok === true && drill_passed === true && reverted === true` AND verify actual `active_gateway_id === "gw-primary"` via `GET /api/ha/status` (the 20 s local timer only self-reverts if no healthy active peer is serving). For planned maintenance, send `POST /api/ha/drain` with `{"gateway_id": "<GATEWAY_ID>"}` and confirm peer `online && state === "active"` with bound VIPs before rebooting; finish with `POST /api/ha/resume` (`{"gateway_id": "<GATEWAY_ID>"}`) and `POST /api/ha/switchback` (default `no-preempt`).
6. **`[NEED_HUMAN]` Router VIP cutover & safe rollback**: Replace static gateway IPs (`192.168.1.2` / `10.0.0.2`) with floating VIPs (`192.168.1.250` / `10.0.0.250`) using the matching `docs/routers/*.md` guide (router needs zero VRRP awareness). To roll back cleanly, FIRST restore router PBR/DHCP and any static canary devices (`192.168.1.100`) back to `192.168.1.2` / `10.0.0.2` (or `192.168.1.1` direct) and verify client lease renewal (`dig +short www.baidu.com`), THEN call `POST /api/ha/deactivate` and verify both nodes report `shadow_standby`/`disabled` with 0 bound VIPs (retrying `deactivate` if release is unconfirmed).

---

## Policy & Group Management Notes

- **Cascading group rename (`POST /api/policy/rename-group`)**: Atomically renames a scene or region group across `policy.yaml`, `nodes.json` detours, `device_boosts.json`, `singbox-overlay.json` (including `route/dns` rules and `rule_set[].download_detour`), and `client-overlay.json`, rolling back on failure. Always preview and publish afterward so live gateway and client subscriptions pick up the draft.
- **Scene & node-pool strategy types (`scenes[].type`, `regions.list[].type`, `regions.auto_type`) & manual node exits**: Supports `selector` (default), `urltest`, and `fallback` on scene groups, plus first-class `smart` on node-pool groups (`regions.list[].type` and `regions.auto_type`: native `smart` on Surge, deterministic `urltest`/`url-test` on `sing-box` and Clash), and allows selecting enabled manual nodes (excluding subscription nodes) directly as scene candidates with cross-layer detour cycle detection, per-client compatibility pruning, duplicate-name protection on create/rename, and delete/disable reference guards. Region match rules (`filter` / `prefer`) and group strategy types are managed from each card's `⋯` menu.
- **Policy group icons (`group_icons`)**: Supports 106 built-in cross-client `preset:<id>` icons, dual icon packs (`preset`: `qure` PNG or `clash-verge` SVG with Qure PNG fallback), Surge rendering preference (`surge_mode`: `""` / `native` / `image`), optional leading decorative Emoji stripping (`group_icons.strip_emoji`, default `false`, strips redundant prefix Emoji on icon-equipped groups in Surge/Clash exports with collision fallback and reuses icons in Overview), deterministic `EMOJI::` to Twemoji PNG bridging (`emoji_base_url`), optional per-client `{ surge, clash }` split overrides (Clash rejects `SF::` / `B1::` with HTTP 422), HTTPS URLs, and Surge built-in icons (`B1::`, `EMOJI::`, `SF::`) across scenes, regions, and the 5 built-in system groups (`🐸 手动选择`, `♻️ 自动选择`, `🍃 延迟辅助`, `GLOBAL`, `🎯 全球直连`). Panel search is local-first with an explicit button for remote Icons8 queries. Legacy `clash_b1_icons: true` remains supported; default keeps zero external icon requests and sing-box always ignores icon config.
- **Native gateway `fallback` controller (`POST /api/runtime/fallback/resume`)**: Only active under the native `policygate-gateway` runtime (standalone exported `sing-box` configs remain standard `selector` outbounds). Upgrading from older releases without `live/fallback_spec.json` marks publish diff as changed and also reconstructs `fallback_spec` from same-generation `live/rules.json` on `POST /api/publish/reapply`. Native `sing-box 1.14.9` fallback probes default to HTTPS (`https://cp.cloudflare.com/generate_204`) because plain HTTP delay URLs in `sing-box 1.14.9` Clash API connect to `www.gstatic.com:443`. Use `POST /api/runtime/fallback/resume` with `{}` (resume all overridden groups) or `{"group": "<tag>"}` (resume one group) to exit `manual_override` immediately; unknown keys or non-string/blank `group` return HTTP 422.
- **Device & container custom icons (`/api/devices/icons/*`, `/api/devices/icon/{ui,app,custom}/*`, `/api/devices/icon-override`)**: Admin-only routes supporting multi-source catalog search (`app`, `ui`, and `unifi` — preferring the local controller when configured and falling back automatically to the public UniFi fingerprint catalog otherwise, with 24h disk cache under `DATA_DIR/cache/icon_catalogs/` and post-startup background warmup), automatic hierarchical default icon matching for non-UniFi devices (using name, hostname, router-identified model, local cached catalogs, and vendor info) and Docker containers (exact app-catalog matching with Compose suffix and trailing major-version normalization), name-ranked picker suggestions, server-side cached icon proxying (`DATA_DIR/cache/device_icons/`), and controlled custom icon URL import or local upload (PNG/WebP/JPEG/GIF/ICO/SVG, ≤ 1 MB per file, max 256 deduplicated files under `DATA_DIR/cache/device_icons/custom/` with magic-byte validation, SVG sandbox CSP, and loopback/link-local/metadata SSRF guards). Manual overrides persist in `DATA_DIR/device_icon_overrides.json`, and deleting an icon currently in use returns HTTP 409. Upgrading split-stack deployments from `v2.2.0` or `v2.3.0` to `v2.4.0` only requires a zero-drop `panel` update (no `gateway` runtime changes).
- **Gateway dataplane reliability & systemd boot ordering (`v2.4.1+`)**: `policygate-gateway.service` and `policygate-aio.service` use soft ordering `After=network-online.target networking.service systemd-networkd-wait-online.service` (keeping `Wants=network-online.target` only). `policygate-dataplane.sh` retries transient `pbr_return` startup interface/route readiness (`GATEWAY_PBR_READY_RETRIES=8`, `GATEWAY_PBR_READY_INTERVAL=1`) and adds an idempotent, non-disruptive `reconcile` subcommand that repairs missing/`linkdown` routes and `ip rule` entries without flushing active `nftables` tables. Both standalone `gateway` and embedded `aio` run the `pbr_return` runtime route watcher (`GATEWAY_DATAPLANE_WATCH_INTERVAL_SEC=5`, `0` disables) to self-heal route drift without restarting `sing-box`. Upgrading split-stack deployments to `v2.4.1` requires a `gateway` upgrade (`sudo policygate-manage upgrade --full` for systemd, or `./scripts/upgrade-gateway.sh` for Docker) during a maintenance window to receive these dataplane/systemd fixes (`--panel-only` / panel-only recreate remains zero-drop if only the `v2.4.1` frontend UI updates are needed).
- **AnyTLS remote access, Snell export & panel workflow enhancements (`v2.5.0+`)**: Managed remote access now supports **AnyTLS** (`trojan` / `vmess` / `hysteria2` / `anytls`) for Mihomo and Surge clients, enforcing `sing-box >= 1.12.0` (`>= 1.12.0-alpha.10`; gateway preflight, cert staging, and config validation in `remote_access_certs.go` / `validate_apply.go` return `RA_ANYTLS_VERSION_UNSUPPORTED` on older cores). Upgrading split-stack deployments to `v2.5.0` recommends a `gateway` upgrade (`sudo policygate-manage upgrade --full` for systemd, or `./scripts/upgrade-gateway.sh --target-tag 2.5.0` for Docker) during a maintenance window to enable the gateway-side AnyTLS version gate and align versions (`--panel-only` / panel-only recreate remains zero-drop if only panel/UI updates are needed on a `sing-box 1.14.9` gateway). Also adds automatic local gateway HTTP/mixed inbound reuse for `sysupdate` when `sub_fetch_proxy` is unset (`#47`), DStatus public API VPS quota monitoring (`#48`), custom remote ruleset workbench/validation (`#49`), post-publish one-way `selector` first-choice sync (`#51`), Surge Snell v1–v6 parsing/management/export (`#55`), and native `route.rules` four-state static domain simulation (`05668484`).
- **ASUS router read-only device sync & panel workflow enhancements (`v2.6.0+`)**: Supports `ASUSWRT` / `ASUSWRT-Merlin` / `KoolShare` / `AiMesh` via admin-only `GET/PUT/DELETE /api/settings/asus`, `POST /api/settings/asus/test`, and `POST /api/traffic/devices/sync-asus`. Supports pure-Go SSH (`key` / `password`, sharing TOFU host-key pinning via `ssh_common.go` and `SECRETS_DIR/asus_known_hosts`) and plugin-free `HTTP(S) WebUI` (`auth_mode: "http"`, `verify_ssl` toggle, DUTUtil `/login.cgi` with 3006+ `/get_Nonce.cgi` -> `/login_v2.cgi` + `GET /Logout.asp` fallback, strict `error_status` short-circuiting including on `3xx` redirects to avoid lockouts, read-only `/appGet.cgi`, proxy/redirect disabled, 4 MiB body cap, and SSRF guards). Credentials are stored atomically (`0600`) in `SECRETS_DIR/asus.env` and `SECRETS_DIR/asus_id`, redacted in logs, and rolled back on restore failures (stale `asus_id` is removed when switching to non-key modes). Also preserves readable UTF-8 Emoji and handwritten YAML comments across visual edits/quick-add, formats backup JSON, and adds `policy.yaml` import/export (`#52`); eliminates frontend reload flash with parallel runtime prewarm and a centered 3-column desktop topbar (`#50`); and prioritizes domestic DoH endpoints with per-endpoint timeouts for ACME DNS-01 TXT propagation checks (`#58`). Because `v2.5.0 -> v2.6.0` has zero functional `gateway` changes, split-stack deployments already on `v2.5.0` can perform zero-drop panel-only upgrades (`--panel-only` on systemd or split `panel` pull/recreate in Docker).
- **Decoupled `sing-box` kernel updates & updater hardening (`v2.7.0+`)**: Native Linux `systemd` installs store `sing-box` slots under `/opt/policygate/kernel/v<X.Y.Z>/` with an atomic `current` symlink (retaining up to 5 deduplicated versions) and a thin wrapper at `/opt/policygate/current/bin/sing-box`, supporting CLI (`kernel-list` / `kernel-install` / `kernel-rollback`) and manual-only Web UI updates/rollbacks via admin-only CSRF-protected `POST /api/system/kernel/{check,apply,rollback}` (`stack` restarts only `policygate-gateway.service`, `aio` restarts `policygate-aio.service`; set `SYSUPDATE_KERNEL_ENABLED=0` to disable online checks, also exposed via `compose/panel.env`). Both panel and root-side `policygate-updater.sh` enforce fail-closed `asset.digest` SHA256, static musl ELF/arch (`readelf`), 7 build tags, and `sing-box check` preflight; `Dockerfile` `aio-kernel` adds `ARG SINGBOX_SHA256`; and `policygate-updater.sh` aligns root-side proxy discovery with panel semantics while suppressing proxied `curl -K -` stderr to prevent credential leakage (`#59`, `ef8bda4`). Because `v2.6.0 -> v2.7.0` has zero functional `gateway` runtime changes (`sing-box` remains `1.14.9`), Docker split-stack deployments already on `v2.5.0`/`v2.6.0` can perform zero-drop `panel`-only upgrades; native `systemd` deployments must run `sudo policygate-manage upgrade --full` once during a brief maintenance window to update `policygate-systemd.sh` and `policygate-updater.sh` (`kernel_v1`) and enable Web UI kernel updates (`--panel-only` stays zero-drop and holds kernel updates read-only until `--full` is run).
- **Multi-Gateway Pool & Built-in Data-Plane HA (`v3.0+`)**: Control plane manages 1-to-N native gateways (`secrets/gateways.json`, `0600`) with Standby-First Publish, Dual Built-in `:53` DNS sync (`PUT /v1/dns/rewrites/sync`), one-time Join Token enrollment (`POST /api/gateways/join-token` + `policygate gateway join --token-stdin --json`), and multi-gateway traffic collection. Built-in pure-Go HA (`secrets/ha_cluster.json`, `/api/ha/*`) provides the PGHA authenticated unicast UDP `:5394` election protocol (VRRP-like floating VIP, zero external `keepalived`), atomic multi-NIC VIP bindings (`1..N` LAN + Transit VIPs), 3-burst GARP + ARP conflict probes, L2 ARP router witness reachability checks (reduces split-brain risk), UDP `:53` `IP_PKTINFO` source-IP pinning, planned reload-hold (holds VIP during normal reloads), graceful `SIGTERM` priority-0 handoff (typically `< 1 s`; hard power loss `~3–4 s`), default `no-preempt` + flap damping, 13-category `ha-preflight`, controlled failover drill (`POST /api/ha/failover-test`), and HA notification events (`ha_failover`, `ha_flapping`, `ha_standby_offline`). See [`docs/HA-BY-AGENT.md`](../../docs/HA-BY-AGENT.md).
