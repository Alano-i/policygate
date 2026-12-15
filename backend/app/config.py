"""Environment-based runtime configuration for PolicyGate."""
from __future__ import annotations

import ipaddress
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, get_args

DNSProvider = Literal["auto", "builtin", "adguard", "disabled"]


def parse_dns_provider(value: str) -> DNSProvider:
    provider = value.strip().lower()
    if provider not in get_args(DNSProvider):
        raise ValueError("DNS_PROVIDER 必须为 auto、builtin、adguard 或 disabled")
    return provider


BACKEND_ROOT = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_ROOT.parent
DEFAULT_DELAY_TEST_URL = "http://cp.cloudflare.com/generate_204"


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    secrets_dir: Path
    frontend_dist_dir: Path
    engine_dir: Path
    router_ssh: str
    mihomo_bin: str
    singbox_bin: str
    node_bin: str
    legacy_sub_prefix: str
    admin_auth_token: str
    sub_base_url: str
    iptv_msd: str = ""
    iptv_source_url: str = ""
    iptv_playlist_name: str = "playlist.m3u"
    momo_api_url: str = ""
    auto_warmup_rulesets: bool = True
    ruleset_auto_refresh: bool = True
    ruleset_refresh_time: str = "04:30"
    vps_auto_refresh: bool = True
    sub_auto_refresh: bool = True
    ddns_auto_sync: bool = True
    acme_auto_renew: bool = True
    sub_fetch_proxy: str = ""
    subscription_allow_private_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    github_proxy_prefix: str = ""
    conn_agents: tuple[tuple[str, str], ...] = ()
    traffic_collector_enabled: bool = True
    unifi_env_path: Path | None = None
    gateway_driver: str = ""
    gateway_api_url: str = ""
    gateway_reload_cmd: str = "/etc/init.d/momo restart"
    gateway_local_check_url: str = "http://127.0.0.1:9095/version"
    gateway_ctl_socket: str = ""
    gateway_ctl_url: str = ""
    gateway_ctl_token: str = ""
    gateway_ctl_token_file: str = "/run/secrets/gateway-ctl/token"
    agh_env_path: Path | None = None
    diag_domestic_domain: str = "www.baidu.com"
    diag_overseas_domain: str = "www.google.com"
    diag_dns_server: str = ""
    diag_pbr_probe_enabled: bool = True
    delay_test_url: str = DEFAULT_DELAY_TEST_URL
    env_overrides: frozenset[str] = frozenset()
    dns_provider: DNSProvider = "auto"

    @property
    def iptv_enabled(self) -> bool:
        return bool(self.iptv_msd.strip() and self.iptv_source_url.strip())

    def conn_agents_dict(self) -> dict[str, str]:
        return {ip: url for ip, url in self.conn_agents if ip and url}

    def effective_unifi_env_path(self) -> Path:
        return self.unifi_env_path if self.unifi_env_path is not None else (self.secrets_dir / "unifi.env")

    def effective_agh_env_path(self) -> Path:
        return self.agh_env_path if self.agh_env_path is not None else (self.secrets_dir / "agh.env")

    def effective_gateway_api_url(self) -> str:
        return (self.gateway_api_url or self.momo_api_url or "").strip().rstrip("/")

    def has_mihomo(self) -> bool:
        return bool(self.mihomo_bin and (Path(self.mihomo_bin).is_file() or shutil.which(self.mihomo_bin)))

    def has_singbox(self) -> bool:
        return bool(self.singbox_bin and (Path(self.singbox_bin).is_file() or shutil.which(self.singbox_bin)))

    def has_node(self) -> bool:
        return bool(self.node_bin and (Path(self.node_bin).is_file() or shutil.which(self.node_bin)))


def parse_conn_agents(raw: str) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for chunk in (raw or "").split(","):
        item = chunk.strip()
        if not item or "=" not in item:
            continue
        ip, url = item.split("=", 1)
        ip_c = ip.strip()
        url_c = url.strip().rstrip("/")
        if ip_c and url_c:
            pairs.append((ip_c, url_c))
    return tuple(pairs)


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("DATA_DIR", str(PROJECT_ROOT / "data"))).resolve()
    secrets_dir = Path(os.environ.get("SECRETS_DIR", str(PROJECT_ROOT / "secrets"))).resolve()
    frontend_dist_dir = Path(
        os.environ.get("FRONTEND_DIST_DIR", str(PROJECT_ROOT / "frontend" / "dist"))
    ).resolve()
    engine_dir = Path(os.environ.get("ENGINE_DIR", str(BACKEND_ROOT / "engine"))).resolve()
    unifi_env_raw = os.environ.get("UNIFI_ENV_PATH", "").strip()
    unifi_env_path = Path(unifi_env_raw).resolve() if unifi_env_raw else (secrets_dir / "unifi.env")
    agh_env_raw = os.environ.get("AGH_ENV_PATH", "").strip()
    agh_env_path = Path(agh_env_raw).resolve() if agh_env_raw else (secrets_dir / "agh.env")
    gateway_api_url = os.environ.get("GATEWAY_API_URL", "").strip().rstrip("/")
    momo_api_url = os.environ.get("MOMO_API_URL", gateway_api_url).strip().rstrip("/")
    sub_fetch_proxy = (
        os.environ.get("SUB_FETCH_PROXY", "").strip()
        or os.environ.get("GATEWAY_PROXY_URL", "").strip()
    )

    allowlist = os.environ.get("SUBSCRIPTION_ALLOW_PRIVATE_CIDRS", "").strip()
    try:
        private_cidrs = tuple(ipaddress.ip_network(item.strip()) for item in allowlist.split(",")) if allowlist else ()
    except ValueError as exc:
        raise ValueError("Invalid SUBSCRIPTION_ALLOW_PRIVATE_CIDRS") from exc

    env_overrides = frozenset(
        k
        for k in (
            "SUB_BASE_URL",
            "GATEWAY_DRIVER",
            "DNS_PROVIDER",
            "GATEWAY_API_URL",
            "MOMO_API_URL",
            "GATEWAY_CTL_SOCKET",
            "GATEWAY_CTL_URL",
            "GATEWAY_CTL_TOKEN",
            "GATEWAY_CTL_TOKEN_FILE",
            "ROUTER_SSH",
            "GATEWAY_RELOAD_CMD",
            "GATEWAY_LOCAL_CHECK_URL",
            "SUB_FETCH_PROXY",
            "GATEWAY_PROXY_URL",
            "CONN_AGENTS",
            "DIAG_DOMESTIC_DOMAIN",
            "DIAG_OVERSEAS_DOMAIN",
            "DIAG_DNS_SERVER",
            "DIAG_PBR_PROBE_ENABLED",
            "DELAY_TEST_URL",
        )
        if os.environ.get(k, "").strip() != ""
    )

    return Settings(
        data_dir=data_dir,
        secrets_dir=secrets_dir,
        frontend_dist_dir=frontend_dist_dir,
        engine_dir=engine_dir,
        router_ssh=os.environ.get("ROUTER_SSH", "").strip(),
        mihomo_bin=os.environ.get("MIHOMO_BIN", "mihomo").strip(),
        singbox_bin=os.environ.get("SINGBOX_BIN", "sing-box").strip(),
        node_bin=os.environ.get("NODE_BIN", "node").strip(),
        legacy_sub_prefix=os.environ.get("LEGACY_SUB_PREFIX", "").strip().strip("/"),
        admin_auth_token=os.environ.get("ADMIN_TOKEN", "").strip() or os.environ.get("ADMIN_AUTH_TOKEN", "").strip(),
        sub_base_url=os.environ.get("SUB_BASE_URL", "").strip().rstrip("/"),
        iptv_msd=os.environ.get("IPTV_MSD", "").strip(),
        iptv_source_url=os.environ.get("IPTV_SOURCE_URL", "").strip(),
        iptv_playlist_name=os.environ.get("IPTV_PLAYLIST_NAME", "playlist.m3u").strip() or "playlist.m3u",
        momo_api_url=momo_api_url,
        auto_warmup_rulesets=os.environ.get("AUTO_WARMUP_RULESETS", "1").strip().lower() not in {"0", "false", "no"},
        ruleset_auto_refresh=os.environ.get("RULESET_AUTO_REFRESH", "1").strip().lower() not in {"0", "false", "no"},
        ruleset_refresh_time=os.environ.get("RULESET_REFRESH_TIME", "04:30").strip() or "04:30",
        vps_auto_refresh=os.environ.get("VPS_AUTO_REFRESH", "1").strip().lower() not in {"0", "false", "no"},
        sub_auto_refresh=os.environ.get("SUB_AUTO_REFRESH", "1").strip().lower() not in {"0", "false", "no"},
        ddns_auto_sync=os.environ.get("DDNS_AUTO_SYNC", "1").strip().lower() not in {"0", "false", "no"},
        acme_auto_renew=os.environ.get("ACME_AUTO_RENEW", "1").strip().lower() not in {"0", "false", "no"},
        sub_fetch_proxy=sub_fetch_proxy,
        subscription_allow_private_cidrs=private_cidrs,
        github_proxy_prefix=os.environ.get("GITHUB_PROXY_PREFIX", "").strip(),
        conn_agents=parse_conn_agents(os.environ.get("CONN_AGENTS", "")),
        traffic_collector_enabled=os.environ.get("TRAFFIC_COLLECTOR_ENABLED", "1").strip().lower()
        not in {"0", "false", "no"},
        unifi_env_path=unifi_env_path,
        gateway_driver=os.environ.get("GATEWAY_DRIVER", "").strip().lower(),
        gateway_api_url=gateway_api_url,
        gateway_reload_cmd=os.environ.get("GATEWAY_RELOAD_CMD", "/etc/init.d/momo restart").strip()
        or "/etc/init.d/momo restart",
        gateway_local_check_url=os.environ.get("GATEWAY_LOCAL_CHECK_URL", "http://127.0.0.1:9095/version").strip()
        or "http://127.0.0.1:9095/version",
        gateway_ctl_socket=os.environ.get("GATEWAY_CTL_SOCKET", "").strip(),
        gateway_ctl_url=os.environ.get("GATEWAY_CTL_URL", "").strip().rstrip("/"),
        gateway_ctl_token=os.environ.get("GATEWAY_CTL_TOKEN", "").strip(),
        gateway_ctl_token_file=os.environ.get("GATEWAY_CTL_TOKEN_FILE", "/run/secrets/gateway-ctl/token").strip()
        or "/run/secrets/gateway-ctl/token",
        agh_env_path=agh_env_path,
        diag_domestic_domain=os.environ.get("DIAG_DOMESTIC_DOMAIN", "www.baidu.com").strip() or "www.baidu.com",
        diag_overseas_domain=os.environ.get("DIAG_OVERSEAS_DOMAIN", "www.google.com").strip() or "www.google.com",
        diag_dns_server=os.environ.get("DIAG_DNS_SERVER", "").strip(),
        diag_pbr_probe_enabled=os.environ.get("DIAG_PBR_PROBE_ENABLED", "1").strip().lower() not in {"0", "false", "no"},
        delay_test_url=os.environ.get("DELAY_TEST_URL") or DEFAULT_DELAY_TEST_URL,
        env_overrides=env_overrides,
        dns_provider=parse_dns_provider(os.environ.get("DNS_PROVIDER", "").strip() or "auto"),
    )
