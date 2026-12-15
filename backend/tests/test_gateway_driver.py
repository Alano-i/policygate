"""Unit tests for GatewayDriver abstraction (`LegacySSHDriver` & `NativeAgentDriver`)."""
from __future__ import annotations

import subprocess

import pytest

from app.config import Settings
from app.gateway_driver import (
    LegacySSHDriver,
    NativeAgentDriver,
    create_gateway_driver,
)


def _make_settings(tmp_path, **overrides) -> Settings:
    base = dict(
        data_dir=tmp_path / "data",
        secrets_dir=tmp_path / "secrets",
        frontend_dist_dir=tmp_path / "dist",
        router_ssh="",
        mihomo_bin="mihomo",
        singbox_bin="sing-box",
        legacy_sub_prefix="",
        admin_auth_token="",
        sub_base_url="http://testserver",
        momo_api_url="http://192.0.2.2:9095",
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
        vps_auto_refresh=False,
        traffic_collector_enabled=False,
    )
    base.update(overrides)
    return Settings(**base)


def test_create_gateway_driver_selection_and_metadata(tmp_path):
    cfg_ssh = _make_settings(tmp_path, gateway_driver="legacy_ssh", router_ssh="root@192.0.2.2")
    drv_ssh = create_gateway_driver(cfg_ssh)
    assert isinstance(drv_ssh, LegacySSHDriver)
    assert drv_ssh.driver_name == "legacy_ssh"
    meta = drv_ssh.metadata()
    assert meta["driver_name"] == "legacy_ssh"
    assert meta["base_url"] == "http://192.0.2.2:9095"
    assert meta["ws_base_url"] == "ws://192.0.2.2:9095"
    assert meta["ssh_available"] is True
    assert drv_ssh.build_http_url("proxies/test", "timeout=3000") == "http://192.0.2.2:9095/proxies/test?timeout=3000"
    assert drv_ssh.build_ws_url("logs", "level=info") == "ws://192.0.2.2:9095/logs?level=info"

    # GATEWAY_API_URL overrides MOMO_API_URL
    cfg_override = _make_settings(tmp_path, gateway_api_url="https://gw.example.test:9443")
    drv_ov = create_gateway_driver(cfg_override)
    assert drv_ov.base_url == "https://gw.example.test:9443"
    assert drv_ov.ws_base_url == "wss://gw.example.test:9443"

    # NativeAgentDriver selection
    cfg_native = _make_settings(
        tmp_path,
        gateway_driver="native_agent",
        gateway_ctl_socket="/run/policygate/gateway-ctl.sock",
    )
    drv_native = create_gateway_driver(cfg_native)
    assert isinstance(drv_native, NativeAgentDriver)
    nmeta = drv_native.metadata()
    assert nmeta["driver_name"] == "native_agent"
    assert nmeta["ssh_available"] is False
    assert nmeta["control_available"] is True
    assert nmeta["control_endpoint"] == "unix:///run/policygate/gateway-ctl.sock"

    # Invalid driver raises ValueError
    cfg_bad = _make_settings(tmp_path, gateway_driver="unknown_driver")
    with pytest.raises(ValueError):
        create_gateway_driver(cfg_bad)


def test_legacy_ssh_driver_pbr_probe_and_operations(monkeypatch):
    # Unconfigured SSH -> graceful skipped
    drv_no_ssh = LegacySSHDriver(base_url="http://192.0.2.2:9095", router_ssh="")
    assert drv_no_ssh.validate_remote_config("{}")[0] == "skipped"
    assert drv_no_ssh.reload_gateway()[0] is False
    pbr_skip = drv_no_ssh.probe_pbr_return()
    assert pbr_skip["status"] == "skipped"

    drv = LegacySSHDriver(base_url="http://192.0.2.2:9095", router_ssh="root@192.0.2.2")

    # PBR probe OK (nftables pbr_return table + policy ip rule)
    def fake_run_ok(cmd, *args, **kwargs):
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=(
                "table inet fw4\n"
                "table inet pbr_return\n"
                "__PBR_TABLE__\n"
                "table inet pbr_return {\n  chain prerouting {\n    ct mark set 0x100\n  }\n}\n"
                "__IP_RULE__\n"
                "0:\tfrom all lookup local\n"
                "100:\tfrom all fwmark 0x100 lookup 100\n"
                "32766:\tfrom all lookup main\n"
            ),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run_ok)
    pbr_ok = drv.probe_pbr_return()
    assert pbr_ok["status"] == "ok"
    assert pbr_ok["details"]["pbr_return_table_present"] is True
    assert len(pbr_ok["details"]["policy_ip_rules"]) == 1

    # PBR probe WARN (no pbr_return table)
    def fake_run_warn(cmd, *args, **kwargs):
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="table inet fw4\n__PBR_TABLE__\n__IP_RULE__\n0:\tfrom all lookup local\n32766:\tfrom all lookup main\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run_warn)
    pbr_warn = drv.probe_pbr_return()
    assert pbr_warn["status"] == "warn"
    assert pbr_warn["details"]["pbr_return_table_present"] is False

    # PBR probe ERROR on SSH timeout
    def fake_run_timeout(cmd, *args, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 6)

    monkeypatch.setattr(subprocess, "run", fake_run_timeout)
    pbr_err = drv.probe_pbr_return()
    assert pbr_err["status"] == "error"


def test_native_agent_driver_unconfigured_graceful_behavior():
    drv = NativeAgentDriver(
        base_url="http://127.0.0.1:9095",
        control_socket="",
        control_url="",
    )
    assert drv.driver_name == "native_agent"
    assert drv.ssh_available is False
    assert drv.control_available is False
    assert drv.build_ws_url("logs", "level=warning") == "ws://127.0.0.1:9095/logs?level=warning"
    assert drv.get_failover_logs() == []
    assert drv.validate_remote_config("{}")[0] == "skipped"
    assert drv.apply_config("{}")[0] is False
    assert drv.reload_gateway()[0] is False
    pbr = drv.probe_pbr_return()
    assert pbr["status"] == "skipped"


def test_system_status_exposes_gateway_metadata(test_env):
    client = test_env["client"]
    resp = client.get("/api/status")
    assert resp.status_code == 200
    data = resp.json()
    assert "gateway" in data
    assert data["gateway"]["driver_name"] == "legacy_ssh"
    assert data["gateway"]["ssh_available"] is False
