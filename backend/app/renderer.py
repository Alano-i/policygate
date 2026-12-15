"""Render sing-box, Mihomo and Surge configurations via policygate-render."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .config import DEFAULT_RENDER_BIN, PROJECT_ROOT
from .device_id import validate_device_id


class RenderError(RuntimeError):
    """The renderer could not produce a complete configuration."""


_build_lock = threading.Lock()
_build_dir: tempfile.TemporaryDirectory | None = None


def _resolve_binary(binary: str) -> str:
    """Use the installed executable or build once per development process."""
    global _build_dir
    if path := shutil.which(binary):
        return path
    gateway = PROJECT_ROOT / "gateway"
    if binary != DEFAULT_RENDER_BIN or not (gateway / "cmd/policygate-render/main.go").is_file():
        raise RenderError("policygate-render unavailable, check RENDER_BIN")
    for path in (gateway / "policygate-render", gateway / "bin/policygate-render", "policygate-render"):
        if executable := shutil.which(str(path)):
            return executable
    with _build_lock:
        if _build_dir is None:
            _build_dir = tempfile.TemporaryDirectory(prefix="policygate-render-")
        target = Path(_build_dir.name) / "policygate-render"
        if not target.is_file():
            try:
                subprocess.run(
                    ["go", "build", "-trimpath", "-o", str(target), "./cmd/policygate-render"],
                    cwd=gateway, check=True, timeout=120, capture_output=True,
                    env={**os.environ, "CGO_ENABLED": "0"},
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise RenderError("Cannot build policygate-render, install Go or set RENDER_BIN") from exc
        return str(target)


def _check_blocking(meta: dict[str, Any]) -> None:
    for item in meta.get("degradations") or []:
        if item.get("action") == "block_with_warning":
            raise RenderError(item.get("message") or "能力降级阻断")


class Renderer:
    def __init__(
        self, render_bin: str = "", *, delay_test_url: Callable[[], str] | None = None
    ) -> None:
        self.delay_test_url = delay_test_url
        self.render_bin = render_bin or os.environ.get("RENDER_BIN", "").strip() or DEFAULT_RENDER_BIN

    def available(self) -> bool:
        try:
            _resolve_binary(self.render_bin)
        except RenderError:
            return False
        return True

    def _invoke(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.delay_test_url:
            # Take one snapshot for all clients and devices in the batch.
            payload["options"] = {"delayTestUrl": self.delay_test_url()}
        try:
            proc = subprocess.run(
                [_resolve_binary(self.render_bin)],
                input=json.dumps(payload, ensure_ascii=False),
                text=True,
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RenderError("Cannot run policygate-render") from exc
        if proc.returncode != 0:
            raise RenderError(f"policygate-render failed (rc={proc.returncode}): {proc.stderr.strip()}")
        try:
            data = json.loads(proc.stdout)
        except ValueError as exc:
            raise RenderError("Invalid policygate-render response") from exc
        if not isinstance(data, dict) or not data.get("ok"):
            raise RenderError("policygate-render returned an error")
        return data

    def render(
        self,
        target: str,
        rules_json: dict[str, Any],
        proxies: list[dict[str, Any]],
        overlay: dict[str, Any] | None = None,
        home_wg: dict[str, Any] | None = None,
        device: str = "",
        compat: dict[str, Any] | str | None = None,
        remote_access: dict[str, Any] | None = None,
    ) -> str:
        norm_target = target.lower()
        norm_device = validate_device_id(device) if device else ""
        payload: dict[str, Any] = {
            "target": norm_target,
            "config": rules_json,
            "proxies": proxies,
            "overlay": overlay or {},
            "home_wg": home_wg,
            "device": norm_device,
        }
        if compat is not None:
            payload["compat"] = compat
        # Strict isolation: base clash/surge (no device) NEVER receive managed remote_access material
        if remote_access is not None and (norm_target == "singbox" or bool(norm_device)):
            payload["remote_access"] = remote_access
        res = self._invoke(payload)
        _check_blocking(res.get("meta") or {})
        return str(res["content"])

    def render_all_with_meta(
        self,
        rules_json: dict[str, Any],
        proxies: list[dict[str, Any]],
        singbox_overlay: dict[str, Any] | None,
        client_overlay: dict[str, Any] | None,
        home_wg: dict[str, Any] | None,
        devices: dict[str, Any] | None = None,
        singbox_compat: dict[str, Any] | str | None = None,
        remote_access_materials: dict[str, Any] | None = None,
    ) -> tuple[dict[str, str], dict[str, Any]]:
        """Render base singbox/clash/surge plus per-device variants and return `(results, meta)`."""
        ra_server = (
            remote_access_materials.get("server")
            if isinstance(remote_access_materials, dict)
            else None
        )
        ra_devices = (
            remote_access_materials.get("devices")
            if isinstance(remote_access_materials, dict) and isinstance(remote_access_materials.get("devices"), dict)
            else {}
        )

        singbox_job: dict[str, Any] = {
            "id": "singbox",
            "target": "singbox",
            "config": rules_json,
            "proxies": proxies,
            "overlay": singbox_overlay or {},
        }
        if singbox_compat is not None:
            singbox_job["compat"] = singbox_compat
        if isinstance(ra_server, dict) and ra_server:
            singbox_job["remote_access"] = ra_server

        # Base clash & surge jobs NEVER receive remote_access material
        batch: list[dict[str, Any]] = [
            singbox_job,
            {
                "id": "clash",
                "target": "clash",
                "config": rules_json,
                "proxies": proxies,
                "overlay": client_overlay or {},
            },
            {
                "id": "surge",
                "target": "surge",
                "config": rules_json,
                "proxies": proxies,
                "overlay": client_overlay or {},
            },
        ]

        seen_device_jobs: set[tuple[str, str]] = set()
        for dev_id, meta in (devices or {}).items():
            dev_id = validate_device_id(dev_id)
            if not isinstance(meta, dict):
                continue
            for client_name in meta.get("clients") or []:
                tgt = "surge" if str(client_name).lower() == "surge" else "clash"
                key = (dev_id, tgt)
                if key in seen_device_jobs:
                    continue
                seen_device_jobs.add(key)
                dev_job: dict[str, Any] = {
                    "id": f"device:{key[0]}:{tgt}",
                    "target": tgt,
                    "config": rules_json,
                    "proxies": proxies,
                    "overlay": client_overlay or {},
                    "home_wg": home_wg,
                    "device": key[0],
                }
                dev_ra = ra_devices.get(f"{key[0]}:{tgt}")
                if isinstance(dev_ra, dict) and dev_ra:
                    dev_job["remote_access"] = dev_ra
                batch.append(dev_job)

        res = self._invoke({"batch": batch})
        rendered = {k: str(v) for k, v in res["results"].items()}
        raw_meta = res.get("meta")
        meta_dict = raw_meta if isinstance(raw_meta, dict) else {}
        return rendered, meta_dict

    def render_all(
        self,
        rules_json: dict[str, Any],
        proxies: list[dict[str, Any]],
        singbox_overlay: dict[str, Any] | None,
        client_overlay: dict[str, Any] | None,
        home_wg: dict[str, Any] | None,
        devices: dict[str, Any] | None = None,
        singbox_compat: dict[str, Any] | str | None = None,
        remote_access_materials: dict[str, Any] | None = None,
    ) -> dict[str, str]:
        """Render base singbox/clash/surge plus all per-device variants in one renderer invocation."""
        rendered, _meta = self.render_all_with_meta(
            rules_json=rules_json,
            proxies=proxies,
            singbox_overlay=singbox_overlay,
            client_overlay=client_overlay,
            home_wg=home_wg,
            devices=devices,
            singbox_compat=singbox_compat,
            remote_access_materials=remote_access_materials,
        )
        _check_blocking(_meta)
        return rendered
