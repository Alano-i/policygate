"""Renderer invoking Node.js render_bridge.js + generator.js for sing-box, Mihomo, and Surge."""
from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .device_id import validate_device_id


class RenderError(RuntimeError):
    """Raised when Node.js render_bridge.js fails."""


def _check_blocking(meta: dict[str, Any]) -> None:
    for item in meta.get("degradations") or []:
        if item.get("action") == "block_with_warning":
            raise RenderError(item.get("message") or "能力降级阻断")


class Renderer:
    def __init__(
        self, engine_dir: Path, node_bin: str = "node", *, delay_test_url: Callable[[], str] | None = None
    ) -> None:
        self.delay_test_url = delay_test_url
        self.engine_dir = Path(engine_dir)
        self.bridge_path = self.engine_dir / "render_bridge.js"
        self.node_bin = node_bin

    def _invoke(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.bridge_path.is_file():
            raise RenderError(f"Missing render_bridge.js at {self.bridge_path}")
        if self.delay_test_url:
            # Take one snapshot for all clients and devices in the batch.
            payload["options"] = {"delayTestUrl": self.delay_test_url()}
        proc = subprocess.run(
            [self.node_bin, str(self.bridge_path)],
            input=json.dumps(payload, ensure_ascii=False),
            text=True,
            capture_output=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise RenderError(f"render_bridge.js failed (rc={proc.returncode}): {proc.stderr.strip()}")
        data = json.loads(proc.stdout)
        if not data.get("ok"):
            raise RenderError(f"render_bridge.js returned error: {data}")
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
        """Render base singbox/clash/surge plus all per-device variants in one fast Node.js call."""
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
