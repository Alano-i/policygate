"""Runtime storage for Policy Panel: DATA_DIR (draft policy, internal Git repo, atomic live/)
and SECRETS_DIR (nodes.json, overlays, home-wg.json, tokens.json).

Never touches any parent directory git repo: Git commands are pinned to DATA_DIR/.git.
Never leaks raw secrets in masked getters.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any

import yaml

from .device_id import device_published, validate_device_id
from .remote_access import RemoteAccessStore, _fsync_dir

DEFAULT_STARTER_POLICY = """version: 1

settings:
  gh_proxy: ""

regions:
  probe_interval: 60s
  list:
    - { name: 🇭🇰 香港, filter: '(?i)港|HK|Hong\\s*Kong|HGC|HKT' }
    - { name: 🇯🇵 日本, filter: '(?i)日|JP|Japan|Tokyo|Osaka|东京|大阪' }
    - { name: 🇺🇲 美国, filter: '(?i)美|US|USA|States|America|洛杉矶|圣何塞|西雅图|纽约' }
    - { name: 🇸🇬 新加坡, filter: '(?i)新|狮城|SG|Singapore' }
    - { name: 🇹🇼 台湾, filter: '(?i)台|TW|Taiwan|台北|彰化' }
  auto_interval: 10m
  auto_tolerance: 100

scenes:
  - name: 🚀 默认代理
    note: 日常与交互类流量，同时作为其他场景的回退分组
    options: [🇭🇰 香港, 🇯🇵 日本, 🇺🇲 美国, 🇸🇬 新加坡, 🇹🇼 台湾, 🐸 手动选择, ♻️ 自动选择]
  - name: 📺 流媒体
    note: 视频类大流量服务
    options: [🇭🇰 香港, 🇹🇼 台湾, 🇯🇵 日本, 🇸🇬 新加坡, 🇺🇲 美国, 🚀 默认代理, 🐸 手动选择]
  - name: 🧠 AI
    note: 出口地区需保持稳定，不放入自动测速组
    options: [🇺🇲 美国, 🇯🇵 日本, 🇸🇬 新加坡, 🇹🇼 台湾, 🐸 手动选择]
  - name: ⬇️ 下载
    note: 游戏平台下载、系统更新与网盘同步
    options: [DIRECT, 🚀 默认代理, 🐸 手动选择]
  - name: 🍏 Apple
    options: [DIRECT, 🚀 默认代理]
  - name: 🐠 漏网之鱼
    note: 未命中任何规则的兜底流量
    options: [🚀 默认代理, DIRECT]

routes:
  - { tag: user-direct, domain_suffix: [speedtest.im], to: DIRECT }
  - { geosite: category-ai-!cn, to: 🧠 AI }
  - { geosite: google-gemini, to: 🧠 AI, surge: { list: Gemini } }
  - { geosite: youtube, to: 📺 流媒体 }
  - { geosite: netflix, to: 📺 流媒体 }
  - { geosite: google, to: 🚀 默认代理 }
  - { geosite: github, to: 🚀 默认代理 }
  - { geosite: telegram, to: 🚀 默认代理 }
  - { geosite: apple, to: 🍏 Apple }
  - { geosite: geolocation-!cn, to: 🚀 默认代理 }
  - { geosite: cn, to: DIRECT }

final: 🐠 漏网之鱼

dns:
  servers:
    local: { type: udp, server: 223.5.5.5 }
    public: { type: https, server: dns.alidns.com, domain_resolver: local }
    foreign: { type: https, server: 8.8.8.8, detour: 🚀 默认代理 }
  rules:
    - { clash_mode: direct, server: local }
    - { clash_mode: global, server: foreign }
    - { rule_set: [geosite-cn, geosite-apple], server: local }
  final: foreign
  strategy: ipv4_only
  independent_cache: false
  cache_capacity: 10240

devices: {}
"""


def dump_policy_yaml(policy: dict[str, Any]) -> str:
    """Serialize a policy mapping into PolicyGate's canonical block-style YAML."""
    return yaml.safe_dump(
        policy,
        allow_unicode=True,
        sort_keys=False,
        width=120,
        default_flow_style=False,
    )


def canonicalize_policy_yaml(raw_yaml: str) -> str | None:
    """Return canonical block-style YAML if raw_yaml parses cleanly as a mapping, else None."""
    try:
        parsed = yaml.safe_load(raw_yaml)
    except yaml.YAMLError:
        return None
    if not isinstance(parsed, dict):
        return None
    dumped = dump_policy_yaml(parsed)
    if yaml.safe_load(dumped) != parsed:
        return None
    return dumped


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp-{uuid.uuid4().hex}")
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        _fsync_dir(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def _atomic_write_text(path: Path, text: str, mode: int | None = None) -> None:
    _atomic_write_bytes(path, text.encode("utf-8"), mode if mode is not None else 0o600)


def _atomic_write_json(path: Path, data: Any, mode: int | None = None) -> None:
    _atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n", mode=mode)


def _device_file(directory: Path, device: str, target: str) -> Path:
    ext = {"clash": "yaml", "surge": "conf"}[target]
    path = directory / f"{validate_device_id(device)}.{ext}"
    if (directory.is_symlink() or directory.parent.is_symlink() or path.is_symlink()
            or not path.resolve().is_relative_to(directory.resolve())):
        raise ValueError("设备订阅路径不安全")
    return path


def _private_tree(root: Path, destination: Path | None = None) -> None:
    """Repair old snapshots in place, or clone into a private backup staging tree."""
    if root.is_symlink():
        raise ValueError("配置目录不能是符号链接")
    if destination is None:
        root.chmod(0o700)
    else:
        destination.mkdir(mode=0o700)
    for path in root.iterdir():
        if path.is_symlink():
            continue
        if path.is_dir():
            _private_tree(path, destination / path.name if destination else None)
        elif path.is_file():
            if destination is None:
                path.chmod(0o600)
            else:
                _atomic_write_bytes(destination / path.name, path.read_bytes())


@dataclass(frozen=True)
class PublishSnapshot:
    raw: str
    policy: dict[str, Any]
    proxies: list[dict[str, Any]]
    fingerprint: str
    singbox_overlay: dict[str, Any]
    client_overlay: dict[str, Any]
    home_wg: dict[str, Any]


def _locked(method):
    @wraps(method)
    def guarded(self, *args, **kwargs):
        with self.live_lock:
            return method(self, *args, **kwargs)
    return guarded


class PolicyStore:
    def __init__(self, data_dir: Path, secrets_dir: Path, legacy_sub_prefix: str = "") -> None:
        self.live_lock = threading.RLock()
        self.publish_lock = threading.Lock()
        self.data_dir = Path(data_dir).resolve()
        self.secrets_dir = Path(secrets_dir).resolve()
        self.env_legacy_prefix = legacy_sub_prefix.strip().strip("/")

        self.policy_path = self.data_dir / "policy.yaml"
        self.live_dir = self.data_dir / "live"
        self.backups_dir = self.data_dir / "backups"

        self.nodes_path = self.secrets_dir / "nodes.json"
        self.subscriptions_path = self.secrets_dir / "subscriptions.json"
        self.subscriptions_cache_dir = self.secrets_dir / "subscriptions_cache"
        legacy_overlay = self.secrets_dir / "singbox-momo-overlay.json"
        generic_overlay = self.secrets_dir / "singbox-overlay.json"
        self.singbox_overlay_path = legacy_overlay if legacy_overlay.exists() else generic_overlay
        self.client_overlay_path = self.secrets_dir / "client-overlay.json"
        self.home_wg_path = self.secrets_dir / "home-wg.json"
        self.tokens_path = self.secrets_dir / "tokens.json"
        self.remote_access = RemoteAccessStore(self.secrets_dir)

        self._bootstrap()

    def _bootstrap(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.secrets_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.secrets_dir, 0o700)
        except OSError:
            pass

        for root in (self.live_dir, self.backups_dir):
            if root.exists():
                _private_tree(root)

        is_first_init = not (self.data_dir / ".git").exists()
        if not self.policy_path.exists():
            starter = canonicalize_policy_yaml(DEFAULT_STARTER_POLICY) or DEFAULT_STARTER_POLICY
            _atomic_write_text(self.policy_path, starter)
        elif is_first_init:
            # First-time bootstrap of a migrated hand-formatted policy.yaml (before git history exists):
            # normalize draft and any pre-seeded live snapshot to canonical YAML so initial commits & diffs stay clean.
            raw_draft = self.policy_path.read_text(encoding="utf-8")
            canonical_draft = canonicalize_policy_yaml(raw_draft)
            if canonical_draft is not None and canonical_draft != raw_draft:
                _atomic_write_text(self.policy_path, canonical_draft)
            live_policy_path = self.live_dir / "policy.yaml"
            if live_policy_path.is_file():
                raw_live = live_policy_path.read_text(encoding="utf-8")
                canonical_live = canonicalize_policy_yaml(raw_live)
                if canonical_live is not None and canonical_live != raw_live:
                    _atomic_write_text(live_policy_path, canonical_live)
        if not self.nodes_path.exists():
            _atomic_write_json(self.nodes_path, {"nodes": []}, mode=0o600)
        if not self.singbox_overlay_path.exists():
            _atomic_write_json(self.singbox_overlay_path, {}, mode=0o600)
        if not self.client_overlay_path.exists():
            _atomic_write_json(self.client_overlay_path, {}, mode=0o600)
        if not self.home_wg_path.exists():
            _atomic_write_json(self.home_wg_path, {"devices": {}}, mode=0o600)
        if not self.tokens_path.exists():
            _atomic_write_json(
                self.tokens_path,
                {
                    "tokens": [
                        {
                            "id": "default",
                            "name": "默认订阅令牌",
                            "token": secrets.token_urlsafe(24),
                            "enabled": True,
                            "created_at": datetime.now(timezone.utc).isoformat(),
                        }
                    ],
                    "legacy_prefix": "",
                },
                mode=0o600,
            )

        self.ensure_git()

    # ---------------- Internal Git inside DATA_DIR ONLY ----------------

    def _git_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["GIT_DIR"] = str(self.data_dir / ".git")
        env["GIT_WORK_TREE"] = str(self.data_dir)
        return env

    def _git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=str(self.data_dir),
            env=self._git_env(),
            capture_output=True,
            text=True,
            check=check,
        )

    def ensure_git(self) -> None:
        git_dir = self.data_dir / ".git"
        gitignore = self.data_dir / ".gitignore"
        required_ignores = [
            "live/",
            "live.tmp-*/",
            "backups/",
            "cache/",
            "*.tmp-*",
            "iptv_cache.m3u",
            "iptv_cache.meta.json",
            "traffic_stats.db*",
            "device_aliases.json",
        ]
        if not gitignore.exists():
            gitignore.write_text("\n".join(required_ignores) + "\n", encoding="utf-8")
        else:
            existing_lines = set(gitignore.read_text(encoding="utf-8").splitlines())
            missing = [line for line in required_ignores if line not in existing_lines]
            if missing:
                with gitignore.open("a", encoding="utf-8") as f:
                    if not gitignore.read_text(encoding="utf-8").endswith("\n"):
                        f.write("\n")
                    f.write("\n".join(missing) + "\n")
        if not git_dir.exists():
            subprocess.run(["git", "init"], cwd=str(self.data_dir), capture_output=True, text=True, check=True)
            self._git("config", "user.name", "Policy Panel")
            self._git("config", "user.email", "policy-panel@local")
            self._git("add", "policy.yaml", ".gitignore")
            self._git("commit", "-m", "Initial policy.yaml")

    def git_commit_policy(self, message: str, policy_yaml: str) -> str:
        self.ensure_git()
        # Stage the validated blob without reading or overwriting a newer working draft.
        blob = subprocess.run(
            ["git", "hash-object", "-w", "--stdin"], input=policy_yaml.encode(),
            cwd=self.data_dir, env=self._git_env(), capture_output=True, check=True,
        ).stdout.decode().strip()
        self._git("update-index", "--add", "--cacheinfo", "100644", blob, "policy.yaml")
        self._git("commit", "--allow-empty", "-m", message.strip() or "Publish routing policy")
        return self._git("rev-parse", "HEAD").stdout.strip()

    def git_log(self, limit: int = 30) -> list[dict[str, Any]]:
        self.ensure_git()
        fmt = "%H%x1f%h%x1f%aI%x1f%s"
        res = self._git("log", f"-n{limit}", f"--format={fmt}", check=False)
        if res.returncode != 0:
            return []
        live_manifest = self.load_live_manifest()
        live_sha = (live_manifest or {}).get("commit_sha", "")
        entries: list[dict[str, Any]] = []
        for line in res.stdout.splitlines():
            if not line.strip():
                continue
            parts = line.split("\x1f", 3)
            if len(parts) != 4:
                continue
            sha, short_sha, ts, msg = parts
            entries.append({
                "sha": sha,
                "short_sha": short_sha,
                "timestamp": ts,
                "message": msg,
                "is_live": bool(live_sha and sha == live_sha),
            })
        return entries

    def git_show_policy(self, sha: str) -> str:
        self.ensure_git()
        # Validate sha characters strictly
        if not sha or any(c not in "0123456789abcdefABCDEF" for c in sha):
            raise ValueError("Invalid commit SHA")
        res = self._git("show", f"{sha}:policy.yaml", check=False)
        if res.returncode != 0:
            raise FileNotFoundError(f"Commit {sha} not found")
        return res.stdout

    # ---------------- Draft Policy ----------------

    def read_draft_yaml(self) -> str:
        return self.policy_path.read_bytes().decode("utf-8")

    def read_draft_policy(self) -> dict[str, Any]:
        data = yaml.safe_load(self.read_draft_yaml())
        return data if isinstance(data, dict) else {}

    def write_draft_yaml(self, raw_yaml: str) -> dict[str, Any]:
        parsed = yaml.safe_load(raw_yaml)
        if not isinstance(parsed, dict):
            raise ValueError("policy.yaml 顶层必须是对象结构")
        text = raw_yaml if raw_yaml.endswith("\n") else raw_yaml + "\n"
        _atomic_write_text(self.policy_path, text)
        return parsed

    def write_draft_policy(self, policy: dict[str, Any]) -> str:
        dumped = dump_policy_yaml(policy)
        _atomic_write_text(self.policy_path, dumped)
        return dumped

    def reset_draft_to_live(self) -> bool:
        live_yaml = self.read_live_yaml()
        if live_yaml is None:
            return False
        _atomic_write_text(self.policy_path, live_yaml)
        return True

    # ---------------- Live Published Bundle ----------------

    def has_live(self) -> bool:
        return (self.live_dir / "manifest.json").is_file() and (self.live_dir / "rules.json").is_file()

    def load_live_manifest(self) -> dict[str, Any] | None:
        p = self.live_dir / "manifest.json"
        if not p.is_file():
            return None
        return json.loads(p.read_text(encoding="utf-8"))

    def read_live_yaml(self) -> str | None:
        p = self.live_dir / "policy.yaml"
        return p.read_text(encoding="utf-8") if p.is_file() else None

    def read_live_rules(self) -> dict[str, Any] | None:
        p = self.live_dir / "rules.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None

    def snapshot(self) -> PublishSnapshot:
        raw = self.read_draft_yaml()
        proxies = self.get_enabled_outbounds()
        return PublishSnapshot(
            raw, yaml.safe_load(raw) or {}, proxies, self.compute_nodes_fingerprint(proxies),
            self.load_singbox_overlay(), self.load_client_overlay(), self.load_home_wg(),
        )

    def compute_nodes_fingerprint(self, proxies: list[dict[str, Any]] | None = None) -> str:
        """SHA-256 fingerprint of enabled outbounds (one-way hash, never exposes secrets)."""
        canonical = json.dumps(
            self.get_enabled_outbounds() if proxies is None else proxies,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    @_locked
    def ensure_live_nodes_fingerprint(self) -> None:
        """Backfill nodes_fingerprint into legacy live/manifest.json before first node edit."""
        p = self.live_dir / "manifest.json"
        if not p.is_file():
            return
        try:
            manifest = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return
        if isinstance(manifest, dict) and not manifest.get("nodes_fingerprint"):
            manifest["nodes_fingerprint"] = self.compute_nodes_fingerprint()
            _atomic_write_json(p, manifest)

    def is_nodes_dirty(self) -> bool:
        manifest = self.load_live_manifest()
        if manifest is None:
            return True
        live_fp = manifest.get("nodes_fingerprint")
        if not live_fp:
            return False
        return self.compute_nodes_fingerprint() != live_fp

    def is_remote_access_enabled(self) -> bool:
        return self.remote_access.is_active_enabled()

    def is_private_artifacts_active(self) -> bool:
        return self.remote_access.is_active_enabled() or self.remote_access.is_draft_enabled() or self.remote_access.is_migrated()

    def collect_known_secrets(
        self,
        *,
        proxies: list[dict[str, Any]] | None = None,
        singbox_overlay: dict[str, Any] | None = None,
        home_wg: dict[str, Any] | None = None,
    ) -> list[str]:
        """Collect all known secret values strictly for in-memory redaction (never persisted/logged)."""
        found: list[str] = []
        try:
            found.extend(self.remote_access.collect_all_secrets())
        except Exception:
            pass
        try:
            toks = self.load_tokens_raw()
            for entry in toks.get("tokens") or []:
                if isinstance(entry, dict) and entry.get("token"):
                    found.append(str(entry["token"]))
            if toks.get("legacy_prefix"):
                found.append(str(toks["legacy_prefix"]))
        except Exception:
            pass
        try:
            wg = home_wg if home_wg is not None else self.load_home_wg()
            for dev in (wg.get("devices") or {}).values():
                if isinstance(dev, dict) and dev.get("private_key"):
                    found.append(str(dev["private_key"]))
        except Exception:
            pass
        try:
            ov = singbox_overlay if singbox_overlay is not None else self.load_singbox_overlay()
            exp = ov.get("experimental") if isinstance(ov, dict) else None
            capi = exp.get("clash_api") if isinstance(exp, dict) else None
            if isinstance(capi, dict) and capi.get("secret"):
                found.append(str(capi["secret"]))
        except Exception:
            pass
        try:
            outbounds = proxies if proxies is not None else [
                r.get("outbound") for r in self.load_nodes() if isinstance(r, dict)
            ]
            for ob in outbounds:
                if isinstance(ob, dict):
                    for key in ("password", "uuid"):
                        if ob.get(key):
                            found.append(str(ob[key]))
        except Exception:
            pass
        return [s for s in found if s and len(s) >= 4]

    def is_draft_dirty(self) -> bool:
        live_yaml = self.read_live_yaml()
        if live_yaml is None:
            return True
        if self.is_nodes_dirty():
            return True
        if self.remote_access.draft_path.exists():
            try:
                if self.remote_access.load_draft().model_dump(mode="json") != self.remote_access.load_active().model_dump(mode="json"):
                    return True
            except Exception:
                return True
        try:
            draft_raw = self.read_draft_yaml()
            draft_obj = yaml.safe_load(draft_raw)
            live_obj = yaml.safe_load(live_yaml)
            if isinstance(draft_obj, dict) and isinstance(live_obj, dict):
                return dump_policy_yaml(draft_obj) != dump_policy_yaml(live_obj)
            return draft_obj != live_obj or draft_raw.strip() != live_yaml.strip()
        except Exception:
            return True

    def get_all_live_rendered(self, keys: list[str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for key in keys:
            if key in {"singbox", "clash", "surge"}:
                content = self.get_live_rendered(key)
            elif key.startswith("device:"):
                _, dev_id, tgt = key.split(":", 2)
                content = self.get_live_rendered(tgt, device=dev_id)
            else:
                content = None
            if content is not None:
                out[key] = content
        return out

    @_locked
    def get_live_rendered(self, target: str, device: str = "") -> str | None:
        if device:
            device = validate_device_id(device)
        manifest = self.load_live_manifest() or {}
        tgt = target.lower()
        if manifest.get("artifact_storage") == "private":
            gen = str(manifest.get("private_generation") or "")
            active_rec = self.remote_access.load_active_record()
            if not gen or active_rec.get("emergency_disabled") or active_rec.get("active_generation") != gen:
                return None
            if device and not device_published(manifest, device, tgt):
                return None
            return self.remote_access.read_generation_artifact(
                gen, tgt, device, verify_digest=False, check_revocations=True,
            )
        rendered_dir = self.live_dir / "rendered"
        if not rendered_dir.is_dir():
            return None
        if device and not device_published(manifest, device, tgt):
            return None
        if device and tgt in {"clash", "surge"}:
            try:
                dev_file = _device_file(rendered_dir / "devices", device, tgt)
            except ValueError:
                return None
            return dev_file.read_bytes().decode("utf-8") if dev_file.is_file() else None
        base_map = {
            "singbox": rendered_dir / "singbox.json",
            "clash": rendered_dir / "clash.yaml",
            "surge": rendered_dir / "surge.conf",
        }
        p = base_map.get(tgt)
        if p and p.is_file() and not p.is_symlink() and not rendered_dir.is_symlink():
            return p.read_bytes().decode("utf-8")
        return None

    @_locked
    def verified_artifact(self, target: str, device: str = "") -> str | None:
        manifest = self.load_live_manifest() or {}
        tgt = target.lower()
        if device:
            device = validate_device_id(device)
        if manifest.get("artifact_storage") == "private":
            gen = str(manifest.get("private_generation") or "")
            active_rec = self.remote_access.load_active_record()
            if not gen or active_rec.get("emergency_disabled") or active_rec.get("active_generation") != gen:
                return None
            if device and not device_published(manifest, device, tgt):
                return None
            return self.remote_access.read_generation_artifact(
                gen, tgt, device, verify_digest=True, check_revocations=True,
            )
        if (
            not device
            and tgt in {"clash", "surge"}
            and self.remote_access.is_private_isolation_active()
            and not self.remote_access.is_emergency_disabled()
            and not self.remote_access.has_pending_or_uncertain_intent()
        ):
            fb = self.remote_access.read_base_fallback(
                tgt,
                expected_commit_sha=str(manifest.get("commit_sha") or ""),
            )
            if fb is not None:
                return fb
        content = self.get_live_rendered(tgt, device)
        key = f"device:{device}:{tgt}" if device and tgt != "singbox" else tgt
        digest = (manifest.get("digests") or {}).get(key)
        if not digest:
            return content if "digests" not in manifest else None
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            return None
        if content is None:
            # A private, content-addressed copy avoids rebuilding from mutable secret files.
            path = self.live_dir / "artifacts" / digest
            if path.is_file() and not path.is_symlink() and not path.parent.is_symlink():
                content = path.read_bytes().decode("utf-8")
        if content is None or hashlib.sha256(content.encode()).hexdigest() != digest:
            return None
        return content

    @_locked
    def commit_private_live_atomic(
        self,
        policy_yaml: str,
        rules_json: dict[str, Any],
        generation_index: dict[str, Any],
        commit_message: str,
        *,
        nodes_fingerprint: str | None = None,
        singbox_compat: dict[str, Any] | None = None,
        target_kernel: dict[str, Any] | None = None,
        degradations: list[dict[str, Any]] | None = None,
        remote_access_meta: dict[str, Any] | None = None,
        gateway_sync: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Commit non-sensitive policy/rules/manifest to DATA_DIR/live while all secret artifacts stay in SECRETS_DIR."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        published_at = datetime.now(timezone.utc).isoformat()
        generation = str(generation_index["generation"])

        # 1. Backup ONLY non-sensitive metadata from existing live/ (never copy legacy rendered/ or artifacts/)
        backup_name = ""
        if self.live_dir.exists():
            self.backups_dir.mkdir(mode=0o700, exist_ok=True)
            backup_name = f"live-{ts}-{uuid.uuid4().hex[:6]}"
            pending = self.backups_dir / f".tmp-{backup_name}"
            pending.mkdir(mode=0o700)
            for safe_name in ("policy.yaml", "rules.json", "manifest.json"):
                src = self.live_dir / safe_name
                if src.is_file() and not src.is_symlink():
                    _atomic_write_bytes(pending / safe_name, src.read_bytes(), 0o600)
            os.replace(pending, self.backups_dir / backup_name)
            _fsync_dir(self.backups_dir)
            backups = sorted(self.backups_dir.iterdir(), key=lambda p: p.name)
            for old in backups[:-20]:
                shutil.rmtree(old, ignore_errors=True)

        # 2. Stage non-sensitive live directory (ZERO rendered/ or artifacts/ bytes in DATA_DIR!)
        stage_dir = self.data_dir / f"live.tmp-{ts}-{uuid.uuid4().hex[:6]}"
        stage_dir.mkdir(mode=0o700)
        _atomic_write_text(stage_dir / "policy.yaml", policy_yaml, 0o600)
        _atomic_write_json(stage_dir / "rules.json", rules_json, 0o600)

        # 3. Commit validated policy.yaml ONLY to DATA_DIR/.git
        commit_sha = self.git_commit_policy(commit_message, policy_yaml)
        manifest: dict[str, Any] = {
            "commit_sha": commit_sha,
            "short_sha": commit_sha[:7],
            "published_at": published_at,
            "message": commit_message,
            "backup": backup_name,
            "artifact_storage": "private",
            "private_generation": generation,
            "nodes_fingerprint": nodes_fingerprint or self.compute_nodes_fingerprint(),
            "sizes": dict(generation_index.get("sizes") or {}),
            "device_sizes": dict(generation_index.get("device_sizes") or {}),
        }
        if isinstance(remote_access_meta, dict) and remote_access_meta:
            manifest["remote_access"] = dict(remote_access_meta)
        if isinstance(singbox_compat, dict) and singbox_compat:
            manifest["singbox_compat"] = singbox_compat
        if isinstance(target_kernel, dict) and target_kernel:
            manifest["target_kernel"] = target_kernel
        if isinstance(degradations, list) and degradations:
            manifest["degradations"] = degradations
        if isinstance(gateway_sync, dict) and gateway_sync:
            sync_copy = dict(gateway_sync)
            sync_copy["sha"] = commit_sha
            manifest["gateway_sync"] = sync_copy
        _atomic_write_json(stage_dir / "manifest.json", manifest, 0o600)

        # 4. Atomic swap
        old_live_tmp = self.data_dir / f"live.old-{uuid.uuid4().hex[:8]}"
        if self.live_dir.exists():
            os.replace(self.live_dir, old_live_tmp)
        try:
            os.replace(stage_dir, self.live_dir)
            _fsync_dir(self.data_dir)
        except Exception:
            if old_live_tmp.exists() and not self.live_dir.exists():
                os.replace(old_live_tmp, self.live_dir)
            raise
        finally:
            if old_live_tmp.exists():
                shutil.rmtree(old_live_tmp, ignore_errors=True)

        return manifest

    @_locked
    def record_gateway_sync(self, sync: dict[str, Any]) -> None:
        manifest = self.load_live_manifest()
        if manifest and manifest["commit_sha"] == sync["sha"]:
            manifest["gateway_sync"] = sync
            _atomic_write_json(self.live_dir / "manifest.json", manifest, 0o600)

    @_locked
    def publish_live_atomic(
        self,
        policy_yaml: str,
        rules_json: dict[str, Any],
        rendered: dict[str, str],
        commit_message: str,
        *,
        nodes_fingerprint: str | None = None,
        singbox_compat: dict[str, Any] | None = None,
        target_kernel: dict[str, Any] | None = None,
        degradations: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Backup existing live/, commit policy.yaml in DATA_DIR git, and atomically swap live/."""
        if self.remote_access.is_private_isolation_active():
            raise ValueError(
                "远程接入已启用/迁移或存在未决发布，禁止通过公开路径写入 live/rendered 或 live/artifacts"
            )
        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        published_at = datetime.now(timezone.utc).isoformat()

        for key in rendered:
            if key.startswith("device:"):
                _, device, target = key.split(":", 2)
                validate_device_id(device)
                if target not in {"clash", "surge"}:
                    raise ValueError("设备订阅目标无效")

        # 1. Backup existing live/ if present
        backup_name = ""
        if self.live_dir.exists():
            self.backups_dir.mkdir(mode=0o700, exist_ok=True)
            backup_name = f"live-{ts}-{uuid.uuid4().hex[:6]}"
            pending = self.backups_dir / f".tmp-{backup_name}"
            _private_tree(self.live_dir, pending)
            os.replace(pending, self.backups_dir / backup_name)
            # Prune old backups beyond 20
            backups = sorted(self.backups_dir.iterdir(), key=lambda p: p.name)
            for old in backups[:-20]:
                shutil.rmtree(old, ignore_errors=True)

        # 2. Stage complete new live directory
        stage_dir = self.data_dir / f"live.tmp-{ts}-{uuid.uuid4().hex[:6]}"
        devices_dir = stage_dir / "rendered" / "devices"
        for directory in (stage_dir, stage_dir / "rendered", devices_dir):
            directory.mkdir(mode=0o700)
        _atomic_write_text(stage_dir / "policy.yaml", policy_yaml, 0o600)
        _atomic_write_json(stage_dir / "rules.json", rules_json, 0o600)

        sizes: dict[str, int] = {}
        device_sizes: dict[str, int] = {}
        filenames = {"singbox": "singbox.json", "clash": "clash.yaml", "surge": "surge.conf"}
        archive = stage_dir / "artifacts"
        archive.mkdir(mode=0o700)
        digests = {}
        for key, content in rendered.items():
            digest = hashlib.sha256(content.encode()).hexdigest()
            digests[key] = digest
            _atomic_write_text(archive / digest, content, 0o600)
            size = len(content.encode("utf-8"))
            if key in filenames:
                _atomic_write_text(stage_dir / "rendered" / filenames[key], content, 0o600)
                sizes[key] = size
            elif key.startswith("device:"):
                _, dev_id, tgt = key.split(":", 2)
                dev_id = validate_device_id(dev_id)
                _atomic_write_text(_device_file(devices_dir, dev_id, tgt), content, 0o600)
                device_sizes[f"{dev_id}:{tgt}"] = size

        # 3. Commit the validated policy after all artifacts are staged.
        commit_sha = self.git_commit_policy(commit_message, policy_yaml)
        manifest: dict[str, Any] = {
            "commit_sha": commit_sha,
            "short_sha": commit_sha[:7],
            "published_at": published_at,
            "message": commit_message,
            "backup": backup_name,
            "digests": digests,
            "nodes_fingerprint": nodes_fingerprint or self.compute_nodes_fingerprint(),
            "sizes": sizes,
            "device_sizes": device_sizes,
        }
        if isinstance(singbox_compat, dict) and singbox_compat:
            manifest["singbox_compat"] = singbox_compat
        if isinstance(target_kernel, dict) and target_kernel:
            manifest["target_kernel"] = target_kernel
        if isinstance(degradations, list) and degradations:
            manifest["degradations"] = degradations
        _atomic_write_json(stage_dir / "manifest.json", manifest, 0o600)

        # 4. Atomic swap
        old_live_tmp = self.data_dir / f"live.old-{uuid.uuid4().hex[:8]}"
        if self.live_dir.exists():
            os.replace(self.live_dir, old_live_tmp)
        try:
            os.replace(stage_dir, self.live_dir)
        except Exception:
            if old_live_tmp.exists() and not self.live_dir.exists():
                os.replace(old_live_tmp, self.live_dir)
            raise
        finally:
            if old_live_tmp.exists():
                shutil.rmtree(old_live_tmp, ignore_errors=True)

        return manifest

    # ---------------- Secrets: Nodes, Overlays, WireGuard, Tokens ----------------

    def load_nodes(self) -> list[dict[str, Any]]:
        if not self.nodes_path.is_file():
            return []
        data = json.loads(self.nodes_path.read_text(encoding="utf-8"))
        nodes = data.get("nodes", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
        out: list[dict[str, Any]] = []
        for n in nodes:
            if isinstance(n, dict) and "outbound" in n:
                if "tier" not in n:
                    n["tier"] = "standard"
                if "tags" not in n or not isinstance(n.get("tags"), list):
                    n["tags"] = []
                out.append(n)
            elif isinstance(n, dict) and "tag" in n and "type" in n:
                # Auto-upgrade raw outbound list
                out.append({"id": uuid.uuid4().hex[:12], "enabled": True, "outbound": n, "note": "", "tier": "standard", "tags": []})
        return out

    def save_nodes(self, nodes: list[dict[str, Any]]) -> None:
        # Capture pre-edit baseline fingerprint into legacy manifest if absent
        self.ensure_live_nodes_fingerprint()
        _atomic_write_json(self.nodes_path, {"nodes": nodes}, mode=0o600)

    def load_all_node_records(self) -> list[dict[str, Any]]:
        """Merge manual nodes + enabled external subscription cached nodes with deterministic tag deduplication."""
        import copy
        from .node_parser import normalize_detour
        from .subscriptions import slugify_subscription_name

        records: list[dict[str, Any]] = []
        seen_tags: set[str] = set()

        def _dedup_tag(raw_tag: str) -> str:
            base = str(raw_tag or "").strip() or "node"
            tag = base
            if tag in seen_tags:
                idx = 2
                while f"{base} #{idx}" in seen_tags:
                    idx += 1
                tag = f"{base} #{idx}"
            seen_tags.add(tag)
            return tag

        def _rewrite_source_detours(source_records: list[dict[str, Any]], tag_map: dict[str, str]) -> None:
            for rec in source_records:
                ob = rec.get("outbound")
                if not isinstance(ob, dict) or "detour" not in ob:
                    continue
                detour = normalize_detour(ob.get("detour"))
                if not detour:
                    ob.pop("detour", None)
                elif detour in tag_map:
                    ob["detour"] = tag_map[detour]
                else:
                    ob["detour"] = detour

        # 1. Manual nodes first (preserving exact order & enabled state)
        manual_records: list[dict[str, Any]] = []
        manual_tag_map: dict[str, str] = {}
        for n in self.load_nodes():
            rec = copy.deepcopy(n)
            ob = rec.get("outbound") or {}
            if rec.get("enabled", True):
                orig_tag = str(ob.get("tag") or "").strip() or "node"
                final_tag = _dedup_tag(orig_tag)
                manual_tag_map.setdefault(orig_tag, final_tag)
                ob["tag"] = final_tag
            rec["outbound"] = ob
            rec["source"] = "manual"
            manual_records.append(rec)
        _rewrite_source_detours(manual_records, manual_tag_map)
        records.extend(manual_records)

        # 2. Enabled external subscriptions cached outbounds
        if self.subscriptions_path.is_file():
            try:
                sub_doc = json.loads(self.subscriptions_path.read_text(encoding="utf-8"))
                subs = sub_doc.get("subscriptions", []) if isinstance(sub_doc, dict) else []
            except Exception:
                subs = []

            for sub in subs:
                if not isinstance(sub, dict) or not sub.get("id") or not sub.get("enabled", True):
                    continue
                sub_id = str(sub["id"])
                safe_id = "".join(ch for ch in sub_id if ch.isalnum() or ch in {"_", "-"})
                cache_file = self.subscriptions_cache_dir / f"{safe_id}.json"
                if not cache_file.is_file():
                    continue
                try:
                    cdata = json.loads(cache_file.read_text(encoding="utf-8"))
                    obs = cdata.get("outbounds", []) if isinstance(cdata, dict) else (cdata if isinstance(cdata, list) else [])
                except Exception:
                    obs = []

                sub_name = str(sub.get("name") or sub_id).strip()
                slug = slugify_subscription_name(sub_name, sub_id)
                tier = str(sub.get("tier") or "bulk").strip().lower()
                if tier not in {"standard", "premium", "bulk"}:
                    tier = "bulk"
                sub_tags = [f"sub:{slug}"]
                for t in sub.get("tags") or []:
                    ts = str(t or "").strip()
                    if ts and ts not in sub_tags:
                        sub_tags.append(ts)

                sub_records: list[dict[str, Any]] = []
                sub_tag_map: dict[str, str] = {}
                for idx, raw_ob in enumerate(obs):
                    if not isinstance(raw_ob, dict):
                        continue
                    ob = copy.deepcopy(raw_ob)
                    orig_tag = str(ob.get("tag") or "").strip() or "node"
                    final_tag = _dedup_tag(orig_tag)
                    sub_tag_map.setdefault(orig_tag, final_tag)
                    ob["tag"] = final_tag
                    sub_records.append({
                        "id": f"sub:{sub_id}:{idx}",
                        "enabled": True,
                        "outbound": ob,
                        "note": f"订阅: {sub_name}",
                        "tier": tier,
                        "tags": list(sub_tags),
                        "source": f"subscription:{sub_name}",
                        "subscription_id": sub_id,
                    })
                _rewrite_source_detours(sub_records, sub_tag_map)
                records.extend(sub_records)

        return records

    def get_enabled_outbounds(self) -> list[dict[str, Any]]:
        return [r["outbound"] for r in self.load_all_node_records() if r.get("enabled", True)]

    def load_singbox_overlay(self) -> dict[str, Any]:
        if not self.singbox_overlay_path.is_file():
            return {}
        return json.loads(self.singbox_overlay_path.read_text(encoding="utf-8"))

    def load_client_overlay(self) -> dict[str, Any]:
        if not self.client_overlay_path.is_file():
            return {}
        return json.loads(self.client_overlay_path.read_text(encoding="utf-8"))

    def load_home_wg(self) -> dict[str, Any]:
        if not self.home_wg_path.is_file():
            return {"devices": {}}
        return json.loads(self.home_wg_path.read_text(encoding="utf-8"))

    def load_tokens_raw(self) -> dict[str, Any]:
        if not self.tokens_path.is_file():
            return {"tokens": [], "legacy_prefix": ""}
        return json.loads(self.tokens_path.read_text(encoding="utf-8"))

    def save_tokens_raw(self, data: dict[str, Any]) -> None:
        _atomic_write_json(self.tokens_path, data, mode=0o600)

    def verify_sub_token(self, token: str) -> bool:
        if not token:
            return False
        data = self.load_tokens_raw()
        for entry in data.get("tokens") or []:
            if entry.get("enabled", True) and entry.get("token"):
                if hmac.compare_digest(str(entry["token"]), str(token)):
                    return True
        return False

    def get_legacy_prefix(self) -> str:
        if self.env_legacy_prefix:
            return self.env_legacy_prefix
        data = self.load_tokens_raw()
        return str(data.get("legacy_prefix") or "").strip().strip("/")

    def get_primary_token_masked(self) -> dict[str, Any]:
        data = self.load_tokens_raw()
        tokens = [t for t in (data.get("tokens") or []) if t.get("enabled", True)]
        tok = tokens[0]["token"] if tokens else ""
        masked = (tok[:4] + "••••••••" + tok[-4:]) if len(tok) >= 10 else ("••••••••" if tok else "")
        legacy = self.get_legacy_prefix()
        return {
            "has_token": bool(tok),
            "token_masked": masked,
            "token_count": len(tokens),
            "legacy_enabled": bool(legacy),
            "legacy_prefix_masked": (legacy[:3] + "••••" + legacy[-3:]) if len(legacy) >= 8 else ("••••" if legacy else ""),
        }

    def get_primary_token_raw(self) -> dict[str, Any]:
        data = self.load_tokens_raw()
        tokens = [t for t in (data.get("tokens") or []) if t.get("enabled", True)]
        tok = tokens[0]["token"] if tokens else ""
        return {
            "token": tok,
            "legacy_prefix": self.get_legacy_prefix(),
        }
