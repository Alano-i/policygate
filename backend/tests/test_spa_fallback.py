"""Unit tests for FastAPI frontend SPA fallback and non-frontend route isolation."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import BACKEND_ROOT, Settings
from app.main import create_app
from tests.conftest import (
    SYNTHETIC_CLIENT_OVERLAY,
    SYNTHETIC_HOME_WG,
    SYNTHETIC_NODES,
    SYNTHETIC_POLICY_YAML,
    SYNTHETIC_SINGBOX_OVERLAY,
)

INDEX_HTML = "<!DOCTYPE html><html><head><title>PolicyGate Test</title></head><body><div id=\"root\"></div></body></html>"


def _build_spa_app_client(tmp_path: Path, dist_dir: Path) -> TestClient:
    data_dir = tmp_path / "data"
    secrets_dir = tmp_path / "secrets"
    data_dir.mkdir(exist_ok=True)
    secrets_dir.mkdir(exist_ok=True)

    (data_dir / "policy.yaml").write_text(SYNTHETIC_POLICY_YAML, encoding="utf-8")
    (secrets_dir / "nodes.json").write_text(
        json.dumps({"nodes": SYNTHETIC_NODES}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (secrets_dir / "singbox-momo-overlay.json").write_text(
        json.dumps(SYNTHETIC_SINGBOX_OVERLAY), encoding="utf-8"
    )
    (secrets_dir / "client-overlay.json").write_text(
        json.dumps(SYNTHETIC_CLIENT_OVERLAY), encoding="utf-8"
    )
    (secrets_dir / "home-wg.json").write_text(json.dumps(SYNTHETIC_HOME_WG), encoding="utf-8")
    (secrets_dir / "tokens.json").write_text(
        json.dumps(
            {
                "tokens": [
                    {"id": "test", "name": "Test Token", "token": "test-sub-token-xyz123", "enabled": True},
                ],
                "legacy_prefix": "legacy-secret-path-999",
            }
        ),
        encoding="utf-8",
    )

    settings = Settings(
        data_dir=data_dir,
        secrets_dir=secrets_dir,
        frontend_dist_dir=dist_dir,
        engine_dir=BACKEND_ROOT / "engine",
        router_ssh="",
        mihomo_bin="mihomo",
        singbox_bin="sing-box",
        node_bin="node",
        legacy_sub_prefix="",
        admin_auth_token="",
        sub_base_url="http://testserver",
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
        vps_auto_refresh=False,
        sub_auto_refresh=False,
        traffic_collector_enabled=False,
        momo_api_url="http://127.0.0.1:9095",
    )
    return TestClient(create_app(settings))


@pytest.fixture
def spa_client(tmp_path: Path) -> TestClient:
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)

    (dist_dir / "index.html").write_text(INDEX_HTML, encoding="utf-8")
    (dist_dir / "manifest.json").write_text('{"name":"PolicyGate"}', encoding="utf-8")
    (dist_dir / "icon.svg").write_text("<svg></svg>", encoding="utf-8")
    (assets_dir / "app-test123.js").write_text("console.log('ok');", encoding="utf-8")

    return _build_spa_app_client(tmp_path, dist_dir)


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/traffic",
        "/connections",
        "/dns",
        "/dns?tab=rewrites",
        "/rules",
        "/rules?domain=example.com",
        "/rules?view=yaml",
        "/scenes",
        "/nodes",
        "/nodes?tab=manual",
        "/publish",
        "/settings",
        "/unknown-frontend-route",
    ],
)
def test_frontend_spa_routes_return_index_html(spa_client: TestClient, path: str) -> None:
    resp = spa_client.get(path)
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")
    assert INDEX_HTML in resp.text


def test_existing_static_files_and_assets_are_served(spa_client: TestClient) -> None:
    manifest = spa_client.get("/manifest.json")
    assert manifest.status_code == 200
    assert manifest.json() == {"name": "PolicyGate"}

    icon = spa_client.get("/icon.svg")
    assert icon.status_code == 200
    assert "<svg></svg>" in icon.text

    asset = spa_client.get("/assets/app-test123.js")
    assert asset.status_code == 200
    assert "console.log('ok');" in asset.text


@pytest.mark.parametrize(
    "path",
    [
        "/api",
        "/api/",
        "/api/nonexistent",
        "/api/policy/nonexistent",
        "/sub/nonexistent",
        "/sub/nested/path",
        "/iptv",
        "/iptv/nested/missing",
        "/assets/nonexistent.js",
        "/assets/missing.css",
        "/nonexistent.js",
        "/dns/missing.png",
        "/favicon.ico",
        "/.env",
        "/health/nonexistent",
        "/healthz",
        "/docs/nonexistent",
        "/docs-alt",
        "/redoc/nonexistent",
        "/redoc-v2",
        "/ws/nonexistent",
        "/ws2",
    ],
)
def test_non_frontend_and_missing_static_paths_return_404(spa_client: TestClient, path: str) -> None:
    resp = spa_client.get(path)
    assert resp.status_code == 404
    assert INDEX_HTML not in resp.text


def test_builtin_backend_endpoints_are_not_shadowed_by_spa_fallback(spa_client: TestClient) -> None:
    health = spa_client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}

    openapi = spa_client.get("/openapi.json")
    assert openapi.status_code == 200
    assert "paths" in openapi.json()

    docs = spa_client.get("/docs")
    assert docs.status_code == 200
    assert INDEX_HTML not in docs.text

    redoc = spa_client.get("/redoc")
    assert redoc.status_code == 200
    assert INDEX_HTML not in redoc.text

    sub_without_token = spa_client.get("/sub")
    assert sub_without_token.status_code in (400, 401, 403, 422)
    assert INDEX_HTML not in sub_without_token.text


def test_symlinked_assets_dir_outside_dist_is_rejected(tmp_path: Path) -> None:
    outside_assets = tmp_path / "outside_assets"
    outside_assets.mkdir()
    (outside_assets / "secret.js").write_text("console.log('leaked');", encoding="utf-8")

    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    (dist_dir / "index.html").write_text(INDEX_HTML, encoding="utf-8")
    (dist_dir / "assets").symlink_to(outside_assets, target_is_directory=True)

    client = _build_spa_app_client(tmp_path, dist_dir)
    resp = client.get("/assets/secret.js")
    assert resp.status_code == 404
    assert "leaked" not in resp.text


def test_symlinked_asset_file_outside_dist_is_rejected(tmp_path: Path) -> None:
    outside_file = tmp_path / "secret.js"
    outside_file.write_text("console.log('leaked-file');", encoding="utf-8")

    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text(INDEX_HTML, encoding="utf-8")
    (assets_dir / "secret.js").symlink_to(outside_file)

    client = _build_spa_app_client(tmp_path, dist_dir)
    resp = client.get("/assets/secret.js")
    assert resp.status_code == 404
    assert "leaked-file" not in resp.text


def test_symlinked_index_html_outside_dist_is_rejected(tmp_path: Path) -> None:
    outside_secret = tmp_path / "outside.html"
    outside_secret.write_text("SECRET_OUTSIDE_INDEX", encoding="utf-8")

    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    (dist_dir / "index.html").symlink_to(outside_secret)

    client = _build_spa_app_client(tmp_path, dist_dir)
    for path in ("/", "/dns", "/index.html"):
        resp = client.get(path)
        assert resp.status_code == 404
        assert "SECRET_OUTSIDE_INDEX" not in resp.text

