#!/usr/bin/env python3
"""Lightweight zero-dependency CI drift checker for docs, skills, compose, and offline UI guide."""

from __future__ import annotations

import re
import shlex
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent

ENV_TOKEN_RE = re.compile(
    r"\b((?:GATEWAY|PBR|AGH|SUB|PANEL|DNS|POLICYGATE|ADMIN|SINGBOX|CONN|DIAG|"
    r"IPTV|ROUTER|LEGACY|DELAY|DIRECT|GITHUB|AUTO|RULESET|TRAFFIC|INCLUDE|"
    r"TPROXY|TUN)_[A-Z0-9_]+)\b"
)

DATAPLANE_ENV_PREFIXES = (
    "GATEWAY_NETWORK_MODE",
    "GATEWAY_PROXY_ENGINE",
    "GATEWAY_LAN_",
    "GATEWAY_TRANSIT_IFACE",
    "GATEWAY_PBR_GW",
    "PBR_PEER_IP",
    "GATEWAY_BUILTIN_DNS_",
    "GATEWAY_DNS_",
    "GATEWAY_INTERCEPT_EXT_DNS",
    "GATEWAY_ENABLE_IPV6",
    "GATEWAY_TPROXY_PORT",
    "GATEWAY_TUN_IFACE",
    "GATEWAY_BYPASS_CIDRS",
)

STACK_PANEL_ENV_PREFIXES = (
    "ADMIN_TOKEN",
    "SUB_BASE_URL",
    "SUB_FETCH_PROXY",
    "GATEWAY_API_URL",
    "GATEWAY_CTL_",
    "GATEWAY_DRIVER",
    "AGH_URL",
    "DNS_PROVIDER",
    "PANEL_BIND_IP",
    "POLICYGATE_PORT",
)


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def parse_compose_services(path: Path) -> dict[str, dict[str, object]]:
    """Minimal stdlib parser for top-level services, profiles, depends_on, ports, volumes, and environment keys."""
    services: dict[str, dict[str, object]] = {}
    in_services = False
    cur_svc: str | None = None
    cur_section: str | None = None

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            in_services = stripped == "services:"
            cur_svc = None
            cur_section = None
            continue
        if not in_services:
            continue

        if indent == 2 and stripped.endswith(":"):
            cur_svc = stripped[:-1].strip()
            services[cur_svc] = {
                "profiles": [],
                "depends_on": [],
                "ports": [],
                "volumes": [],
                "env_keys": {},
                "interpolations": set(),
            }
            cur_section = None
            continue

        if cur_svc is None:
            continue

        svc = services[cur_svc]
        for m in re.finditer(r"\$\{([A-Z][A-Z0-9_]*)", stripped):
            svc["interpolations"].add(m.group(1))

        if indent == 4:
            cur_section = None
            if stripped.startswith("profiles:"):
                rest = stripped.split(":", 1)[1].strip()
                if rest.startswith("[") and rest.endswith("]"):
                    items = [x.strip().strip("\"'") for x in rest[1:-1].split(",") if x.strip()]
                    svc["profiles"].extend(items)
                else:
                    cur_section = "profiles"
            elif stripped.startswith("depends_on:"):
                rest = stripped.split(":", 1)[1].strip()
                if rest.startswith("[") and rest.endswith("]"):
                    items = [x.strip().strip("\"'") for x in rest[1:-1].split(",") if x.strip()]
                    svc["depends_on"].extend(items)
                else:
                    cur_section = "depends_on"
            elif stripped == "environment:":
                cur_section = "environment"
            elif stripped == "ports:":
                cur_section = "ports"
            elif stripped == "volumes:":
                cur_section = "volumes"
            continue

        if indent >= 6 and cur_section == "profiles":
            if stripped.startswith("-"):
                svc["profiles"].append(stripped[1:].strip().strip("\"'"))
        elif indent >= 6 and cur_section == "depends_on":
            if stripped.startswith("-"):
                svc["depends_on"].append(stripped[1:].strip().strip("\"'"))
            elif ":" in stripped:
                svc["depends_on"].append(stripped.split(":", 1)[0].strip())
        elif indent >= 6 and cur_section in ("ports", "volumes"):
            if stripped.startswith("-"):
                svc[cur_section].append(stripped[1:].strip().strip("\"'"))
        elif indent >= 6 and cur_section == "environment":
            if stripped.startswith("-"):
                item = stripped[1:].strip().strip("\"'")
                if "=" in item:
                    k, v = item.split("=", 1)
                    svc["env_keys"][k.strip()] = v.strip()
                elif item:
                    svc["env_keys"][item] = ""
            elif ":" in stripped:
                k, v = stripped.split(":", 1)
                svc["env_keys"][k.strip()] = v.strip().strip("\"'")

    return services


def render_compose_expr(expr: str, env: dict[str, str]) -> str:
    """Evaluate Docker Compose ${VAR}, ${VAR:-def}, ${VAR-def}, ${VAR:+alt}, ${VAR+alt} interpolation."""
    out: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        if expr[i] == "$" and i + 1 < n and expr[i + 1] == "$":
            out.append("$")
            i += 2
            continue
        if expr[i] == "$" and i + 1 < n and expr[i + 1] == "{":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if expr[j] == "$" and j + 1 < n and expr[j + 1] == "{":
                    depth += 1
                    j += 2
                    continue
                if expr[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if depth != 0:
                out.append(expr[i:])
                break
            inner = expr[i + 2 : j]
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:(:-|:\+|-|\+)([\s\S]*))?$", inner)
            if not m:
                out.append(expr[i : j + 1])
            else:
                var, op, arg = m.group(1), m.group(2), m.group(3) or ""
                is_set = var in env
                val = env.get(var, "")
                if op is None:
                    out.append(val)
                elif op == ":-":
                    out.append(val if (is_set and val != "") else render_compose_expr(arg, env))
                elif op == "-":
                    out.append(val if is_set else render_compose_expr(arg, env))
                elif op == ":+":
                    out.append(render_compose_expr(arg, env) if (is_set and val != "") else "")
                elif op == "+":
                    out.append(render_compose_expr(arg, env) if is_set else "")
            i = j + 1
            continue
        out.append(expr[i])
        i += 1
    return "".join(out)


def extract_top_level_router_ids(guide_ts: str) -> list[str] | None:
    """Extract top-level `id` strings from ROUTER_GUIDES regardless of indentation."""
    decl = re.search(
        r"export\s+const\s+ROUTER_GUIDES\s*(?::[^=]+)?=\s*\[",
        guide_ts,
    )
    if not decl:
        return None

    ids: list[str] = []
    i = decl.end()
    n = len(guide_ts)
    array_depth = 1
    brace_depth = 0
    top_obj_buf: list[str] = []

    while i < n and array_depth > 0:
        ch = guide_ts[i]
        nxt = guide_ts[i + 1] if i + 1 < n else ""

        # Skip line comments
        if ch == "/" and nxt == "/":
            nl = guide_ts.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        # Skip block comments
        if ch == "/" and nxt == "*":
            end = guide_ts.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        # Skip quoted strings and template literals (record strings when at top-level object)
        if ch in ("'", '"', "`"):
            quote = ch
            start = i
            i += 1
            while i < n:
                c = guide_ts[i]
                if c == "\\":
                    i += 2
                    continue
                if quote == "`" and c == "$" and i + 1 < n and guide_ts[i + 1] == "{":
                    # Skip nested ${...} expression inside template literal
                    i += 2
                    t_depth = 1
                    while i < n and t_depth > 0:
                        if guide_ts[i] == "\\":
                            i += 2
                            continue
                        if guide_ts[i] == "{":
                            t_depth += 1
                        elif guide_ts[i] == "}":
                            t_depth -= 1
                        i += 1
                    continue
                if c == quote:
                    i += 1
                    break
                i += 1
            if array_depth == 1 and brace_depth == 1:
                top_obj_buf.append(guide_ts[start:i])
            continue

        if ch == "[":
            array_depth += 1
            i += 1
            continue
        if ch == "]":
            array_depth -= 1
            i += 1
            continue
        if ch == "{":
            brace_depth += 1
            if array_depth == 1 and brace_depth == 1:
                top_obj_buf = []
            i += 1
            continue
        if ch == "}":
            if array_depth == 1 and brace_depth == 1:
                obj_text = "".join(top_obj_buf)
                m = re.search(r"""\bid\s*:\s*["']([a-z0-9-]+)["']""", obj_text)
                if m:
                    ids.append(m.group(1))
                top_obj_buf = []
            brace_depth -= 1
            i += 1
            continue

        if array_depth == 1 and brace_depth == 1:
            top_obj_buf.append(ch)
        i += 1

    return sorted(ids)


def check_links_and_assets(errors: list[str]) -> None:
    md_files = [
        ROOT / "README.md",
        *sorted((ROOT / "docs").rglob("*.md")),
        *sorted((ROOT / "skills").rglob("*.md")),
    ]
    link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
    html_attr_re = re.compile(r"""\b(?:src|href)=["']([^"']+)["']""")
    srcset_re = re.compile(r"""\bsrcset\s*=\s*(?:"([^"]*)"|'([^']*)')""")
    referenced_assets: set[Path] = set()

    for md in md_files:
        if not md.is_file():
            errors.append(f"[links] missing required markdown file: {rel(md)}")
            continue
        text = md.read_text(encoding="utf-8")
        # Strip fenced code blocks and inline code spans before scanning links.
        cleaned = re.sub(r"```[\s\S]*?```", "", text)
        cleaned = re.sub(r"`[^`\n]+`", "", cleaned)

        targets = [m.group(1) for m in link_re.finditer(cleaned)]
        targets.extend(m.group(1) for m in html_attr_re.finditer(cleaned))
        for m in srcset_re.finditer(cleaned):
            raw_srcset = m.group(1) if m.group(1) is not None else (m.group(2) or "")
            for candidate in raw_srcset.split(","):
                candidate = candidate.strip()
                if candidate:
                    targets.append(candidate)

        for raw in targets:
            href = raw.strip().split()[0].strip("<>")
            if not href or href.startswith(("#", "http://", "https://", "mailto:", "tel:", "data:")):
                continue
            path_part = unquote(href.split("#", 1)[0].split("?", 1)[0])
            if not path_part:
                continue
            resolved = (md.parent / path_part).resolve()
            try:
                resolved.relative_to(ROOT)
            except ValueError:
                errors.append(f"[links] {rel(md)}: relative link escapes repo root: {raw}")
                continue
            if not resolved.exists():
                errors.append(f"[links] {rel(md)}: broken relative target: {raw}")
                continue
            if resolved.is_file():
                referenced_assets.add(resolved)

    assets_dir = ROOT / "docs" / "assets"
    svg_files = sorted(assets_dir.glob("*.svg")) if assets_dir.is_dir() else []
    if not svg_files:
        errors.append("[assets] expected standalone SVG topology diagrams under docs/assets/")
    for svg in svg_files:
        try:
            root_el = ET.fromstring(svg.read_text(encoding="utf-8"))
            if not root_el.tag.endswith("svg"):
                errors.append(f"[assets] {rel(svg)}: root element is not <svg>")
        except ET.ParseError as exc:
            errors.append(f"[assets] {rel(svg)}: invalid SVG XML ({exc})")
        if svg.resolve() not in referenced_assets:
            errors.append(f"[assets] {rel(svg)}: unreferenced orphan SVG asset")


def check_router_alignment(errors: list[str]) -> None:
    routers_dir = ROOT / "docs" / "routers"
    doc_ids = sorted(p.stem for p in routers_dir.glob("*.md"))
    if not doc_ids:
        errors.append("[routers] no router guides found under docs/routers/")
        return

    guide_ts_path = ROOT / "frontend" / "src" / "utils" / "networkingGuideData.ts"
    if not guide_ts_path.is_file():
        errors.append(f"[routers] missing frontend guide data file: {rel(guide_ts_path)}")
        return
    guide_ts = guide_ts_path.read_text(encoding="utf-8")

    # 1) RouterPlatformId type union
    union_match = re.search(
        r"export\s+type\s+RouterPlatformId\s*=\s*([\s\S]*?);", guide_ts
    )
    if not union_match:
        errors.append("[routers] RouterPlatformId union not found in networkingGuideData.ts")
        union_ids: list[str] = []
    else:
        union_ids = sorted(re.findall(r'"([a-z0-9-]+)"', union_match.group(1)))

    # 2) Top-level ROUTER_GUIDES entries (brace-depth scanner, independent of indentation)
    frontend_ids = extract_top_level_router_ids(guide_ts)
    if frontend_ids is None:
        errors.append("[routers] ROUTER_GUIDES array not found in networkingGuideData.ts")
        frontend_ids = []

    if union_ids != doc_ids:
        errors.append(
            f"[routers] RouterPlatformId {union_ids} != docs/routers/*.md {doc_ids}"
        )
    if frontend_ids != doc_ids:
        errors.append(
            f"[routers] ROUTER_GUIDES IDs {frontend_ids} != docs/routers/*.md {doc_ids}"
        )

    # 3) Ensure master docs & skill index every router guide
    for index_doc in [
        ROOT / "README.md",
        ROOT / "docs" / "NETWORKING-GUIDE.md",
        ROOT / "skills" / "policygate-ops" / "SKILL.md",
    ]:
        text = index_doc.read_text(encoding="utf-8")
        for rid in doc_ids:
            if f"routers/{rid}.md" not in text:
                errors.append(
                    f"[routers] {rel(index_doc)} does not reference routers/{rid}.md"
                )


def extract_doc_env_vars(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8")
    # Remove angle-bracket placeholders such as <GATEWAY_IP>
    text = re.sub(r"<[A-Z0-9_]+>", "", text)
    if path.suffix in {".ts", ".tsx"}:
        # Remove TypeScript identifier declarations/references outside string literals
        # by scanning string/template literals and JSX text only.
        chunks: list[str] = []
        for m in re.finditer(r"`([\s\S]*?)`|\"([^\"\\\n]*(?:\\.[^\"\\\n]*)*)\"|'([^'\\\n]*(?:\\.[^'\\\n]*)*)'", text):
            chunks.append(next(g for g in m.groups() if g is not None))
        for m in re.finditer(r">([^<>{}]+)<", text):
            chunks.append(m.group(1))
        text = "\n".join(chunks)
    return set(ENV_TOKEN_RE.findall(text))


def verify_dataplane_var_rendered(
    compose_name: str,
    svc_name: str,
    svc: dict[str, object],
    var: str,
    doc_rel: str,
    errors: list[str],
) -> None:
    env_keys: dict[str, str] = svc["env_keys"]
    if var not in env_keys:
        errors.append(
            f"[env] {doc_rel}: dataplane var {var!r} missing as recipient environment key on {compose_name}:{svc_name}"
        )
        return
    raw_expr = env_keys[var]
    if var == "PBR_PEER_IP":
        r_unset = render_compose_expr(raw_expr, {"GATEWAY_PBR_GW": "10.0.0.1"})
        r_empty = render_compose_expr(raw_expr, {"GATEWAY_PBR_GW": "10.0.0.1", "PBR_PEER_IP": ""})
        r_custom = render_compose_expr(raw_expr, {"GATEWAY_PBR_GW": "10.0.0.1", "PBR_PEER_IP": "10.0.0.9"})
        if (r_unset, r_empty, r_custom) != ("10.0.0.1", "", "10.0.0.9"):
            errors.append(
                f"[env] {doc_rel}: {compose_name}:{svc_name} PBR_PEER_IP expr {raw_expr!r} failed 3-state render check "
                f"(unset={r_unset!r}, empty={r_empty!r}, custom={r_custom!r})"
            )
        return
    sentinel = "__PG_SENTINEL__"
    rendered = render_compose_expr(raw_expr, {var: sentinel})
    if rendered != sentinel:
        errors.append(
            f"[env] {doc_rel}: {compose_name}:{svc_name} environment key {var!r} does not pass through overrides "
            f"(expr={raw_expr!r}, rendered={rendered!r})"
        )


def verify_stack_panel_var_rendered(
    stack: dict[str, dict[str, object]],
    var: str,
    doc_rel: str,
    errors: list[str],
) -> None:
    gateway = stack["gateway"]
    panel = stack["panel"]
    sentinel = "__PG_SENTINEL__"

    if var == "ADMIN_TOKEN":
        expr = panel["env_keys"].get("ADMIN_AUTH_TOKEN")
        if expr is None or render_compose_expr(expr, {"ADMIN_TOKEN": sentinel}) != sentinel:
            errors.append(
                f"[env] {doc_rel}: docker-compose.stack.yml:panel ADMIN_AUTH_TOKEN does not pass through ADMIN_TOKEN (got {expr!r})"
            )
        return
    if var == "PANEL_BIND_IP":
        ports_rendered = [render_compose_expr(p, {"PANEL_BIND_IP": sentinel}) for p in panel["ports"]]
        if not any(sentinel in p for p in ports_rendered):
            errors.append(
                f"[env] {doc_rel}: docker-compose.stack.yml:panel ports do not pass through PANEL_BIND_IP (got {panel['ports']!r})"
            )
        return
    if var == "POLICYGATE_PORT":
        ports_rendered = [render_compose_expr(p, {"POLICYGATE_PORT": "19080"}) for p in panel["ports"]]
        if not any(":19080:" in p for p in ports_rendered):
            errors.append(
                f"[env] {doc_rel}: docker-compose.stack.yml:panel ports do not pass through POLICYGATE_PORT (got {panel['ports']!r})"
            )
        return
    if var in ("GATEWAY_CTL_TOKEN_HOST_PATH", "GATEWAY_CTL_TOKEN_PREV_FILE"):
        vols = [*gateway["volumes"], *panel["volumes"]]
        vols_rendered = [render_compose_expr(v, {var: sentinel}) for v in vols]
        if not any(sentinel in v for v in vols_rendered):
            errors.append(
                f"[env] {doc_rel}: docker-compose.stack.yml volumes do not pass through {var!r}"
            )
        return
    if var == "GATEWAY_CTL_TOKEN_FILE":
        if "GATEWAY_CTL_TOKEN_FILE" not in gateway["env_keys"] or "GATEWAY_CTL_TOKEN_FILE" not in panel["env_keys"]:
            errors.append(
                f"[env] {doc_rel}: docker-compose.stack.yml missing GATEWAY_CTL_TOKEN_FILE on gateway/panel"
            )
        return

    # Standard configurable env var: must exist as exact key on panel or gateway and render override.
    matched = False
    for svc in (panel, gateway):
        if var in svc["env_keys"]:
            expr = svc["env_keys"][var]
            if render_compose_expr(expr, {var: sentinel}) == sentinel:
                matched = True
                break
    if not matched:
        errors.append(
            f"[env] {doc_rel}: stack var {var!r} is NOT passed through as a live environment key in docker-compose.stack.yml"
        )


def check_env_vars_and_compose_passthrough(
    compose_data: dict[str, dict[str, dict[str, object]]], errors: list[str]
) -> None:
    # Collect all real consumed env vars from source code, scripts, Dockerfile, and compose files.
    code_sources = [
        ROOT / "Dockerfile",
        *sorted((ROOT / "gateway" / "scripts").rglob("*")),
        *sorted((ROOT / "gateway" / "cmd").rglob("*.go")),
        *sorted((ROOT / "gateway" / "internal").rglob("*.go")),
        *sorted((ROOT / "extras" / "pbr-return").rglob("*")),
        *sorted((ROOT / "scripts").rglob("*")),
    ]
    code_vars: set[str] = set()
    gateway_code_vars: set[str] = set()
    for p in code_sources:
        if not p.is_file():
            continue
        raw = p.read_text(encoding="utf-8", errors="ignore")
        found = set(ENV_TOKEN_RE.findall(raw))
        code_vars.update(found)
        if p.is_relative_to(ROOT / "gateway"):
            gateway_code_vars.update(found)

    compose_all_vars: set[str] = set()
    for services in compose_data.values():
        for svc in services.values():
            compose_all_vars.update(svc["env_keys"].keys())
            compose_all_vars.update(svc["interpolations"])

    stack = compose_data["docker-compose.stack.yml"]
    aio_svc = compose_data["docker-compose.aio.yml"]["policygate"]
    all_valid_vars = code_vars | compose_all_vars

    checked_docs = [
        ROOT / "docs" / "SYSTEMD-INSTALL.md",
        ROOT / "docs" / "NETWORKING-GUIDE.md",
        ROOT / "docs" / "NATIVE-GATEWAY-STACK.md",
        *sorted((ROOT / "docs" / "routers").glob("*.md")),
        ROOT / "docs" / "INSTALL-MANUAL.md",
        ROOT / "docs" / "INSTALL-BY-AGENT.md",
        ROOT / "skills" / "policygate-ops" / "SKILL.md",
        ROOT / "frontend" / "src" / "utils" / "networkingGuideData.ts",
        ROOT / "frontend" / "src" / "components" / "NetworkingTopologySvg.tsx",
    ]
    native_stack_docs = {
        ROOT / "docs" / "NETWORKING-GUIDE.md",
        *set((ROOT / "docs" / "routers").glob("*.md")),
        ROOT / "skills" / "policygate-ops" / "SKILL.md",
        ROOT / "frontend" / "src" / "utils" / "networkingGuideData.ts",
        ROOT / "frontend" / "src" / "components" / "NetworkingTopologySvg.tsx",
    }

    for doc in checked_docs:
        if not doc.is_file():
            errors.append(f"[env] missing doc to check: {rel(doc)}")
            continue
        vars_found = sorted(extract_doc_env_vars(doc))
        for var in vars_found:
            if var not in all_valid_vars:
                errors.append(
                    f"[env] {rel(doc)}: unknown env var {var!r} (not found in gateway code, scripts, Dockerfile, or docker-compose*.yml)"
                )
                continue
            if doc in native_stack_docs:
                if var.startswith(DATAPLANE_ENV_PREFIXES):
                    if var not in gateway_code_vars:
                        errors.append(
                            f"[env] {rel(doc)}: dataplane var {var!r} is not consumed in gateway/"
                        )
                    verify_dataplane_var_rendered(
                        "docker-compose.stack.yml", "gateway", stack["gateway"], var, rel(doc), errors
                    )
                    verify_dataplane_var_rendered(
                        "docker-compose.aio.yml", "policygate", aio_svc, var, rel(doc), errors
                    )
                elif var.startswith(STACK_PANEL_ENV_PREFIXES):
                    verify_stack_panel_var_rendered(stack, var, rel(doc), errors)


def check_compose_shape_and_commands(
    compose_data: dict[str, dict[str, dict[str, object]]], errors: list[str]
) -> None:
    stack = compose_data.get("docker-compose.stack.yml", {})
    for req_svc in ("gateway", "panel", "dns"):
        if req_svc not in stack:
            errors.append(f"[compose] docker-compose.stack.yml missing service {req_svc!r}")
    if "gateway" in stack and "panel" in stack and "dns" in stack:
        default_svcs = sorted(name for name, cfg in stack.items() if not cfg["profiles"])
        if default_svcs != ["gateway", "panel"]:
            errors.append(
                f"[compose] docker-compose.stack.yml default services = {default_svcs}, expected ['gateway', 'panel']"
            )
        if "agh" not in stack["dns"]["profiles"]:
            errors.append(
                f"[compose] docker-compose.stack.yml service 'dns' must be gated by profile 'agh' (got {stack['dns']['profiles']})"
            )
        if stack["panel"]["depends_on"]:
            errors.append(
                f"[compose] docker-compose.stack.yml service 'panel' must not have depends_on (got {stack['panel']['depends_on']})"
            )
        builtin_val = str(stack["gateway"]["env_keys"].get("GATEWAY_BUILTIN_DNS_ENABLED", ""))
        if render_compose_expr(builtin_val, {}) != "1" or render_compose_expr(builtin_val, {"GATEWAY_BUILTIN_DNS_ENABLED": "0"}) != "0":
            errors.append(
                f"[compose] docker-compose.stack.yml gateway GATEWAY_BUILTIN_DNS_ENABLED should default to 1 and allow override (got {builtin_val!r})"
            )
        agh_val = str(stack["panel"]["env_keys"].get("AGH_URL", ""))
        if render_compose_expr(agh_val, {}) != "" or render_compose_expr(agh_val, {"AGH_URL": "http://127.0.0.1:3000"}) != "http://127.0.0.1:3000":
            errors.append(
                f"[compose] docker-compose.stack.yml panel AGH_URL should default empty and allow override (got {agh_val!r})"
            )

    # Verify zero-drop upgrade command presence (MUST preserve --env-file .env.stack) across key docs + UI data.
    upgrade_re = re.compile(
        r"docker compose(?=[^\n`\"']*-f\s+docker-compose\.stack\.yml)"
        r"(?=[^\n`\"']*--env-file\s+\.env\.stack)"
        r"[^\n`\"']*up\s+-d[^\n`\"']*--no-deps[^\n`\"']*--force-recreate\s+panel"
    )
    required_upgrade_docs = [
        ROOT / "README.md",
        ROOT / "docs" / "NETWORKING-GUIDE.md",
        ROOT / "docs" / "NATIVE-GATEWAY-STACK.md",
        ROOT / "docs" / "INSTALL-MANUAL.md",
        ROOT / "docs" / "INSTALL-BY-AGENT.md",
        ROOT / "skills" / "policygate-ops" / "SKILL.md",
        ROOT / "frontend" / "src" / "utils" / "networkingGuideData.ts",
    ]
    for p in required_upgrade_docs:
        text = p.read_text(encoding="utf-8")
        if not upgrade_re.search(text):
            errors.append(
                f"[compose] {rel(p)}: missing canonical zero-drop panel upgrade command with --env-file .env.stack "
                f"(docker compose -f docker-compose.stack.yml --env-file .env.stack ... up -d --no-deps --force-recreate panel)"
            )

    for path in [ROOT / "README.md", ROOT / "docs" / "SYSTEMD-INSTALL.md",
                 ROOT / "docs" / "INSTALL-MANUAL.md", ROOT / "docs" / "INSTALL-BY-AGENT.md",
                 ROOT / "docs" / "NATIVE-GATEWAY-STACK.md", ROOT / "skills" / "policygate-ops" / "SKILL.md",
                 ROOT / "frontend" / "src" / "utils" / "networkingGuideData.ts"]:
        if path.is_file() and "policygate-manage upgrade --panel-only" not in path.read_text(encoding="utf-8"):
            errors.append(f"[systemd] {rel(path)}: missing split panel upgrade command")

    # Validate every explicit `docker compose ... -f <file>` command references a real compose file & valid service(s),
    # and ensure no stack panel recreate command omits --env-file.
    subcommands = {"up", "down", "ps", "logs", "stop", "restart", "config", "build", "pull", "start"}
    dc_cmd_re = re.compile(r"docker compose[^\n`\"';|&]+")
    svc_token_re = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
    all_cmd_docs = [
        ROOT / "README.md",
        *sorted((ROOT / "docs").rglob("*.md")),
        *sorted((ROOT / "skills").rglob("*.md")),
        ROOT / "frontend" / "src" / "utils" / "networkingGuideData.ts",
    ]
    for p in all_cmd_docs:
        for m in dc_cmd_re.finditer(p.read_text(encoding="utf-8")):
            cmd = m.group(0).strip()
            try:
                tokens = shlex.split(cmd)
            except ValueError:
                continue
            compose_files: list[str] = []
            has_env_file = False
            subcmd: str | None = None
            subcmd_flags: set[str] = set()
            svc_args: list[str] = []
            i = 2  # skip "docker", "compose"
            while i < len(tokens):
                tok = tokens[i]
                if subcmd is None:
                    if tok in ("-f", "--file") and i + 1 < len(tokens):
                        compose_files.append(tokens[i + 1])
                        i += 2
                        continue
                    if tok == "--env-file" and i + 1 < len(tokens):
                        has_env_file = True
                        i += 2
                        continue
                    if tok.startswith("--env-file="):
                        has_env_file = True
                        i += 1
                        continue
                    if tok in ("--profile", "-p", "--project-name") and i + 1 < len(tokens):
                        i += 2
                        continue
                    if tok.startswith("-"):
                        i += 1
                        continue
                    if tok in subcommands:
                        subcmd = tok
                        i += 1
                        continue
                    break
                else:
                    if tok in ("--tail", "-n", "-t", "--timeout") and i + 1 < len(tokens):
                        i += 2
                        continue
                    if tok.startswith("-") or "=" in tok:
                        subcmd_flags.add(tok)
                        i += 1
                        continue
                    if not svc_token_re.match(tok):
                        break
                    svc_args.append(tok)
                    i += 1

            if not compose_files:
                compose_files = ["docker-compose.yml"]

            base_file: str | None = None
            for cf in compose_files:
                if "override" in Path(cf).name:
                    continue
                cf_path = (ROOT / cf).resolve()
                if not cf_path.is_file():
                    errors.append(
                        f"[compose] {rel(p)}: references nonexistent compose file {cf!r} in `{cmd}`"
                    )
                    continue
                if base_file is None:
                    base_file = cf

            if base_file is None:
                continue
            known_svcs = set(compose_data.get(base_file, {}).keys())
            if known_svcs and subcmd in {"up", "stop", "restart", "logs", "build", "start"}:
                for svc in svc_args:
                    if svc not in known_svcs:
                        errors.append(
                            f"[compose] {rel(p)}: unknown service {svc!r} for {base_file} in `{cmd}` (valid: {sorted(known_svcs)})"
                        )
            if (
                base_file == "docker-compose.stack.yml"
                and subcmd == "up"
                and "--force-recreate" in subcmd_flags
                and "panel" in svc_args
                and not has_env_file
            ):
                errors.append(
                    f"[compose] {rel(p)}: panel recreate command omits --env-file in `{cmd}`"
                )


def main() -> int:
    errors: list[str] = []
    compose_files = sorted(ROOT.glob("docker-compose*.yml"))
    compose_data = {p.name: parse_compose_services(p) for p in compose_files}

    check_links_and_assets(errors)
    check_router_alignment(errors)
    check_env_vars_and_compose_passthrough(compose_data, errors)
    check_compose_shape_and_commands(compose_data, errors)

    if errors:
        print(f"docs_sync_check FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        "docs_sync_check OK: links/SVGs, 6-router 1:1 sync, rendered env passthrough, and 2-container compose shape verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
