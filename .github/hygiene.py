"""Scan tracked text without printing potentially sensitive lines."""
import re
import subprocess
from pathlib import Path

terms = re.compile(
    r"机[场]|air[p]ort|翻[墙]|被[墙]|home[l]ab|家庭[实]验室|"
    r"\b(?:BY[O]|s[b])\b", re.I
)
# These files contain service names as actual routing categories.
routing = {
    "examples/policy.example.yaml",
    "frontend/src/pages/RulesWorkbench.tsx",
    "gateway/internal/panel/store/starter.yaml",
    "gateway/pkg/render/rules.go",
    "gateway/pkg/render/testdata/filters.golden",
    "gateway/pkg/render/testdata/filters.json",
    "gateway/pkg/render/testdata/policy.golden",
}
brands = re.compile(
    r"\b(?:Chat[G]PT|Clau[d]e|Co[p]ilot|Co[d]ex|Gemi[n]i)\b", re.I
)
private = re.compile(r"(?<![\d.])(?:10|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}(?!\d)")


def unexpected(address, path):
    a, b, c, d = map(int, address.split("."))
    # Public examples, routing prefixes and isolated test networks.
    if a == 192 and b == 168:
        return not (c == 1 or c == d == 0 or (c == 10 and path.startswith("frontend/tests/")))
    if a == 172 and 16 <= b <= 31:
        return not (b == 28 and c in (0, 10, 90) or
                    b in (16, 19) and c == d == 0 or path == "extras/conn-agent/test_conn_agent.py")
    if a == 10:
        if b == c == 0 or (b == 99 and path == "examples/home-wg.example.json"):
            return False
        # Existing transit examples only.
        return not (b == 20 and c == 0 and d <= 2 and
                    (path.startswith(("docs/", "extras/pbr-return/")) or path == ".env.stack.example"))
    return False


failed = False
for name in subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0"):
    if not name or Path(name).is_symlink() or not Path(name).is_file():
        continue
    data = Path(name).read_bytes()
    if b"\0" in data:
        continue
    for number, line in enumerate(data.decode(errors="replace").splitlines(), 1):
        if terms.search(line) or (name not in routing and brands.search(line)) or any(unexpected(ip, name) for ip in private.findall(line)):
            print(f"{name}:{number}: review wording or private address")
            failed = True
raise SystemExit(failed)
