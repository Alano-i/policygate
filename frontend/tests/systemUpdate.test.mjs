import test from "node:test";
import assert from "node:assert/strict";
import {
  displayVer,
  formatBackupTime,
  formatShortTime,
  parseMarkdownBlocks,
  resolveUpdateBadge,
} from "../src/utils/systemUpdate.ts";

test("parseMarkdownBlocks preserves original author & PR labels and parses headings, lists, paragraphs, and fences", () => {
  const body = [
    "* feat: ✨ 新增爱快 (iKuai) 局域网设备名称同步支持 by @Alano-i in #18",
    "* fix(ui): make subscription link copy work over plain HTTP by @anlostyle in #9",
    "",
    "### 升级提示",
    "本次升级保持配置兼容。",
    "```bash",
    "policygate-manage status",
    "```",
  ].join("\n");

  const blocks = parseMarkdownBlocks(body);
  assert.deepEqual(blocks, [
    {
      kind: "list",
      items: [
        "feat: ✨ 新增爱快 (iKuai) 局域网设备名称同步支持 by @Alano-i in #18",
        "fix(ui): make subscription link copy work over plain HTTP by @anlostyle in #9",
      ],
    },
    { kind: "heading", text: "升级提示" },
    { kind: "paragraph", text: "本次升级保持配置兼容。" },
    { kind: "paragraph", text: "`policygate-manage status`" },
  ]);
});

test("resolveUpdateBadge distinguishes update available, latest, failed, and unchecked states", () => {
  assert.deepEqual(
    resolveUpdateBadge({ has_update: true, latest_tag: "v2.1.0", check_error: "" }),
    { label: "新版本 v2.1.0", tone: "good" }
  );
  assert.deepEqual(
    resolveUpdateBadge({ has_update: false, latest_tag: "v2.1.0", check_error: "" }),
    { label: "已是最新", tone: "neutral" }
  );
  assert.deepEqual(
    resolveUpdateBadge({ has_update: false, latest_tag: "", check_error: "HTTP 502" }),
    { label: "检查失败", tone: "warning" }
  );
  assert.deepEqual(
    resolveUpdateBadge({ has_update: false, latest_tag: "", check_error: "" }),
    { label: "未检查", tone: "neutral" }
  );
});

test("displayVer and timestamp formatters handle edge values cleanly", () => {
  assert.equal(displayVer("2.1.0"), "v2.1.0");
  assert.equal(displayVer("v2.1.0"), "v2.1.0");
  assert.equal(displayVer("V2.1.0"), "v2.1.0");
  assert.equal(displayVer("  2.1.0-rc1  "), "v2.1.0-rc1");
  assert.equal(displayVer("dev"), "dev");
  assert.equal(displayVer("   "), "");
  assert.equal(displayVer(""), "");
  assert.equal(displayVer(undefined), "");

  const now = new Date(2026, 11, 26, 16, 0, 0);
  const today = new Date(2026, 11, 26, 15, 30, 0).toISOString();
  const yesterday = new Date(2026, 11, 25, 23, 15, 0).toISOString();
  assert.equal(formatShortTime(today, now), "15:30");
  assert.equal(formatShortTime(yesterday, now), "昨天 23:15");
  assert.equal(formatShortTime("", now), "未检查");
  assert.equal(formatBackupTime(today, now), "今天 15:30");
});
