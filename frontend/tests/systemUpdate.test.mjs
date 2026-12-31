import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  displayVer,
  formatBackupTime,
  formatKernelRestartHint,
  formatKernelTaskStartToast,
  formatKernelUpgradeConfirm,
  formatShortTime,
  isKernelTask,
  parseMarkdownBlocks,
  resolveKernelSpanBadge,
  resolveKernelUpdateBadge,
  resolveUpdateBadge,
  shouldShowKernelUpdateBadge,
} from "../src/utils/systemUpdate.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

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

test("kernel update helper badges, span classification, and manual confirm copy", () => {
  assert.equal(isKernelTask({ action: "kernel_upgrade" }), true);
  assert.equal(isKernelTask({ action: "kernel_rollback" }), true);
  assert.equal(isKernelTask({ action: "upgrade" }), false);
  assert.equal(isKernelTask(null), false);

  assert.deepEqual(resolveKernelSpanBadge("patch"), { label: "补丁更新", tone: "good" });
  assert.deepEqual(resolveKernelSpanBadge("minor"), { label: "次版本更新", tone: "warning" });
  assert.deepEqual(resolveKernelSpanBadge("major"), { label: "大版本更新", tone: "warning" });
  assert.equal(resolveKernelSpanBadge(""), null);

  assert.deepEqual(
    resolveKernelUpdateBadge({ has_update: true, latest_tag: "v1.14.12", check_error: "", enabled: true }),
    { label: "新版本 v1.14.12", tone: "good" }
  );
  assert.deepEqual(
    resolveKernelUpdateBadge({ has_update: false, latest_tag: "v1.14.12", check_error: "", enabled: true }),
    { label: "已是最新", tone: "neutral" }
  );
  assert.deepEqual(
    resolveKernelUpdateBadge({ has_update: false, latest_tag: "", check_error: "timeout", enabled: true }),
    { label: "检查失败", tone: "warning" }
  );
  assert.deepEqual(
    resolveKernelUpdateBadge({ has_update: true, latest_tag: "v1.14.12", check_error: "", enabled: false }),
    { label: "已禁用", tone: "neutral" }
  );

  const patchConfirm = formatKernelUpgradeConfirm("1.14.9", "v1.14.12", "patch", false);
  assert.match(patchConfirm.summary, /policygate-gateway/);
  assert.match(patchConfirm.summary, /面板保持在线/);
  assert.match(patchConfirm.summary, /自动回滚/);
  assert.equal(patchConfirm.caution, undefined);

  const aioConfirm = formatKernelUpgradeConfirm("1.14.9", "v1.14.12", "patch", true);
  assert.match(aioConfirm.summary, /policygate-aio/);
  assert.match(aioConfirm.summary, /短暂断连/);
  assert.doesNotMatch(aioConfirm.summary, /面板保持在线/);
  assert.doesNotMatch(aioConfirm.summary, /仅重启/);

  assert.match(formatKernelRestartHint(false), /stack 模式/);
  assert.match(formatKernelRestartHint(false), /面板保持在线/);
  assert.match(formatKernelRestartHint(true), /AIO 模式/);
  assert.match(formatKernelRestartHint(true), /短暂断连/);
  assert.doesNotMatch(formatKernelRestartHint(true), /面板保持在线/);

  assert.match(formatKernelTaskStartToast("kernel_upgrade", "1.14.12", false), /仅重启网关，面板保持在线/);
  assert.match(formatKernelTaskStartToast("kernel_upgrade", "1.14.12", true), /AIO 模式将重启一体化服务/);
  assert.doesNotMatch(formatKernelTaskStartToast("kernel_rollback", "1.14.9", true), /面板保持在线/);

  const minorConfirm = formatKernelUpgradeConfirm("1.14.9", "v1.15.0", "minor");
  assert.match(minorConfirm.caution || "", /次版本更新/);
  assert.match(minorConfirm.caution || "", /sing-box check/);

  const majorConfirm = formatKernelUpgradeConfirm("1.14.9", "v2.0.0", "major");
  assert.match(majorConfirm.caution || "", /大版本更新/);
  assert.match(majorConfirm.caution || "", /5 个历史版本/);
});

test("shouldShowKernelUpdateBadge hides green dot badge for Docker, remote, and disabled environments", () => {
  assert.equal(
    shouldShowKernelUpdateBadge({ enabled: true, can_update: true, has_update: true, latest_tag: "v1.15.0" }),
    true
  );
  assert.equal(
    shouldShowKernelUpdateBadge({ enabled: true, can_update: false, has_update: true, latest_tag: "v1.15.0" }),
    false
  );
  assert.equal(
    shouldShowKernelUpdateBadge({ enabled: false, can_update: true, has_update: true, latest_tag: "v1.15.0" }),
    false
  );
  assert.equal(
    shouldShowKernelUpdateBadge({ enabled: true, can_update: true, has_update: false, latest_tag: "v1.15.0" }),
    false
  );
  assert.equal(
    shouldShowKernelUpdateBadge({ enabled: true, can_update: true, has_update: true, latest_tag: "" }),
    false
  );
  assert.equal(shouldShowKernelUpdateBadge(null), false);

  const settingsSrc = fs.readFileSync(
    path.resolve(__dirname, "../src/pages/SystemSettings.tsx"),
    "utf8"
  );
  assert.match(settingsSrc, /shouldShowKernelUpdateBadge\(sysUpdate\?\.kernel\)/);
  assert.doesNotMatch(settingsSrc, /sysUpdate\?\.has_update \|\| sysUpdate\?\.kernel\?\.has_update/);
});

test("SystemUpdateDrawer wires decoupled sing-box kernel update, 5-slot rollback, readonly command, stack/aio distinction, dual-theme contrast, and manual-only copy", () => {
  const drawerSrc = fs.readFileSync(
    path.resolve(__dirname, "../src/components/SystemUpdateDrawer.tsx"),
    "utf8"
  );
  assert.match(drawerSrc, /sing-box 内核/);
  assert.match(drawerSrc, /定期检查，仅手动安装/);
  assert.doesNotMatch(drawerSrc, /仅支持手动检查与触发更新/);
  assert.doesNotMatch(drawerSrc, /--warning-border/);
  assert.match(drawerSrc, /color-mix\(in srgb, var\(--warning\) 42%, transparent\)/);
  assert.match(drawerSrc, /background:\s*"var\(--warning\)"[\s\S]*color:\s*"#1c1400"/);
  assert.doesNotMatch(drawerSrc, /max-h-40/);
  assert.match(drawerSrc, /api\.checkKernelUpdate/);
  assert.match(drawerSrc, /api\.applyKernelUpdate/);
  assert.match(drawerSrc, /api\.rollbackKernelUpdate/);
  assert.match(drawerSrc, /已保留历史版本（最多 \{kernel\.max_slots \|\| 5\} 个）/);
  assert.match(drawerSrc, /kernel\.upgrade_cmd/);
  assert.match(drawerSrc, /kernel\?\.restarts_panel/);
  assert.match(drawerSrc, /formatKernelRestartHint/);
  assert.match(drawerSrc, /formatKernelTaskStartToast/);
  assert.match(drawerSrc, /\{!slot\.active && confirmingThis && \([\s\S]*formatKernelRestartHint\(kernelRestartsPanel\)/);
  assert.match(drawerSrc, /whitespace-pre-wrap break-all[\s\S]*\{kernel\.upgrade_cmd\}/);
  assert.match(drawerSrc, /sing-box 内核始终仅支持手动更新/);
  assert.match(drawerSrc, /onKernelChangedRef\.current\?\.\(\)/);
});
