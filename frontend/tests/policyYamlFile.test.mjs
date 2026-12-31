import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  POLICY_YAML_ACCEPT,
  POLICY_YAML_FILENAME,
  POLICY_YAML_IMPORT_TOAST,
  POLICY_YAML_MAX_BYTES,
  bumpYamlDraftToken,
  decodePolicyYamlBytes,
  exportPolicyYamlText,
  loadLatestPolicyYamlImport,
  readPolicyYamlImportFile,
  validatePolicyYamlFileMeta,
  validatePolicyYamlText,
} from "../src/utils/policyYamlFile.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const workbenchPath = path.resolve(__dirname, "../src/pages/RulesWorkbench.tsx");
const backupCardPath = path.resolve(__dirname, "../src/components/BackupRestoreCard.tsx");

function makeMockFile(bytes, name = "policy.yaml") {
  const copy = new Uint8Array(bytes);
  return {
    name,
    size: copy.byteLength,
    async arrayBuffer() {
      return copy.buffer.slice(copy.byteOffset, copy.byteOffset + copy.byteLength);
    },
  };
}

test("validatePolicyYamlFileMeta enforces non-empty and 2 MiB size bounds", () => {
  validatePolicyYamlFileMeta({ name: "policy.yaml", size: 1 });
  validatePolicyYamlFileMeta({ name: "draft.yml", size: POLICY_YAML_MAX_BYTES });

  assert.throws(() => validatePolicyYamlFileMeta({ name: "policy.yaml", size: 0 }), /为空/);
  assert.throws(() => validatePolicyYamlFileMeta({ name: "policy.yaml", size: POLICY_YAML_MAX_BYTES + 1 }), /2 MiB/);
});

test("readPolicyYamlImportFile preserves UTF-8 emoji and comments and strips UTF-8 BOM", async () => {
  const yaml = "\uFEFF# 顶部注释\nversion: 1\nsettings:\n  ruleset_download_detour: '🚀 默认代理'\nfinal: '🇭🇰 香港节点'\n";
  const bytes = new TextEncoder().encode(yaml);
  const text = await readPolicyYamlImportFile(makeMockFile(bytes));
  assert.equal(text.startsWith("\uFEFF"), false);
  assert.ok(text.includes("# 顶部注释"));
  assert.ok(text.includes("'🚀 默认代理'"));
  assert.ok(text.includes("'🇭🇰 香港节点'"));
});

test("decodePolicyYamlBytes and validatePolicyYamlText reject binary, invalid UTF-8, control chars, and whitespace", async () => {
  assert.throws(() => decodePolicyYamlBytes(new Uint8Array(0)), /为空/);
  assert.throws(() => decodePolicyYamlBytes(new Uint8Array(POLICY_YAML_MAX_BYTES + 1).fill(0x61)), /2 MiB/);

  // NUL byte binary payload
  assert.throws(() => decodePolicyYamlBytes(new Uint8Array([0x76, 0x3a, 0x00, 0x31])), /二进制/);

  // Invalid UTF-8 sequence
  assert.throws(() => decodePolicyYamlBytes(new Uint8Array([0xff, 0xfe, 0x80])), /UTF-8/);

  // C0 control character (0x07 BEL), DEL (0x7f), and C1 control range (0x80-0x9f)
  assert.throws(() => validatePolicyYamlText("version: 1\x07\n"), /控制字符/);
  assert.throws(() => validatePolicyYamlText("version: 1\x7f\n"), /控制字符/);
  assert.throws(() => validatePolicyYamlText("version: 1\u0080\n"), /控制字符/);
  assert.throws(() => validatePolicyYamlText("version: 1\u0085\n"), /控制字符/);
  assert.throws(() => validatePolicyYamlText("version: 1\u009f\n"), /控制字符/);

  // Non-C1 printable character immediately above 0x9f (U+00A0 NBSP) remains allowed
  assert.equal(validatePolicyYamlText("version: 1\n# ok\u00a0note\n"), "version: 1\n# ok\u00a0note\n");

  // Whitespace-only content
  assert.throws(() => validatePolicyYamlText("   \r\n\t  "), /为空/);

  // Tabs and CRLF remain valid text
  assert.equal(validatePolicyYamlText("version: 1\r\n# ok\tcomment\r\n"), "version: 1\r\n# ok\tcomment\r\n");

  // Reject binary file through async File adapter as well
  await assert.rejects(() => readPolicyYamlImportFile(makeMockFile(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00]))), /二进制/);
});

test("exportPolicyYamlText creates text/yaml UTF-8 Blob, triggers policy.yaml download, and revokes object URL", () => {
  const createdBlobs = [];
  const revokedUrls = [];
  const clickedLinks = [];
  const scheduled = [];

  class FakeBlob {
    constructor(parts, opts) {
      this.parts = parts;
      this.type = opts?.type;
      createdBlobs.push(this);
    }
  }

  exportPolicyYamlText("version: 1\nfinal: '🚀 默认代理'\n", undefined, {
    BlobCtor: FakeBlob,
    urlApi: {
      createObjectURL: () => "blob:policy-test-1",
      revokeObjectURL: (u) => revokedUrls.push(u),
    },
    documentRef: {
      createElement: (tag) => {
        assert.equal(tag, "a");
        const link = {
          href: "",
          download: "",
          click() {
            clickedLinks.push({ href: this.href, download: this.download });
          },
        };
        return link;
      },
    },
    scheduleRevoke: (fn) => scheduled.push(fn),
  });

  assert.equal(createdBlobs.length, 1);
  assert.equal(createdBlobs[0].type, "text/yaml;charset=utf-8");
  assert.equal(createdBlobs[0].parts[0], "version: 1\nfinal: '🚀 默认代理'\n");
  assert.deepEqual(clickedLinks, [{ href: "blob:policy-test-1", download: POLICY_YAML_FILENAME }]);
  assert.equal(scheduled.length, 1);
  scheduled[0]();
  assert.deepEqual(revokedUrls, ["blob:policy-test-1"]);
});

test("exportPolicyYamlText immediately revokes object URL if click throws", () => {
  const revokedUrls = [];
  assert.throws(() => {
    exportPolicyYamlText("version: 1\n", POLICY_YAML_FILENAME, {
      BlobCtor: class {
        constructor(parts, opts) {
          this.parts = parts;
          this.opts = opts;
        }
      },
      urlApi: {
        createObjectURL: () => "blob:policy-err-1",
        revokeObjectURL: (u) => revokedUrls.push(u),
      },
      documentRef: {
        createElement: () => ({
          href: "",
          download: "",
          click() {
            throw new Error("download blocked");
          },
        }),
      },
    });
  }, /download blocked/);
  assert.deepEqual(revokedUrls, ["blob:policy-err-1"]);
});

test("RulesWorkbench YAML toolbar exposes paired policy.yaml export/import without auto-saving or touching BackupRestoreCard", () => {
  const src = fs.readFileSync(workbenchPath, "utf8");
  const backupSrc = fs.readFileSync(backupCardPath, "utf8");

  assert.equal(POLICY_YAML_ACCEPT, ".yaml,.yml,text/yaml,text/plain");
  assert.equal(POLICY_YAML_IMPORT_TOAST, "已载入 policy.yaml 到编辑区，确认无误后请点击「保存 YAML 草稿」");

  const yamlSectionStart = src.indexOf(') : viewMode === "yaml" ? (');
  assert.ok(yamlSectionStart > 0, "yaml viewMode section missing");
  const yamlSection = src.slice(yamlSectionStart, yamlSectionStart + 2500);

  assert.ok(yamlSection.includes("导出 policy.yaml"), "missing paired Export policy.yaml button");
  assert.ok(yamlSection.includes("导入 policy.yaml"), "missing paired Import policy.yaml button");
  assert.ok(yamlSection.includes("accept={POLICY_YAML_ACCEPT}"), "missing file accept filter");
  assert.ok(yamlSection.includes("flex-wrap"), "toolbar should wrap cleanly on narrow viewports");

  const importFnStart = src.indexOf("const handleImportYamlFile");
  assert.ok(importFnStart > 0, "missing handleImportYamlFile");
  const importFn = src.slice(importFnStart, importFnStart + 650);
  assert.ok(importFn.includes('input.value = ""'), "import handler must reset input.value");
  assert.ok(importFn.includes("loadLatestPolicyYamlImport("), "import handler must guard async races with generation token");
  assert.ok(importFn.includes("setYamlText(nextText)"), "import handler must populate yamlText");
  assert.ok(importFn.includes("POLICY_YAML_IMPORT_TOAST"), "import handler must flash clear preview toast");
  assert.equal(importFn.includes("saveRawYaml"), false, "import handler must never auto-save via PUT /api/policy");
  assert.equal(importFn.includes("savePolicy"), false, "import handler must never auto-save policy");

  // Verify all draft mutation paths bump yamlEditGenRef so stale imports cannot overwrite newer edits.
  assert.ok(src.includes("const yamlEditGenRef = useRef(0)"), "missing yamlEditGenRef declaration");
  assert.ok(
    src.includes("bumpYamlDraftToken(yamlEditGenRef);\n    setYamlText(data.raw_yaml);"),
    "external data.raw_yaml sync must bump yamlEditGenRef"
  );
  assert.ok(yamlSection.includes("bumpYamlDraftToken(yamlEditGenRef)"), "undo/onChange must bump yamlEditGenRef");

  assert.equal(backupSrc.includes("导出 policy.yaml"), false, "BackupRestoreCard must stay untouched");
  assert.equal(backupSrc.includes("导入 policy.yaml"), false, "BackupRestoreCard must stay untouched");
});

function makeDeferredFile(name = "policy.yaml") {
  let resolveBuf;
  let rejectBuf;
  const promise = new Promise((resolve, reject) => {
    resolveBuf = resolve;
    rejectBuf = reject;
  });
  return {
    file: {
      name,
      size: 64,
      arrayBuffer: () => promise,
    },
    resolveText(text) {
      const encoded = new TextEncoder().encode(text);
      resolveBuf(encoded.buffer.slice(encoded.byteOffset, encoded.byteOffset + encoded.byteLength));
    },
    rejectWith(err) {
      rejectBuf(err);
    },
  };
}

test("loadLatestPolicyYamlImport ignores stale consecutive imports and manual-edit races", async () => {
  const tokenRef = { current: 0 };
  const loaded = [];
  const errors = [];
  let mounted = true;

  // 1. Slow first import followed by fast second import: second wins, late first is dropped.
  const first = makeDeferredFile("first.yaml");
  const second = makeDeferredFile("second.yaml");
  const p1 = loadLatestPolicyYamlImport(
    first.file,
    tokenRef,
    () => mounted,
    (t) => loaded.push(t),
    (m) => errors.push(m)
  );
  const p2 = loadLatestPolicyYamlImport(
    second.file,
    tokenRef,
    () => mounted,
    (t) => loaded.push(t),
    (m) => errors.push(m)
  );
  second.resolveText("version: 1\nfinal: second\n");
  assert.equal(await p2, true);
  first.resolveText("version: 1\nfinal: first\n");
  assert.equal(await p1, false);
  assert.deepEqual(loaded, ["version: 1\nfinal: second\n"]);
  assert.deepEqual(errors, []);

  // 2. Manual edit (or undo / data.raw_yaml sync) during pending import cancels stale write & stale error.
  const slowOk = makeDeferredFile("slow-ok.yaml");
  const p3 = loadLatestPolicyYamlImport(
    slowOk.file,
    tokenRef,
    () => mounted,
    (t) => loaded.push(t),
    (m) => errors.push(m)
  );
  bumpYamlDraftToken(tokenRef);
  slowOk.resolveText("version: 1\nfinal: stale-ok\n");
  assert.equal(await p3, false);

  const slowErr = makeDeferredFile("slow-err.yaml");
  const p4 = loadLatestPolicyYamlImport(
    slowErr.file,
    tokenRef,
    () => mounted,
    (t) => loaded.push(t),
    (m) => errors.push(m)
  );
  bumpYamlDraftToken(tokenRef);
  slowErr.rejectWith(new Error("stale read failure"));
  assert.equal(await p4, false);
  assert.deepEqual(loaded, ["version: 1\nfinal: second\n"]);
  assert.deepEqual(errors, []);

  // 3. Unmounted component drops late resolution cleanly.
  const lateAfterUnmount = makeDeferredFile("unmount.yaml");
  const p5 = loadLatestPolicyYamlImport(
    lateAfterUnmount.file,
    tokenRef,
    () => mounted,
    (t) => loaded.push(t),
    (m) => errors.push(m)
  );
  mounted = false;
  lateAfterUnmount.resolveText("version: 1\nfinal: after-unmount\n");
  assert.equal(await p5, false);
  assert.deepEqual(loaded, ["version: 1\nfinal: second\n"]);
  assert.deepEqual(errors, []);
});

test("loadLatestPolicyYamlImport invokes onError when latest import fails without token bump", async () => {
  const tokenRef = { current: 0 };
  const loaded = [];
  const errors = [];

  // 1. Validation error (e.g. C1 control char) with no concurrent token bump triggers onError.
  const badBytes = new TextEncoder().encode("version: 1\u0085\n");
  const ok1 = await loadLatestPolicyYamlImport(
    makeMockFile(badBytes, "bad.yaml"),
    tokenRef,
    () => true,
    (t) => loaded.push(t),
    (m) => errors.push(m)
  );
  assert.equal(ok1, false);
  assert.deepEqual(loaded, []);
  assert.equal(errors.length, 1);
  assert.match(errors[0], /控制字符/);

  // 2. Async file read rejection with no concurrent token bump also triggers onError.
  const failing = makeDeferredFile("io-error.yaml");
  const p = loadLatestPolicyYamlImport(
    failing.file,
    tokenRef,
    () => true,
    (t) => loaded.push(t),
    (m) => errors.push(m)
  );
  failing.rejectWith(new Error("disk read interrupted"));
  assert.equal(await p, false);
  assert.deepEqual(loaded, []);
  assert.deepEqual(errors.slice(1), ["disk read interrupted"]);
});
