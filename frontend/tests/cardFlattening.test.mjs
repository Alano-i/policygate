import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "../src");
const require = createRequire(import.meta.url);
const ts = require("typescript");

function walkTsx(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkTsx(fullPath));
    } else if (fullPath.endsWith(".tsx")) {
      out.push(fullPath);
    }
  }
  return out;
}

function getCardTagInfo(openingElement, sf) {
  const attrs = openingElement.attributes?.properties || [];
  let classText = "";
  let styleText = "";
  for (const attr of attrs) {
    if (!ts.isJsxAttribute(attr)) continue;
    const name = attr.name.getText(sf);
    if (name === "className" && attr.initializer) {
      classText = attr.initializer.getText(sf);
    } else if (name === "style" && attr.initializer) {
      styleText = attr.initializer.getText(sf);
    }
  }
  const tagName = openingElement.tagName.getText(sf);
  const isPP = tagName === "SectionCard" || /\bpp-card\b/.test(classText);
  const hasBorder =
    /border:\s*["'`]1px solid/.test(styleText) ||
    /\bborder\b(?!-0|-t|-b|-l|-r|-x|-y)/.test(classText);
  const hasRounded = /\brounded-(lg|xl|2xl)\b/.test(classText);
  const isBoxed = !isPP && hasBorder && hasRounded && (tagName === "div" || tagName === "section");
  const line = sf.getLineAndCharacterOfPosition(openingElement.getStart(sf)).line + 1;
  return { isPP, isBoxed, line };
}

test("no TSX component nests pp-card/SectionCard inside another card or exceeds 2 boxed layers", () => {
  const nestedCards = [];
  const deepBoxes = [];

  for (const file of walkTsx(SRC_DIR)) {
    const rel = path.relative(SRC_DIR, file);
    const source = fs.readFileSync(file, "utf8");
    const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);

    function visit(node, ppDepth, boxDepth, chain) {
      if (ts.isJsxElement(node)) {
        const info = getCardTagInfo(node.openingElement, sf);
        const nextPP = ppDepth + (info.isPP ? 1 : 0);
        const nextBox = boxDepth + (info.isPP || info.isBoxed ? 1 : 0);
        const nextChain =
          info.isPP || info.isBoxed
            ? [...chain, `${info.isPP ? "PP" : "BOX"}:L${info.line}`]
            : chain;
        if (info.isPP && ppDepth >= 1) {
          nestedCards.push(`${rel}: ${nextChain.join(" -> ")}`);
        }
        if ((info.isPP || info.isBoxed) && nextBox >= 3) {
          deepBoxes.push(`${rel} (d=${nextBox}): ${nextChain.join(" -> ")}`);
        }
        for (const child of node.children) {
          visit(child, nextPP, nextBox, nextChain);
        }
        return;
      }
      ts.forEachChild(node, (child) => visit(child, ppDepth, boxDepth, chain));
    }

    visit(sf, 0, 0, []);
  }

  assert.deepEqual(nestedCards, [], `Found nested pp-card/SectionCard:\n${nestedCards.join("\n")}`);
  assert.deepEqual(deepBoxes, [], `Found >=3-layer nested bordered boxes:\n${deepBoxes.join("\n")}`);
});

test("all main business pages adopt flat UI primitives and cover all six primitive families", () => {
  const requiredPagePrimitives = {
    "pages/SystemSettings.tsx": [
      "SectionCard",
      "SubSection",
      "OptionCardGrid",
      "SegmentedControl",
      "StatusBanner",
      "SecretInput",
    ],
    "pages/Overview.tsx": ["StatusBanner"],
    "pages/RulesWorkbench.tsx": ["SubSection", "StatusBanner"],
    "pages/ScenesRegions.tsx": ["StatusBanner"],
    "pages/NodesManager.tsx": ["EmptyState"],
    "pages/DevicesCenter.tsx": ["EmptyState", "StatusBanner"],
    "pages/Connections.tsx": ["EmptyState", "SegmentedControl"],
    "pages/DnsManager.tsx": ["StatusBanner", "SubSection"],
    "pages/TrafficDashboard.tsx": ["SectionCard"],
    "pages/PublishHistory.tsx": ["SubSection"],
  };

  const observed = new Set();
  for (const [rel, expectedSymbols] of Object.entries(requiredPagePrimitives)) {
    const fullPath = path.join(SRC_DIR, rel);
    const src = fs.readFileSync(fullPath, "utf8");
    const sf = ts.createSourceFile(fullPath, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);

    const imported = new Set();
    const usedJsxTags = new Set();

    function collect(node) {
      if (
        ts.isImportDeclaration(node) &&
        ts.isStringLiteral(node.moduleSpecifier) &&
        node.moduleSpecifier.text === "../components/ui" &&
        node.importClause?.namedBindings &&
        ts.isNamedImports(node.importClause.namedBindings)
      ) {
        for (const el of node.importClause.namedBindings.elements) {
          imported.add(el.name.getText(sf));
        }
      } else if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
        usedJsxTags.add(node.tagName.getText(sf));
      }
      ts.forEachChild(node, collect);
    }
    collect(sf);

    assert.ok(imported.size > 0, `${rel} must import primitives from ../components/ui`);
    for (const sym of expectedSymbols) {
      assert.ok(imported.has(sym), `${rel} must import ${sym} from ../components/ui`);
      assert.ok(usedJsxTags.has(sym), `${rel} must render <${sym}> in JSX`);
      observed.add(sym);
    }
  }

  for (const primitive of [
    "SectionCard",
    "SubSection",
    "SegmentedControl",
    "OptionCardGrid",
    "StatusBanner",
    "EmptyState",
    "SecretInput",
  ]) {
    assert.ok(observed.has(primitive), `Primitive ${primitive} must be actively adopted`);
  }
});

test("SecretInput supports controlled visibility and every SystemSettings usage binds controlled reset", () => {
  const secretSrc = fs.readFileSync(path.join(SRC_DIR, "components/ui/SecretInput.tsx"), "utf8");
  assert.match(secretSrc, /visible\?: boolean/);
  assert.match(secretSrc, /onVisibleChange\?: \(visible: boolean\) => void/);
  assert.match(secretSrc, /const isControlled = visible !== undefined;/);
  assert.match(secretSrc, /const revealed = isControlled \? visible : internalRevealed;/);
  assert.match(secretSrc, /onVisibleChange\?\.\(next\);/);

  const settingsPath = path.join(SRC_DIR, "pages/SystemSettings.tsx");
  const settingsSrc = fs.readFileSync(settingsPath, "utf8");
  const sf = ts.createSourceFile(settingsPath, settingsSrc, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);

  const secretInputNodes = [];
  function visit(node) {
    if (
      (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) &&
      node.tagName.getText(sf) === "SecretInput"
    ) {
      const propNames = new Set(
        node.attributes.properties
          .filter((attr) => ts.isJsxAttribute(attr))
          .map((attr) => attr.name.getText(sf))
      );
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
      secretInputNodes.push({ line, propNames });
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);

  assert.equal(secretInputNodes.length, 5, "Expected 5 SecretInput usages in SystemSettings.tsx");
  for (const node of secretInputNodes) {
    assert.ok(node.propNames.has("visible"), `SecretInput at L${node.line} must bind controlled visible prop`);
    assert.ok(
      node.propNames.has("onVisibleChange"),
      `SecretInput at L${node.line} must bind controlled onVisibleChange prop`
    );
  }

  for (const resetCall of [
    "setShowAghPassword(false)",
    "setShowUnifiApiKey(false)",
    "setShowIkuaiToken(false)",
    "setShowIkuaiPassword(false)",
  ]) {
    assert.ok(settingsSrc.includes(resetCall), `SystemSettings.tsx must reset visibility via ${resetCall}`);
  }
});

test("SectionCard and SubSection expose backward-compatible optional layout props", () => {
  const src = fs.readFileSync(path.join(SRC_DIR, "components/ui/SectionCard.tsx"), "utf8");
  assert.match(src, /headerClassName\?: string/);
  assert.match(src, /style\?: React\.CSSProperties/);
  assert.match(src, /id\?: string/);
  assert.match(src, /<section\s+id=\{id\}/);
  assert.match(src, /<header[\s\S]*?className="flex items-center gap-2 flex-wrap min-w-0 max-w-full">\{actions\}<\/div>/);

  const publishSrc = fs.readFileSync(path.join(SRC_DIR, "pages/PublishHistory.tsx"), "utf8");
  assert.match(publishSrc, /flex items-center justify-between gap-2 flex-wrap text-xs !py-2 !px-3 !space-y-0/);

  const devicesSrc = fs.readFileSync(path.join(SRC_DIR, "pages/DevicesCenter.tsx"), "utf8");
  assert.match(devicesSrc, /<StatusBanner tone="warning" compact role="status">/);
});
