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
