"use strict";

/**
 * Node.js bridge invoking generator.js inside a VM context to render
 * sing-box, Mihomo (Clash), and Surge configurations, including applyHomeWG and toYAML.
 *
 * Protocol: reads JSON from stdin, writes JSON to stdout.
 * Single mode:
 *   { target, config, proxies, overlay, home_wg?, device? }
 *   -> { ok: true, content: "..." }
 * Batch mode:
 *   { batch: [ { id, target, config, proxies, overlay, home_wg?, device? }, ... ] }
 *   -> { ok: true, results: { [id]: "..." } }
 */

const fs = require("fs");
const path = require("path");
const vm = require("vm");

function loadGenerator() {
  const genPath = path.join(__dirname, "generator.js");
  const code = fs.readFileSync(genPath, "utf8");
  const sandbox = {
    console: console,
    module: { exports: {} },
    exports: {},
    JSON: JSON,
    Object: Object,
    Array: Array,
    RegExp: RegExp,
    String: String,
    Number: Number,
    Boolean: Boolean,
    Math: Math,
    Date: Date,
    Error: Error,
    TypeError: TypeError,
    RangeError: RangeError,
  };
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox, { filename: genPath });
  return sandbox;
}

function renderOne(gen, job, metaCollector) {
  const target = String(job.target || "singbox").toLowerCase();
  const config = job.config || {};
  const proxies = Array.isArray(job.proxies) ? job.proxies : [];
  let overlay = job.overlay && typeof job.overlay === "object" ? job.overlay : {};
  const device = job.device ? String(job.device).toLowerCase() : "";

  if (target !== "singbox" && job.home_wg && device) {
    overlay = gen.applyHomeWG(overlay, job.home_wg, device);
  }

  if (target === "clash") {
    return gen.toYAML(gen.generateClash(config, proxies, overlay));
  }
  if (target === "surge") {
    return gen.generateSurge(config, proxies, overlay);
  }
  const compat = job.compat !== undefined ? job.compat : undefined;
  const renderMeta = { degradations: [] };
  const rendered = JSON.stringify(gen.generateSingBox(config, proxies, overlay, compat, renderMeta), null, 2);
  if (metaCollector && Array.isArray(renderMeta.degradations) && renderMeta.degradations.length > 0) {
    for (const item of renderMeta.degradations) {
      metaCollector.degradations.push(item);
    }
  }
  return rendered;
}

function main() {
  const raw = fs.readFileSync(0, "utf8");
  const input = JSON.parse(raw);
  const gen = loadGenerator();

  if (Array.isArray(input.batch)) {
    const results = {};
    const meta = { degradations: [] };
    for (const job of input.batch) {
      results[job.id] = renderOne(gen, job, meta);
    }
    process.stdout.write(JSON.stringify({ ok: true, results, meta }));
    return;
  }

  const meta = { degradations: [] };
  const content = renderOne(gen, input, meta);
  process.stdout.write(JSON.stringify({ ok: true, content, meta }));
}

try {
  main();
} catch (err) {
  process.stderr.write(String(err && err.stack ? err.stack : err) + "\n");
  process.exit(1);
}
