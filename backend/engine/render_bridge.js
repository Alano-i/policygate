"use strict";

/**
 * Node.js bridge invoking generator.js inside a VM context to render
 * sing-box, Mihomo (Clash), and Surge configurations, including applyHomeWG and toYAML.
 *
 * Protocol: reads JSON from stdin, writes JSON to stdout.
 * Optional top-level options.delayTestUrl applies to the entire invocation.
 * Single mode:
 *   { target, config, proxies, overlay, home_wg?, device? }
 *   -> { ok: true, content: "..." }
 * Batch mode:
 *   { batch: [ { id, target, config, proxies, overlay, home_wg?, device? }, ... ] }
 *   -> { ok: true, results: { [id]: "..." } }
 */

const crypto = require("crypto");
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
    URL: URL,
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
    __pgSha256Hex: function (text) {
      return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
    },
  };
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox, { filename: genPath });
  return sandbox;
}

function renderOne(gen, job, metaCollector, options) {
  const target = String(job.target || "singbox").toLowerCase();
  const config = { ...job.config };
  if (options && options.delayTestUrl) config.delayTestUrl = options.delayTestUrl;
  const proxies = Array.isArray(job.proxies) ? job.proxies : [];
  let overlay = job.overlay && typeof job.overlay === "object" ? job.overlay : {};
  const device = job.device ? String(job.device).toLowerCase() : "";
  const renderMeta = { degradations: [], remote_access_conflicts: [] };

  if (target !== "singbox" && job.home_wg && device) {
    overlay = gen.applyHomeWG(overlay, job.home_wg, device);
  }

  // Strictly pass per-device managed remote access credentials ONLY to device-bound client jobs.
  // Base clash/surge jobs (no device) NEVER receive remote_access material.
  if (target !== "singbox" && device && job.remote_access && typeof job.remote_access === "object") {
    overlay = gen.applyRemoteAccessClient(overlay, job.remote_access, target, renderMeta, proxies);
  }

  let rendered;
  if (target === "clash") {
    rendered = gen.toYAML(gen.generateClash(config, proxies, overlay));
  } else if (target === "surge") {
    rendered = gen.generateSurge(config, proxies, overlay);
  } else {
    const compat = job.compat !== undefined ? job.compat : undefined;
    const raServer = job.remote_access && typeof job.remote_access === "object" ? job.remote_access : null;
    rendered = JSON.stringify(gen.generateSingBox(config, proxies, overlay, compat, renderMeta, raServer), null, 2);
  }

  if (metaCollector) {
    if (Array.isArray(renderMeta.degradations) && renderMeta.degradations.length > 0) {
      for (const item of renderMeta.degradations) {
        metaCollector.degradations.push(item);
      }
    }
    if (Array.isArray(renderMeta.remote_access_conflicts) && renderMeta.remote_access_conflicts.length > 0) {
      if (!Array.isArray(metaCollector.remote_access_conflicts)) {
        metaCollector.remote_access_conflicts = [];
      }
      for (const conflict of renderMeta.remote_access_conflicts) {
        metaCollector.remote_access_conflicts.push(conflict);
      }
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
    const meta = { degradations: [], remote_access_conflicts: [] };
    for (const job of input.batch) {
      results[job.id] = renderOne(gen, job, meta, input.options);
    }
    process.stdout.write(JSON.stringify({ ok: true, results, meta }));
    return;
  }

  const meta = { degradations: [], remote_access_conflicts: [] };
  const content = renderOne(gen, input, meta, input.options);
  process.stdout.write(JSON.stringify({ ok: true, content, meta }));
}

try {
  main();
} catch (err) {
  process.stderr.write(String(err && err.stack ? err.stack : err) + "\n");
  process.exit(1);
}
