"use strict";

function yamlEscapeString(value) {
  var str = String(value);
  return "'" + str.replace(/'/g, "''") + "'";
}

function yamlIsPrimitive(value) {
  return (
    value === null ||
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  );
}

function yamlScalar(value) {
  if (value === null) return "null";
  if (typeof value === "number" || typeof value === "boolean")
    return String(value);
  return yamlEscapeString(value);
}

function toYAML(value, indent) {
  if (typeof indent !== "number") indent = 0;
  var pad = "";
  for (var p = 0; p < indent; p++) pad += "  ";

  if (yamlIsPrimitive(value)) {
    return pad + yamlScalar(value);
  }

  if (Array.isArray(value)) {
    if (value.length === 0) return pad + "[]";
    return value
      .map(function (item) {
        if (yamlIsPrimitive(item)) {
          return pad + "- " + yamlScalar(item);
        }
        if (Array.isArray(item)) {
          return pad + "-\n" + toYAML(item, indent + 1);
        }
        var keys = Object.keys(item);
        if (keys.length === 0) return pad + "- {}";
        var firstKey = keys[0];
        var firstVal = item[firstKey];
        var lines = [];
        if (yamlIsPrimitive(firstVal)) {
          lines.push(pad + "- " + firstKey + ": " + yamlScalar(firstVal));
        } else {
          lines.push(pad + "- " + firstKey + ":");
          lines.push(toYAML(firstVal, indent + 2));
        }
        for (var i = 1; i < keys.length; i++) {
          var childPad = "";
          for (var c = 0; c < indent + 1; c++) childPad += "  ";
          var key = keys[i];
          var val = item[key];
          if (yamlIsPrimitive(val)) {
            lines.push(childPad + key + ": " + yamlScalar(val));
          } else {
            lines.push(childPad + key + ":");
            lines.push(toYAML(val, indent + 2));
          }
        }
        return lines.join("\n");
      })
      .join("\n");
  }

  var objKeys = Object.keys(value);
  if (objKeys.length === 0) return pad + "{}";
  return objKeys
    .map(function (key) {
      var val = value[key];
      if (yamlIsPrimitive(val)) {
        return pad + key + ": " + yamlScalar(val);
      }
      return pad + key + ":\n" + toYAML(val, indent + 1);
    })
    .join("\n");
}

function deepMerge(target, source) {
  if (!source || typeof source !== "object" || Array.isArray(source)) {
    return target;
  }
  var output =
    target && typeof target === "object" && !Array.isArray(target)
      ? target
      : {};
  Object.keys(source).forEach(function (key) {
    var sourceValue = source[key];
    if (Array.isArray(sourceValue)) {
      output[key] = sourceValue.slice();
      return;
    }
    if (sourceValue && typeof sourceValue === "object") {
      output[key] = deepMerge(output[key], sourceValue);
      return;
    }
    output[key] = sourceValue;
  });
  return output;
}

function parseDurationSeconds(raw, fallbackSeconds) {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return Math.max(1, Math.floor(raw));
  }
  if (typeof raw !== "string") {
    return fallbackSeconds;
  }
  var trimmed = raw.trim();
  var matched = trimmed.match(/^(\d+)([smhd])$/i);
  if (!matched) {
    var n = Number(trimmed);
    return Number.isFinite(n) ? Math.max(1, Math.floor(n)) : fallbackSeconds;
  }
  var value = Number(matched[1]);
  var unit = matched[2].toLowerCase();
  if (unit === "s") return value;
  if (unit === "m") return value * 60;
  if (unit === "h") return value * 3600;
  if (unit === "d") return value * 86400;
  return fallbackSeconds;
}

// Compile a region filter/prefer regex supporting leading PCRE inline flags like (?i).
function compileFilterRegExp(pattern, fallback) {
  var raw = typeof pattern === "string" ? pattern : "";
  if (!raw) {
    return fallback !== undefined ? fallback : /.*/;
  }
  var flags = "";
  var body = raw;
  var m = body.match(/^\(\?([ims]+)\)/);
  if (m) {
    var inline = m[1];
    if (inline.indexOf("i") !== -1) flags += "i";
    if (inline.indexOf("m") !== -1) flags += "m";
    if (inline.indexOf("s") !== -1) flags += "s";
    body = body.slice(m[0].length);
  }
  try {
    return new RegExp(body, flags);
  } catch (_err) {
    return fallback !== undefined ? fallback : /.*/;
  }
}

// Region node ordering: nodes matching region.prefer (regex) go first, original order otherwise kept.
function orderByPrefer(names, region) {
  if (!region || !region.prefer) return names;
  var re = compileFilterRegExp(region.prefer, null);
  if (!re) return names;
  var head = names.filter(function (n) { return re.test(n); });
  var tail = names.filter(function (n) { return !re.test(n); });
  return head.concat(tail);
}

function regionProbeSeconds(region) {
  return parseDurationSeconds(region.interval || "60s", 60);
}

function shouldPrefixGHProxy(url) {
  return (
    typeof url === "string" &&
    (url.indexOf("https://raw.githubusercontent.com/") === 0 ||
      url.indexOf("https://github.com/") === 0)
  );
}

function withGHProxy(url, ghProxy) {
  if (!url || !ghProxy || !shouldPrefixGHProxy(url)) {
    return url;
  }
  if (url.indexOf(ghProxy) === 0) {
    return url;
  }
  return ghProxy + url;
}

function getRuleTag(rule) {
  if (rule.tag) return rule.tag;
  if (rule.category) return rule.type + "-" + rule.category;
  return "unknown";
}

var SURGE_CATEGORY_MAP = {
  "youtube": "YouTube",
  "google": "Google",
  "google-gemini": null,
  "github": "GitHub",
  "onedrive": "OneDrive",
  "microsoft": "Microsoft",
  "apple": "Apple",
  "telegram": "Telegram",
  "tiktok": "TikTok",
  "netflix": "Netflix",
  "paypal": "PayPal",
  "steam": "Steam",
  "steam@cn": "SteamCN",
  "cn": "China",
  "geolocation-!cn": "Proxy",
  "category-ai-!cn": null,
};

var SURGE_AI_CATEGORIES = ["OpenAI", "Claude", "Gemini", "Copilot"];

function resolveSurgeURL(category) {
  var name = SURGE_CATEGORY_MAP[category];
  if (name === undefined) return "";
  if (name === null) return "";
  return (
    "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/" +
    name + "/" + name + ".list"
  );
}

function resolveRulesetURL(rule, platform, ghProxy) {
  var tag = getRuleTag(rule);
  if (!rule || !rule.type) {
    return { tag: tag, kind: "invalid" };
  }

  if (rule.type === "inline") {
    return {
      tag: tag,
      kind: "inline",
      payload: {
        domain_suffix: Array.isArray(rule.domain_suffix)
          ? rule.domain_suffix.slice()
          : [],
        domain: Array.isArray(rule.domain) ? rule.domain.slice() : [],
        domain_keyword: Array.isArray(rule.domain_keyword)
          ? rule.domain_keyword.slice()
          : [],
      },
    };
  }

  if (rule.type === "custom") {
    var rawURL = "";
    if (rule.urls && typeof rule.urls === "object") {
      if (platform === "singbox") rawURL = rule.urls.singbox || "";
      else if (platform === "surge") rawURL = rule.urls.surge || rule.urls.clash || "";
      else rawURL = rule.urls.clash || "";
    }
    return {
      tag: tag,
      kind: rawURL ? "remote" : "invalid",
      url: withGHProxy(rawURL, ghProxy),
      sourceType: "custom",
    };
  }

  var base;
  var extension;
  if (platform === "singbox") {
    if (rule.type === "geosite") {
      base = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/";
      extension = ".srs";
    } else if (rule.type === "geoip") {
      base = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/";
      extension = ".srs";
    } else if (rule.type === "geoip-lite") {
      base = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geoip/";
      extension = ".srs";
    }
  } else if (platform === "clash") {
    if (rule.type === "geosite") {
      base = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/";
      extension = ".yaml";
    } else if (rule.type === "geoip") {
      base = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/";
      extension = ".yaml";
    } else if (rule.type === "geoip-lite") {
      base = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo-lite/geoip/";
      extension = ".yaml";
    }
  } else if (platform === "surge") {
    // policy.yaml may pin a Surge source: { list: Name | [Names] } (blackmatrix7) or inline domains
    if (rule.surge && typeof rule.surge === "object") {
      if (rule.surge.list) {
        var names = Array.isArray(rule.surge.list) ? rule.surge.list : [rule.surge.list];
        return {
          tag: tag,
          kind: "surge-multi",
          urls: names.map(function (name) {
            return withGHProxy(
              "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/" +
                name + "/" + name + ".list",
              ghProxy
            );
          }),
        };
      }
      return {
        tag: tag,
        kind: "inline",
        payload: {
          domain_suffix: rule.surge.domain_suffix || [],
          domain: rule.surge.domain || [],
          domain_keyword: rule.surge.domain_keyword || [],
        },
      };
    }
    if (rule.type === "geosite" || rule.type === "geoip" || rule.type === "geoip-lite") {
      if (rule.category === "category-ai-!cn") {
        return {
          tag: tag,
          kind: "surge-multi",
          urls: SURGE_AI_CATEGORIES.map(function (name) {
            return withGHProxy(
              "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/" +
                name + "/" + name + ".list",
              ghProxy
            );
          }),
        };
      }
      var surgeURL = resolveSurgeURL(rule.category);
      if (surgeURL) {
        return {
          tag: tag,
          kind: "remote",
          url: withGHProxy(surgeURL, ghProxy),
          sourceType: rule.type,
        };
      }
      return { tag: tag, kind: "invalid" };
    }
  }

  if (base && extension && rule.category) {
    return {
      tag: tag,
      kind: "remote",
      url: withGHProxy(base + rule.category + extension, ghProxy),
      sourceType: rule.type,
    };
  }

  return { tag: tag, kind: "invalid" };
}

function buildInlineRules(ruleset, outbound) {
  var out = [];
  if (!ruleset || !ruleset.payload) {
    return out;
  }
  var payload = ruleset.payload;

  (payload.domain_suffix || []).forEach(function (item) {
    out.push("DOMAIN-SUFFIX," + item + "," + outbound);
  });
  (payload.domain || []).forEach(function (item) {
    out.push("DOMAIN," + item + "," + outbound);
  });
  (payload.domain_keyword || []).forEach(function (item) {
    out.push("DOMAIN-KEYWORD," + item + "," + outbound);
  });

  return out;
}

var DETOUR_BUILTIN_OMIT = {
  "direct": true,
  "🎯 全球直连": true,
  "reject": true,
  "reject-drop": true,
  "reject-tinygif": true,
  "reject-no-drop": true,
  "block": true,
};

function normalizeDetour(raw) {
  if (typeof raw !== "string") {
    return "";
  }
  var val = raw.trim();
  if (!val) {
    return "";
  }
  for (var i = 0; i < val.length; i++) {
    var code = val.charCodeAt(i);
    var ch = val.charAt(i);
    if (code < 32 || ch === "," || ch === "=" || ch === "\r" || ch === "\n") {
      return "";
    }
  }
  if (DETOUR_BUILTIN_OMIT[val.toLowerCase()]) {
    return "";
  }
  return val;
}

function parseSurgeProxyLineMeta(line) {
  if (typeof line !== "string") return null;
  var trimmed = line.trim();
  if (!trimmed || trimmed.charAt(0) === "#" || trimmed.charAt(0) === ";") {
    return null;
  }
  var eqIdx = trimmed.indexOf("=");
  if (eqIdx <= 0) return null;
  var name = trimmed.slice(0, eqIdx).trim();
  if (!name) return null;
  var rhs = trimmed.slice(eqIdx + 1);
  var parts = rhs.split(",");
  var rawDetour = "";
  for (var i = 0; i < parts.length; i++) {
    var part = parts[i].trim();
    var pEq = part.indexOf("=");
    if (pEq > 0 && part.slice(0, pEq).trim().toLowerCase() === "underlying-proxy") {
      rawDetour = part.slice(pEq + 1).trim();
      break;
    }
  }
  return {
    name: name,
    detour: normalizeDetour(rawDetour),
    hasRawDetour: rawDetour !== "",
  };
}

function canOpenSurgeQuote(current) {
  var trimmed = current.trim();
  if (!trimmed) return true;
  var eqIdx = trimmed.indexOf("=");
  return eqIdx > 0 && trimmed.slice(eqIdx + 1).trim() === "";
}

function splitSurgeCommaTokens(str) {
  var tokens = [];
  var current = "";
  var quote = null;
  var escaped = false;
  for (var i = 0; i < str.length; i++) {
    var ch = str.charAt(i);
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote) {
      current += ch;
      escaped = true;
      continue;
    }
    if (quote) {
      current += ch;
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if ((ch === '"' || ch === "'") && canOpenSurgeQuote(current)) {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === ",") {
      var trimmed = current.trim();
      if (trimmed) {
        tokens.push(trimmed);
      }
      current = "";
      continue;
    }
    current += ch;
  }
  var last = current.trim();
  if (last) {
    tokens.push(last);
  }
  return tokens;
}

function findUnquotedChar(str, target) {
  var quote = null;
  var escaped = false;
  for (var i = 0; i < str.length; i++) {
    var ch = str.charAt(i);
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote) {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === target) {
      return i;
    }
  }
  return -1;
}

function hasSurgeDynamicSelectorOption(options) {
  for (var i = 0; i < options.length; i++) {
    var opt = options[i];
    var eqIdx = findUnquotedChar(opt, "=");
    if (eqIdx <= 0) continue;
    var key = opt.slice(0, eqIdx).trim().toLowerCase();
    var val = opt.slice(eqIdx + 1).trim();
    if (
      val.length >= 2 &&
      ((val.charAt(0) === '"' && val.charAt(val.length - 1) === '"') ||
        (val.charAt(0) === "'" && val.charAt(val.length - 1) === "'"))
    ) {
      val = val.slice(1, -1).trim();
    }
    if (
      key === "policy-path" ||
      key === "policy-regex-filter" ||
      key === "include-other-group"
    ) {
      if (val) return true;
    } else if (key === "include-all-proxies") {
      var lv = val.toLowerCase();
      if (lv === "1" || lv === "true") return true;
    }
  }
  return false;
}

function parseSurgeGroupLineMeta(line) {
  if (typeof line !== "string") return null;
  var trimmed = line.trim();
  if (!trimmed || trimmed.charAt(0) === "#" || trimmed.charAt(0) === ";") {
    return null;
  }
  var eqIdx = trimmed.indexOf("=");
  if (eqIdx <= 0) return null;
  var name = trimmed.slice(0, eqIdx).trim();
  if (!name) return null;
  var parts = splitSurgeCommaTokens(trimmed.slice(eqIdx + 1));
  if (parts.length === 0) return null;
  var groupType = parts[0];
  var gType = groupType.toLowerCase();
  var isSubnet = gType === "subnet";
  var members = [];
  var options = [];
  parts.slice(1).forEach(function (token) {
    var optEq = findUnquotedChar(token, "=");
    if (optEq > 0 && token.slice(0, optEq).trim()) {
      options.push(token);
    } else {
      members.push(token);
    }
  });
  return {
    id: name,
    groupType: groupType,
    isSubnet: isSubnet,
    hasDynamicSelector: !isSubnet && hasSurgeDynamicSelectorOption(options),
    children: members,
    options: options,
  };
}

// Iterative Kosaraju traversal keeps long subscription detour chains off the call stack.
function dependencyComponents(edges) {
  var reverse = Object.create(null), seen = new Set(), order = [];
  Object.keys(edges).forEach(function (name) {
    edges[name].forEach(function (child) {
      (reverse[child] || (reverse[child] = [])).push(name);
    });
  });
  Object.keys(edges).forEach(function (root) {
    var stack = [[root, false]];
    while (stack.length) {
      var frame = stack.pop(), name = frame[0];
      if (frame[1]) { order.push(name); continue; }
      if (seen.has(name)) continue;
      seen.add(name);
      stack.push([name, true]);
      (edges[name] || []).forEach(function (child) { stack.push([child, false]); });
    }
  });
  var component = Object.create(null);
  order.reverse().forEach(function (root) {
    var stack = [root];
    while (stack.length) {
      var name = stack.pop();
      if (component[name] !== undefined) continue;
      component[name] = root;
      (reverse[name] || []).forEach(function (parent) { stack.push(parent); });
    }
  });
  return component;
}

function prunePolicyGroups(candidateGroups, baseKnown) {
  function cloneGroupEntry(g, children) {
    return {
      id: g.id,
      kind: g.kind,
      isSubnet: !!g.isSubnet,
      hasDynamicSelector: !!g.hasDynamicSelector,
      groupType: g.groupType,
      options: Array.isArray(g.options) ? g.options.slice() : undefined,
      children: children,
      raw: g.raw,
    };
  }

  var current = [];
  (Array.isArray(candidateGroups) ? candidateGroups : []).forEach(function (g) {
    if (!g || !g.id) return;
    if (g.isSubnet) {
      current.push(cloneGroupEntry(g, []));
      return;
    }
    var children = Array.isArray(g.children) ? g.children.slice() : [];
    if (children.length > 0 || g.hasDynamicSelector) {
      current.push(cloneGroupEntry(g, children));
    }
  });

  // Discard intra-component group edges, including cycles with usable exits.
  var edges = Object.create(null);
  // This generated helper points back to the default service on all clients.
  edges["🍃 延迟辅助"] = ["🚀 默认代理"];
  current.forEach(function (g) { edges[g.id] = g.children; });
  var component = dependencyComponents(edges);
  current.forEach(function (g) {
    g.children = g.children.filter(function (child) {
      return component[g.id] !== component[child];
    });
  });

  // 1. Fixed-point membership pruning: keep only children present in baseKnown or surviving groups
  while (true) {
    var trialKnown = deepMerge({}, baseKnown);
    current.forEach(function (g) {
      trialKnown[g.id] = true;
    });
    var changed = false;
    var next = [];
    current.forEach(function (g) {
      if (g.isSubnet) {
        next.push(g);
        return;
      }
      var kept = g.children.filter(function (c) {
        return (
          c !== g.id &&
          Object.prototype.hasOwnProperty.call(trialKnown, c) &&
          !!trialKnown[c]
        );
      });
      if (kept.length !== g.children.length) {
        changed = true;
      }
      if (kept.length > 0 || g.hasDynamicSelector) {
        next.push(cloneGroupEntry(g, kept));
      } else {
        changed = true;
      }
    });
    current = next;
    if (!changed) {
      break;
    }
  }

  // 2. Grounding check: drop pure group-only cycles that cannot reach any baseKnown target, subnet, or dynamic-selector group
  var reachable = deepMerge({}, baseKnown);
  current.forEach(function (g) {
    if (g.isSubnet || g.hasDynamicSelector) {
      reachable[g.id] = true;
    }
  });
  var gChanged = true;
  while (gChanged) {
    gChanged = false;
    current.forEach(function (g) {
      if (Object.prototype.hasOwnProperty.call(reachable, g.id) && reachable[g.id]) return;
      for (var i = 0; i < g.children.length; i++) {
        var child = g.children[i];
        if (Object.prototype.hasOwnProperty.call(reachable, child) && reachable[child]) {
          reachable[g.id] = true;
          gChanged = true;
          break;
        }
      }
    });
  }

  var ungroundedDropped = current.some(function (g) {
    return !(Object.prototype.hasOwnProperty.call(reachable, g.id) && reachable[g.id]);
  });
  if (ungroundedDropped) {
    current = current.filter(function (g) {
      return Object.prototype.hasOwnProperty.call(reachable, g.id) && !!reachable[g.id];
    });
    var finalKnown = deepMerge({}, baseKnown);
    current.forEach(function (g) {
      finalKnown[g.id] = true;
    });
    current = current
      .map(function (g) {
        if (g.isSubnet) return g;
        return cloneGroupEntry(
          g,
          g.children.filter(function (c) {
            return (
              c !== g.id &&
              Object.prototype.hasOwnProperty.call(finalKnown, c) &&
              !!finalKnown[c]
            );
          }),
        );
      })
      .filter(function (g) {
        return g.isSubnet || g.hasDynamicSelector || g.children.length > 0;
      });
  }

  return current;
}

function buildClientPolicyGraph(target, config, activeNodes, overlay) {
  var cfg = config && typeof config === "object" ? config : {};
  var ov = overlay && typeof overlay === "object" ? overlay : {};
  var regions = Array.isArray(cfg.regions) ? cfg.regions : [];
  var serviceGroups = Array.isArray(cfg.groups) ? cfg.groups : [];
  var normalRegions = regions.filter(function (r) {
    return r && r.id !== "🐸 手动选择" && r.id !== "♻️ 自动选择";
  });

  var activeProxyNames = activeNodes.map(function (n) {
    return n.tag;
  });

  var validTargets = {};
  var grounded = {
    DIRECT: true,
    REJECT: true,
    "REJECT-DROP": true,
    "REJECT-TINYGIF": true,
    "REJECT-NO-DROP": true,
    "🎯 全球直连": true,
    COMPATIBLE: true,
  };
  var groupMembers = {};
  var overlayNodeDetours = [];

  activeNodes.forEach(function (n) {
    if (!n || !n.tag) return;
    validTargets[n.tag] = true;
    if (!n.detour) {
      grounded[n.tag] = true;
    }
  });

  normalRegions.forEach(function (region) {
    var regex = compileFilterRegExp(region.filter || ".*", /.*/);
    var matched = activeNodes.filter(function (node) {
      return node.detour !== region.id && regex.test(node.tag);
    }).map(function (node) { return node.tag; });
    if (matched.length === 0) {
      return;
    }
    validTargets[region.id] = true;
    groupMembers[region.id] = matched;
  });

  if (activeProxyNames.length > 0) {
    validTargets["🐸 手动选择"] = true;
    groupMembers["🐸 手动选择"] = activeProxyNames.slice();
    validTargets["♻️ 自动选择"] = true;
    groupMembers["♻️ 自动选择"] = activeProxyNames.slice();
    validTargets["GLOBAL"] = true;
    groupMembers["GLOBAL"] = activeProxyNames.slice();
  }

  var candidateGroups = [];
  serviceGroups.forEach(function (group) {
    if (!group || !group.id) return;
    candidateGroups.push({
      id: group.id,
      kind: "service",
      isSubnet: false,
      children: Array.isArray(group.children) ? group.children.slice() : [],
      raw: group,
    });
  });

  if (target === "clash") {
    var clashOvNodes =
      ov.nodes && Array.isArray(ov.nodes.clash) ? ov.nodes.clash : [];
    clashOvNodes.forEach(function (node) {
      if (!node || !node.name) return;
      validTargets[node.name] = true;
      var rawD =
        node["dialer-proxy"] !== undefined
          ? node["dialer-proxy"]
          : node["dialer_proxy"];
      var d = normalizeDetour(rawD);
      if (d) {
        overlayNodeDetours.push({ name: node.name, detour: d });
      } else {
        grounded[node.name] = true;
      }
    });

    var clashOvGroups = Array.isArray(ov.groups) ? ov.groups : [];
    clashOvGroups.forEach(function (group) {
      if (!group || !group.id) return;
      candidateGroups.push({
        id: group.id,
        kind: "overlay",
        isSubnet: false,
        children: Array.isArray(group.children) ? group.children.slice() : [],
        raw: group,
      });
    });
  } else if (target === "surge") {
    var surgeExtra = ov.surge && typeof ov.surge === "object" ? ov.surge : {};
    var surgeNodes =
      ov.nodes && Array.isArray(ov.nodes.surge) ? ov.nodes.surge : [];
    var extraProxyLines = Array.isArray(surgeExtra.extra_proxies)
      ? surgeExtra.extra_proxies
      : [];
    extraProxyLines
      .concat(
        surgeNodes.map(function (n) {
          return n && n.line ? n.line : "";
        }),
      )
      .forEach(function (line) {
        var meta = parseSurgeProxyLineMeta(line);
        if (!meta || meta.name === "COMPATIBLE") return;
        if (DETOUR_BUILTIN_OMIT[meta.name.toLowerCase()]) return;
        validTargets[meta.name] = true;
        if (meta.detour) {
          overlayNodeDetours.push({ name: meta.name, detour: meta.detour });
        } else {
          grounded[meta.name] = true;
        }
      });

    var surgeOvGroups = Array.isArray(ov.groups) ? ov.groups : [];
    var surgeGroupOverrides =
      ov.group_overrides &&
      ov.group_overrides.surge &&
      typeof ov.group_overrides.surge === "object"
        ? ov.group_overrides.surge
        : {};
    surgeOvGroups.forEach(function (group) {
      if (!group || !group.id) return;
      var override = surgeGroupOverrides[group.id] || {};
      var children = Array.isArray(override.children)
        ? override.children.slice()
        : Array.isArray(group.children)
          ? group.children.slice()
          : [];
      candidateGroups.push({
        id: group.id,
        kind: "overlay",
        isSubnet: false,
        children: children,
        raw: group,
      });
    });
    (Array.isArray(surgeExtra.extra_groups)
      ? surgeExtra.extra_groups
      : []
    ).forEach(function (line) {
      var meta = parseSurgeGroupLineMeta(line);
      if (meta) {
        candidateGroups.push({
          id: meta.id,
          kind: "extra",
          isSubnet: meta.isSubnet,
          hasDynamicSelector: meta.hasDynamicSelector,
          groupType: meta.groupType,
          options: meta.options,
          children: meta.children,
          raw: line,
        });
      }
    });
  }

  var groupBaseKnown = deepMerge({}, validTargets);
  groupBaseKnown["🎯 全球直连"] = true;
  groupBaseKnown["🍃 延迟辅助"] = true;
  if (target === "clash") {
    groupBaseKnown["DIRECT"] = true;
    groupBaseKnown["REJECT"] = true;
    groupBaseKnown["REJECT-DROP"] = true;
  } else if (target === "surge") {
    groupBaseKnown["DIRECT"] = true;
    groupBaseKnown["REJECT"] = true;
    groupBaseKnown["REJECT-DROP"] = true;
    groupBaseKnown["REJECT-TINYGIF"] = true;
    groupBaseKnown["REJECT-NO-DROP"] = true;
    groupBaseKnown["COMPATIBLE"] = true;
  }

  var resolvedGroups = prunePolicyGroups(candidateGroups, groupBaseKnown);
  var hasDefaultProxy = false;
  resolvedGroups.forEach(function (g) {
    if (g.id === "🚀 默认代理") {
      hasDefaultProxy = true;
    }
    validTargets[g.id] = true;
    if (g.isSubnet) {
      grounded[g.id] = true;
    } else {
      groupMembers[g.id] = g.children;
    }
  });

  validTargets["🍃 延迟辅助"] = true;
  groupMembers["🍃 延迟辅助"] =
    target === "singbox"
      ? hasDefaultProxy
        ? ["🚀 默认代理", "🎯 全球直连"]
        : ["🎯 全球直连"]
      : hasDefaultProxy
        ? ["🚀 默认代理", "DIRECT"]
        : ["DIRECT"];

  // Ensure built-in direct/reject policies are never valid detour targets
  delete validTargets["DIRECT"];
  delete validTargets["REJECT"];
  delete validTargets["REJECT-DROP"];
  delete validTargets["REJECT-TINYGIF"];
  delete validTargets["REJECT-NO-DROP"];
  delete validTargets["BLOCK"];
  delete validTargets["COMPATIBLE"];
  delete validTargets["🎯 全球直连"];

  return {
    validTargets: validTargets,
    grounded: grounded,
    groupMembers: groupMembers,
    overlayNodeDetours: overlayNodeDetours,
  };
}

function resolveClientProxies(target, config, candidateNodes, overlay) {
  var list = Array.isArray(candidateNodes) ? candidateNodes : [];
  var activeNodes = [];
  list.forEach(function (raw) {
    if (!raw || typeof raw !== "object") return;
    var cloned = deepMerge({}, raw);
    var cleanDetour = normalizeDetour(cloned.detour);
    if (cleanDetour) {
      cloned.detour = cleanDetour;
    } else {
      delete cloned.detour;
    }
    activeNodes.push(cloned);
  });

  while (true) {
    var state = buildClientPolicyGraph(target, config, activeNodes, overlay);
    var changed = true;
    while (changed) {
      changed = false;
      activeNodes.forEach(function (node) {
        if (!node || !node.tag || state.grounded[node.tag]) return;
        var d = node.detour;
        if (!d) {
          state.grounded[node.tag] = true;
          changed = true;
          return;
        }
        if (d !== node.tag && state.validTargets[d] && state.grounded[d]) {
          state.grounded[node.tag] = true;
          changed = true;
        }
      });
      state.overlayNodeDetours.forEach(function (entry) {
        if (state.grounded[entry.name]) return;
        var d = entry.detour;
        if (d && d !== entry.name && state.validTargets[d] && state.grounded[d]) {
          state.grounded[entry.name] = true;
          changed = true;
        }
      });
      Object.keys(state.groupMembers).forEach(function (gName) {
        if (state.grounded[gName]) return;
        var members = state.groupMembers[gName];
        for (var i = 0; i < members.length; i++) {
          if (state.grounded[members[i]]) {
            state.grounded[gName] = true;
            changed = true;
            break;
          }
        }
      });
    }

    var edges = Object.assign(Object.create(null), state.groupMembers);
    activeNodes.forEach(function (node) { if (node.detour) edges[node.tag] = [node.detour]; });
    state.overlayNodeDetours.forEach(function (node) { edges[node.name] = [node.detour]; });
    var component = dependencyComponents(edges);
    // Drop a cyclic node altogether: deleting just its detour would bypass the upstream.
    var nextActive = activeNodes.filter(function (node) {
      if (!node.detour) return true;
      return (
        component[node.tag] !== component[node.detour] &&
        !!state.validTargets[node.detour] &&
        !!state.grounded[node.tag]
      );
    });
    // Overlay proxies are also upstream dependencies. Remove invalid entries from
    // the per-render overlay, then recompute members and any dependent detours.
    var invalid = new Set(state.overlayNodeDetours.filter(function (entry) {
      return component[entry.name] === component[entry.detour] || !state.grounded[entry.name];
    }).map(function (entry) { return entry.name; }));
    if (invalid.size) {
      function validLine(line) {
        var meta = parseSurgeProxyLineMeta(line);
        return !meta || !invalid.has(meta.name);
      }
      if (overlay.nodes && Array.isArray(overlay.nodes[target])) {
        overlay.nodes[target] = overlay.nodes[target].filter(function (item) {
          return target === "clash" ? !invalid.has(item.name) : validLine(item.line);
        });
      }
      if (target === "surge" && overlay.surge && Array.isArray(overlay.surge.extra_proxies)) {
        overlay.surge.extra_proxies = overlay.surge.extra_proxies.filter(validLine);
      }
    }
    if (!invalid.size && nextActive.length === activeNodes.length) {
      return activeNodes;
    }
    activeNodes = nextActive;
  }
}

function buildOutbounds(config, proxies) {
  var serviceGroups = Array.isArray(config.groups) ? config.groups : [];
  var regions = Array.isArray(config.regions) ? config.regions : [];
  var proxyList = resolveClientProxies("singbox", config, proxies, null);

  var specialRegionMap = {
    "🐸 手动选择": true,
    "♻️ 自动选择": true,
  };

  var normalRegions = regions.filter(function (r) {
    return !specialRegionMap[r.id];
  });

  var compatibleTag = "COMPATIBLE";
  var compatibleNeeded = false;

  // Build region outbounds, skip empty ones
  var activeRegionIds = {};
  var regionOutbounds = [];
  normalRegions.forEach(function (region) {
    var regex = compileFilterRegExp(region.filter || ".*", /.*/);
    var matched = proxyList
      .filter(function (node) {
        return node.detour !== region.id && regex.test(node.tag || "");
      })
      .map(function (node) {
        return node.tag;
      });
    matched = orderByPrefer(matched, region);

    if (matched.length === 0) {
      return; // skip empty region
    }

    activeRegionIds[region.id] = true;

    var outbound = {
      type: region.type === "urltest" ? "urltest" : "selector",
      tag: region.id,
      outbounds: matched,
    };

    if (region.type === "urltest") {
      outbound.interval = region.interval || "10m";
      if (typeof region.tolerance === "number") {
        outbound.tolerance = region.tolerance;
      }
    }
    // sing-box has no fallback type: emit a selector defaulting to the preferred node;
    // an external health controller can switch it by health + order.
    if (region.type === "fallback") {
      outbound.default = matched[0];
    }

    regionOutbounds.push(outbound);
  });

  var singboxBaseKnown = {
    "🐸 手动选择": true,
    "♻️ 自动选择": true,
    "🍃 延迟辅助": true,
    GLOBAL: true,
    "🎯 全球直连": true,
  };
  proxyList.forEach(function (node) {
    if (node && node.tag) {
      singboxBaseKnown[node.tag] = true;
    }
  });
  Object.keys(activeRegionIds).forEach(function (id) {
    singboxBaseKnown[id] = true;
  });

  var candidateServiceGroups = serviceGroups.map(function (group) {
    return {
      id: group && group.id,
      kind: "service",
      isSubnet: false,
      children: Array.isArray(group && group.children)
        ? group.children.slice()
        : [],
      raw: group,
    };
  });
  var resolvedServiceGroups = prunePolicyGroups(
    candidateServiceGroups,
    singboxBaseKnown,
  );
  var activeServiceIds = {};
  var serviceOutbounds = [];
  resolvedServiceGroups.forEach(function (entry) {
    var group = entry.raw;
    activeServiceIds[group.id] = true;
    serviceOutbounds.push({
      type: group.type === "urltest" ? "urltest" : "selector",
      tag: group.id,
      outbounds: entry.children,
    });
  });

  var autoRegion = regions.find(function (r) {
    return r.id === "♻️ 自动选择";
  });

  var allProxyTags = proxyList.map(function (node) {
    return node.tag;
  });

  if (allProxyTags.length === 0) {
    allProxyTags = [compatibleTag];
    compatibleNeeded = true;
  }

  var specialOutbounds = [];

  specialOutbounds.push({
    type: "selector",
    tag: "🐸 手动选择",
    outbounds: allProxyTags.slice(),
  });

  specialOutbounds.push({
    type: "urltest",
    tag: "♻️ 自动选择",
    outbounds: allProxyTags.slice(),
    interval: (autoRegion && autoRegion.interval) || "10m",
    tolerance: (autoRegion && autoRegion.tolerance) || 100,
  });

  specialOutbounds.push({
    type: "urltest",
    tag: "🍃 延迟辅助",
    outbounds: activeServiceIds["🚀 默认代理"]
      ? ["🚀 默认代理", "🎯 全球直连"]
      : ["🎯 全球直连"],
    interval: "5m",
    tolerance: 50,
  });

  var proxyTags = proxyList.map(function (n) {
    return n.tag;
  });
  specialOutbounds.push({
    type: "selector",
    tag: "GLOBAL",
    outbounds: proxyTags.length ? proxyTags.slice() : [compatibleTag],
  });

  var fixedOutbounds = [{ type: "direct", tag: "🎯 全球直连" }];
  if (compatibleNeeded) {
    fixedOutbounds.push({ type: "direct", tag: compatibleTag });
  }

  return serviceOutbounds
    .concat(regionOutbounds)
    .concat(specialOutbounds)
    .concat(fixedOutbounds)
    .concat(proxyList);
}

function buildSingBoxRuleSet(rule, ghProxy) {
  var tag = getRuleTag(rule);
  var resolved = resolveRulesetURL(rule, "singbox", ghProxy);
  if (resolved.kind === "inline") {
    var inlineRule = {};
    if (
      resolved.payload.domain_suffix &&
      resolved.payload.domain_suffix.length
    ) {
      inlineRule.domain_suffix = resolved.payload.domain_suffix;
    }
    if (resolved.payload.domain && resolved.payload.domain.length) {
      inlineRule.domain = resolved.payload.domain;
    }
    if (
      resolved.payload.domain_keyword &&
      resolved.payload.domain_keyword.length
    ) {
      inlineRule.domain_keyword = resolved.payload.domain_keyword;
    }
    return {
      tag: tag,
      type: "inline",
      rules: [inlineRule],
    };
  }
  if (resolved.kind === "remote") {
    return {
      tag: tag,
      type: "remote",
      format: "binary",
      url: resolved.url,
      download_detour: "🎯 全球直连",
    };
  }
  return null;
}

function resolveSingBoxCompat(compat) {
  var defaults = {
    semver: "1.12.0",
    major: 1,
    minor: 12,
    patch: 0,
    profile: "v1.12",
    tags: [],
    options: {},
    rule_actions: true,
    typed_dns_servers: true,
    default_domain_resolver: true,
    tun_address_array: true,
    legacy_outbound_fields_removed: false,
    legacy_inbound_fields_removed: false,
    legacy_domain_strategy_removed: false,
    legacy_dns_outbound_rule_removed: false,
    store_rdrc_deprecated: false,
    ktls: false,
    tls_ktls: false,
    dial_tcp_keep_alive: false,
    dns_evaluate: false,
    optimistic_dns: false,
    dns_optimistic: false,
    dns_optimistic_toggle: false,
    dns_timeout: false,
    ruleset_initial_path: false,
    source_mac_rule: false,
    source_hostname_rule: false,
    hysteria2_v114: false,
    snell_outbound: false,
    naive_outbound: false,
    icmp_proxy: false,
  };
  if (!compat) {
    return defaults;
  }

  function applyVersionDerivedFlags(target, maj, min) {
    var ge111 = maj > 1 || (maj === 1 && min >= 11);
    var ge112 = maj > 1 || (maj === 1 && min >= 12);
    var ge113 = maj > 1 || (maj === 1 && min >= 13);
    var ge114 = maj > 1 || (maj === 1 && min >= 14);
    var gt114 = maj > 1 || (maj === 1 && min > 14);
    target.profile = gt114
      ? "v1.14+"
      : ge114
        ? "v1.14"
        : ge113
          ? "v1.13"
          : ge112
            ? "v1.12"
            : ge111
              ? "v1.11"
              : "legacy";
    target.rule_actions = ge111;
    target.typed_dns_servers = ge112;
    target.default_domain_resolver = ge112;
    target.tun_address_array = ge111;
    target.legacy_outbound_fields_removed = ge113;
    target.legacy_inbound_fields_removed = ge113;
    target.legacy_domain_strategy_removed = ge114;
    target.legacy_dns_outbound_rule_removed = ge114;
    target.store_rdrc_deprecated = ge114;
    target.ktls = ge113;
    target.tls_ktls = ge113;
    target.dial_tcp_keep_alive = ge113;
    target.dns_evaluate = ge114;
    target.optimistic_dns = ge114;
    target.dns_optimistic = ge114;
    target.dns_timeout = ge114;
    target.ruleset_initial_path = ge114;
    target.source_mac_rule = ge114;
    target.source_hostname_rule = ge114;
    target.hysteria2_v114 = ge114;
    target.snell_outbound = ge114;
    target.naive_outbound = ge113;
    target.icmp_proxy = ge113;
  }

  var parsed = deepMerge({}, defaults);
  if (typeof compat === "string") {
    var trimmed = compat.trim().toLowerCase();
    var m = trimmed.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
    if (m) {
      var maj = parseInt(m[1], 10);
      var min = parseInt(m[2], 10);
      var pat = m[3] ? parseInt(m[3], 10) : 0;
      parsed.semver = m[0];
      parsed.major = maj;
      parsed.minor = min;
      parsed.patch = pat;
      applyVersionDerivedFlags(parsed, maj, min);
    }
    return parsed;
  }

  if (typeof compat === "object") {
    var src = compat.features && typeof compat.features === "object" ? compat.features : compat;
    var hasVersion = false;
    if (typeof compat.semver === "string" && compat.semver.trim()) {
      parsed.semver = compat.semver.trim();
      var sm = parsed.semver.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
      if (sm) {
        parsed.major = parseInt(sm[1], 10);
        parsed.minor = parseInt(sm[2], 10);
        parsed.patch = sm[3] ? parseInt(sm[3], 10) : 0;
        hasVersion = true;
      }
    }
    if (typeof compat.major === "number" && Number.isFinite(compat.major)) {
      parsed.major = Math.floor(compat.major);
      hasVersion = true;
    }
    if (typeof compat.minor === "number" && Number.isFinite(compat.minor)) {
      parsed.minor = Math.floor(compat.minor);
      hasVersion = true;
    }
    if (typeof compat.patch === "number" && Number.isFinite(compat.patch)) {
      parsed.patch = Math.floor(compat.patch);
    }
    if (!hasVersion && typeof compat.profile === "string" && compat.profile.trim()) {
      var pm = compat.profile.trim().match(/(\d+)\.(\d+)/);
      if (pm) {
        parsed.major = parseInt(pm[1], 10);
        parsed.minor = parseInt(pm[2], 10);
        hasVersion = true;
      }
    }
    if (hasVersion) {
      applyVersionDerivedFlags(parsed, parsed.major, parsed.minor);
    }
    if (typeof compat.profile === "string" && compat.profile.trim()) {
      parsed.profile = compat.profile.trim();
    }
    if (Array.isArray(compat.tags)) {
      parsed.tags = compat.tags.slice();
    }
    if (typeof compat.tags_known === "boolean") {
      parsed.tags_known = compat.tags_known;
    }
    if (compat.options && typeof compat.options === "object") {
      parsed.options = deepMerge({}, compat.options);
    }
    if (typeof src.rule_actions === "boolean") {
      parsed.rule_actions = src.rule_actions;
    }
    if (typeof src.typed_dns_servers === "boolean") {
      parsed.typed_dns_servers = src.typed_dns_servers;
    } else if (typeof src.typed_dns === "boolean") {
      parsed.typed_dns_servers = src.typed_dns;
    }
    if (typeof src.default_domain_resolver === "boolean") {
      parsed.default_domain_resolver = src.default_domain_resolver;
    }
    if (typeof src.tun_address_array === "boolean") {
      parsed.tun_address_array = src.tun_address_array;
    }
    if (typeof src.legacy_outbound_fields_removed === "boolean") {
      parsed.legacy_outbound_fields_removed = src.legacy_outbound_fields_removed;
    }
    if (typeof src.legacy_inbound_fields_removed === "boolean") {
      parsed.legacy_inbound_fields_removed = src.legacy_inbound_fields_removed;
    }
    if (typeof src.legacy_domain_strategy_removed === "boolean") {
      parsed.legacy_domain_strategy_removed = src.legacy_domain_strategy_removed;
    }
    if (typeof src.legacy_dns_outbound_rule_removed === "boolean") {
      parsed.legacy_dns_outbound_rule_removed = src.legacy_dns_outbound_rule_removed;
    }
    if (typeof src.store_rdrc_deprecated === "boolean") {
      parsed.store_rdrc_deprecated = src.store_rdrc_deprecated;
    }
    if (typeof src.tls_ktls === "boolean") {
      parsed.tls_ktls = src.tls_ktls;
      parsed.ktls = src.tls_ktls;
    } else if (typeof src.ktls === "boolean") {
      parsed.ktls = src.ktls;
      parsed.tls_ktls = src.ktls;
    }
    if (typeof src.dial_tcp_keep_alive === "boolean") {
      parsed.dial_tcp_keep_alive = src.dial_tcp_keep_alive;
    }
    if (typeof src.dns_evaluate === "boolean") {
      parsed.dns_evaluate = src.dns_evaluate;
    }
    var hasFeaturesMap = Boolean(compat.features && typeof compat.features === "object");
    if (typeof src.dns_optimistic === "boolean") {
      parsed.dns_optimistic = src.dns_optimistic;
      parsed.optimistic_dns = src.dns_optimistic;
      if (hasFeaturesMap) {
        parsed.dns_optimistic_toggle = src.dns_optimistic;
      }
    } else if (typeof src.optimistic_dns === "boolean") {
      parsed.optimistic_dns = src.optimistic_dns;
      parsed.dns_optimistic = src.optimistic_dns;
    }
    if (typeof src.ruleset_initial_path === "boolean") {
      parsed.ruleset_initial_path = src.ruleset_initial_path;
    }
    if (typeof src.source_mac_rule === "boolean") {
      parsed.source_mac_rule = src.source_mac_rule;
    }
    if (typeof src.source_hostname_rule === "boolean") {
      parsed.source_hostname_rule = src.source_hostname_rule;
    }
    if (typeof src.hysteria2_v114 === "boolean") {
      parsed.hysteria2_v114 = src.hysteria2_v114;
    }
    if (typeof src.snell_outbound === "boolean") {
      parsed.snell_outbound = src.snell_outbound;
    }
    if (typeof src.naive_outbound === "boolean") {
      parsed.naive_outbound = src.naive_outbound;
    }
    if (typeof src.icmp_proxy === "boolean") {
      parsed.icmp_proxy = src.icmp_proxy;
    }
  }
  return parsed;
}

var DNS_RULE_ACTION_ONLY_KEYS = {
  server: true,
  action: true,
  disable_cache: true,
  disable_optimistic_cache: true,
  rewrite_ttl: true,
  client_subnet: true,
  strategy: true,
  rcode: true,
  no_drop: true,
  invert: true,
  mode: true,
  timeout: true,
  tag: true,
  speculative: true,
  race: true,
};

function isSingBoxGe114(compat) {
  return Boolean(
    compat && (compat.major > 1 || (compat.major === 1 && compat.minor >= 14))
  );
}

function applySingBoxCompatAdapters(output, compat, degradations) {
  if (!output || typeof output !== "object" || !compat) {
    return output;
  }
  var degList = Array.isArray(degradations) ? degradations : null;
  function recordDeg(capabilityId, action, target, message) {
    if (degList) {
      degList.push({
        capability_id: capabilityId,
        action: action,
        target: target,
        message: message,
      });
    }
  }

  if (!compat.typed_dns_servers && output.dns && Array.isArray(output.dns.servers)) {
    var hasTypedServer = output.dns.servers.some(function (srv) {
      return srv && typeof srv === "object" && typeof srv.type === "string" && srv.type.trim() !== "";
    });
    if (hasTypedServer) {
      recordDeg(
        "typed_dns_servers",
        "block_with_warning",
        "dns.servers",
        "目标内核 sing-box " + compat.semver + " 低于 1.12.0，不支持强类型 DNS 服务器语法，请升级目标内核"
      );
    }
  }
  if (!compat.default_domain_resolver && output.route && output.route.default_domain_resolver) {
    delete output.route.default_domain_resolver;
    recordDeg(
      "default_domain_resolver",
      "omit_safely",
      "route.default_domain_resolver",
      "目标内核 sing-box " + compat.semver + " 不支持 route.default_domain_resolver，已在渲染输出中安全剥离"
    );
  }
  if (!compat.tun_address_array && Array.isArray(output.inbounds)) {
    output.inbounds = output.inbounds.map(function (ib) {
      if (!ib || ib.type !== "tun" || !Array.isArray(ib.address)) return ib;
      var cloned = deepMerge({}, ib);
      var v4 = cloned.address.filter(function (a) {
        return typeof a === "string" && a.indexOf(":") === -1;
      });
      var v6 = cloned.address.filter(function (a) {
        return typeof a === "string" && a.indexOf(":") !== -1;
      });
      if (v4.length > 0) cloned.inet4_address = v4.length === 1 ? v4[0] : v4;
      if (v6.length > 0) cloned.inet6_address = v6.length === 1 ? v6[0] : v6;
      delete cloned.address;
      return cloned;
    });
  }
  if (compat.legacy_inbound_fields_removed && Array.isArray(output.inbounds)) {
    // sing-box 1.13+ removed legacy inbound sniff/domain_strategy fields (replaced by route rule actions).
    var needsSniffAction = false;
    var sniffTimeout = "";
    output.inbounds = output.inbounds.map(function (ib) {
      if (!ib || typeof ib !== "object") return ib;
      var hasLegacy =
        Object.prototype.hasOwnProperty.call(ib, "sniff") ||
        Object.prototype.hasOwnProperty.call(ib, "sniff_override_destination") ||
        Object.prototype.hasOwnProperty.call(ib, "sniff_timeout") ||
        Object.prototype.hasOwnProperty.call(ib, "domain_strategy") ||
        Object.prototype.hasOwnProperty.call(ib, "udp_disable_domain_unmapping");
      if (!hasLegacy) return ib;
      var cloned = deepMerge({}, ib);
      if (cloned.sniff === true) {
        needsSniffAction = true;
        if (!sniffTimeout && typeof cloned.sniff_timeout === "string" && cloned.sniff_timeout.trim()) {
          sniffTimeout = cloned.sniff_timeout.trim();
        }
      }
      delete cloned.sniff;
      delete cloned.sniff_override_destination;
      delete cloned.sniff_timeout;
      delete cloned.domain_strategy;
      delete cloned.udp_disable_domain_unmapping;
      return cloned;
    });
    if (needsSniffAction && output.route && Array.isArray(output.route.rules)) {
      var hasSniffRule = output.route.rules.some(function (r) {
        return r && typeof r === "object" && r.action === "sniff";
      });
      if (!hasSniffRule) {
        var sniffRule = { action: "sniff" };
        if (sniffTimeout) {
          sniffRule.timeout = sniffTimeout;
        }
        var insertAt = 0;
        while (
          insertAt < output.route.rules.length &&
          output.route.rules[insertAt] &&
          output.route.rules[insertAt].action === "hijack-dns"
        ) {
          insertAt++;
        }
        output.route.rules.splice(insertAt, 0, sniffRule);
      }
    }
  }
  if (
    (compat.legacy_outbound_fields_removed || compat.legacy_domain_strategy_removed) &&
    Array.isArray(output.outbounds)
  ) {
    var defaultResolverTag = "";
    if (output.route && output.route.default_domain_resolver) {
      if (typeof output.route.default_domain_resolver === "string") {
        defaultResolverTag = output.route.default_domain_resolver.trim();
      } else if (
        typeof output.route.default_domain_resolver === "object" &&
        typeof output.route.default_domain_resolver.server === "string"
      ) {
        defaultResolverTag = output.route.default_domain_resolver.server.trim();
      }
    }
    var adaptedOutbounds = [];
    output.outbounds.forEach(function (ob) {
      if (!ob || typeof ob !== "object") {
        adaptedOutbounds.push(ob);
        return;
      }
      // sing-box 1.13+ removed `dns` outbound type (hijack-dns rule action replaces it).
      if (compat.legacy_outbound_fields_removed && ob.type === "dns") {
        return;
      }
      if (
        compat.legacy_domain_strategy_removed &&
        Object.prototype.hasOwnProperty.call(ob, "domain_strategy")
      ) {
        // sing-box 1.14+ removed outbound `domain_strategy`; migrate proxy nodes to `domain_resolver`.
        var cloned = deepMerge({}, ob);
        var ds = typeof cloned.domain_strategy === "string" ? cloned.domain_strategy.trim() : "";
        delete cloned.domain_strategy;
        var isStructural =
          cloned.type === "direct" ||
          cloned.type === "block" ||
          cloned.type === "selector" ||
          cloned.type === "urltest";
        if (!isStructural && ds) {
          if (typeof cloned.domain_resolver === "string" && cloned.domain_resolver.trim()) {
            cloned.domain_resolver = {
              server: cloned.domain_resolver.trim(),
              strategy: ds,
            };
          } else if (
            cloned.domain_resolver &&
            typeof cloned.domain_resolver === "object" &&
            !cloned.domain_resolver.strategy
          ) {
            cloned.domain_resolver = deepMerge({}, cloned.domain_resolver);
            cloned.domain_resolver.strategy = ds;
          } else if (!cloned.domain_resolver && defaultResolverTag) {
            cloned.domain_resolver = {
              server: defaultResolverTag,
              strategy: ds,
            };
          }
        }
        adaptedOutbounds.push(cloned);
        return;
      }
      if (
        compat.legacy_outbound_fields_removed &&
        (ob.type === "direct" || ob.type === "block") &&
        Object.prototype.hasOwnProperty.call(ob, "domain_strategy")
      ) {
        var clonedDirect = deepMerge({}, ob);
        delete clonedDirect.domain_strategy;
        adaptedOutbounds.push(clonedDirect);
        return;
      }
      adaptedOutbounds.push(ob);
    });
    output.outbounds = adaptedOutbounds;
  }
  if (
    compat.legacy_dns_outbound_rule_removed &&
    output.dns &&
    Array.isArray(output.dns.rules)
  ) {
    // sing-box 1.14+ removed `outbound` DNS rule item (replaced by route.default_domain_resolver).
    output.dns.rules = output.dns.rules
      .map(function (rule) {
        if (!rule || typeof rule !== "object" || !Object.prototype.hasOwnProperty.call(rule, "outbound")) {
          return rule;
        }
        var cloned = deepMerge({}, rule);
        delete cloned.outbound;
        var hasMatcher = Object.keys(cloned).some(function (k) {
          return !DNS_RULE_ACTION_ONLY_KEYS[k];
        });
        return hasMatcher ? cloned : null;
      })
      .filter(function (rule) {
        return rule !== null;
      });
  }
  if (
    compat.store_rdrc_deprecated &&
    output.experimental &&
    output.experimental.cache_file &&
    typeof output.experimental.cache_file === "object"
  ) {
    // sing-box 1.14+ deprecated `experimental.cache_file.store_rdrc` (silences deprecation warning).
    delete output.experimental.cache_file.store_rdrc;
    delete output.experimental.cache_file.rdrc_timeout;
  }

  // Safe non-destructive downgrade hooks for version-gated optional fields (never modifies source files).
  var ge114 = isSingBoxGe114(compat);
  if (output.dns && typeof output.dns === "object") {
    if (Object.prototype.hasOwnProperty.call(output.dns, "optimistic")) {
      if (!ge114) {
        delete output.dns.optimistic;
        recordDeg(
          "dns_optimistic",
          "omit_safely",
          "dns.optimistic",
          "目标内核 sing-box " + compat.semver + " 低于 1.14.0，不支持 DNS 乐观缓存（dns.optimistic），发布时已安全跳过，原配置保留"
        );
      } else if (output.dns.disable_cache === true || output.dns.disable_expire === true) {
        delete output.dns.optimistic;
        recordDeg(
          "dns_optimistic",
          "omit_safely",
          "dns.optimistic",
          "DNS 乐观缓存与 dns.disable_cache / dns.disable_expire 冲突，发布时已安全省略 dns.optimistic"
        );
      }
    }
    if (!ge114 && Object.prototype.hasOwnProperty.call(output.dns, "timeout")) {
      delete output.dns.timeout;
      recordDeg(
        "dns_timeout",
        "omit_safely",
        "dns.timeout",
        "目标内核 sing-box " + compat.semver + " 低于 1.14.0，不支持 DNS 全局超时（dns.timeout），发布时已安全跳过，原配置保留"
      );
    }
    if (Array.isArray(output.dns.rules)) {
      var strippedRuleTimeouts = 0;
      var strippedRuleDisableOpt = 0;
      var strippedEvalRules = 0;
      // A response-dependent subtree cannot be weakened by removing just one predicate.
      function adaptDnsRule(rule) {
        if (!rule || typeof rule !== "object") return true;
        if ((!ge114 || compat.dns_evaluate === false) &&
            (rule.action === "evaluate" || rule.action === "respond" ||
             Object.prototype.hasOwnProperty.call(rule, "match_response"))) return false;
        if (!ge114) {
          delete rule.speculative;
          delete rule.race;
          if (Object.prototype.hasOwnProperty.call(rule, "timeout")) {
            delete rule.timeout;
            strippedRuleTimeouts++;
          }
          if (Object.prototype.hasOwnProperty.call(rule, "disable_optimistic_cache")) {
            delete rule.disable_optimistic_cache;
            strippedRuleDisableOpt++;
          }
        }
        return !Array.isArray(rule.rules) || rule.rules.every(adaptDnsRule);
      }
      output.dns.rules = output.dns.rules.filter(function (rule) {
        if (adaptDnsRule(rule)) return true;
        strippedEvalRules++;
        return false;
      });
      if (strippedRuleTimeouts > 0) {
        recordDeg(
          "dns_timeout",
          "omit_safely",
          "dns.rules[].timeout",
          "目标内核 sing-box " + compat.semver + " 低于 1.14.0，已安全剥离 " + strippedRuleTimeouts + " 条 DNS 规则级 timeout 字段"
        );
      }
      if (strippedRuleDisableOpt > 0) {
        recordDeg(
          "dns_optimistic",
          "omit_safely",
          "dns.rules[].disable_optimistic_cache",
          "目标内核 sing-box " + compat.semver + " 低于 1.14.0，已安全剥离 " + strippedRuleDisableOpt + " 条 DNS 规则级 disable_optimistic_cache 字段"
        );
      }
      if (strippedEvalRules > 0) {
        recordDeg(
          "dns_evaluate",
          "fallback",
          "dns.rules",
          "目标内核 sing-box " + compat.semver + " 低于 1.14.0，已安全回退并跳过 " + strippedEvalRules + " 条 DNS 响应评估规则（evaluate / match_response）"
        );
      }
    }
  }
  if (!ge114 && output.route && Object.prototype.hasOwnProperty.call(output.route, "find_neighbor")) {
    delete output.route.find_neighbor;
  }
  if (
    !compat.ruleset_initial_path &&
    output.route &&
    Array.isArray(output.route.rule_set)
  ) {
    var strippedInitialPaths = 0;
    output.route.rule_set.forEach(function (rs) {
      if (rs && typeof rs === "object" && Object.prototype.hasOwnProperty.call(rs, "initial_path")) {
        delete rs.initial_path;
        strippedInitialPaths++;
      }
    });
    if (strippedInitialPaths > 0) {
      recordDeg(
        "ruleset_initial_path",
        "omit_safely",
        "route.rule_set[].initial_path",
        "目标内核 sing-box " + compat.semver + " 未启用规则集本地预置，已安全剥离 " + strippedInitialPaths + " 项 initial_path"
      );
    }
  }
  if (!compat.tls_ktls && Array.isArray(output.outbounds)) {
    var strippedKtls = 0;
    output.outbounds.forEach(function (ob) {
      if (ob && ob.tls && typeof ob.tls === "object") {
        var changed = false;
        if (Object.prototype.hasOwnProperty.call(ob.tls, "kernel_tx")) {
          delete ob.tls.kernel_tx;
          changed = true;
        }
        if (Object.prototype.hasOwnProperty.call(ob.tls, "kernel_rx")) {
          delete ob.tls.kernel_rx;
          changed = true;
        }
        if (changed) strippedKtls++;
      }
    });
    if (strippedKtls > 0) {
      recordDeg(
        "tls_ktls",
        "omit_safely",
        "outbounds[].tls.kernel_tx",
        "目标环境不支持 Linux kTLS，已安全剥离 " + strippedKtls + " 个节点的 kTLS 字段"
      );
    }
  }

  return output;
}

function generateSingBox(config, proxies, overlay, compat, renderMeta, remoteAccess) {
  var resolvedCompat = resolveSingBoxCompat(compat);
  var degradations = [];
  if (renderMeta && typeof renderMeta === "object") {
    renderMeta.degradations = degradations;
  }
  var settings = (config && config.settings) || {};
  var ghProxy = settings.gh_proxy || "";
  var dns = (config && config.dns) || {};
  var dnsServersMap = dns.servers || {};

  var singboxNodes = (proxies || []).filter(function (node) {
    if (!node || !node._tls_pin_sha256 || (node.tls && node.tls.insecure === true)) return true;
    degradations.push({
      capability_id: "tls_pin_sha256", action: "omit_safely", target: node.tag,
      message: "sing-box 不支持 Hysteria2 叶证书 pinSHA256，已跳过节点 " + node.tag,
    });
    return false;
  });
  var outbounds = buildOutbounds(config, singboxNodes);
  outbounds.forEach(function (node) { delete node._tls_pin_sha256; });
  var validOutboundTags = {};
  outbounds.forEach(function (ob) {
    if (ob && ob.tag) {
      validOutboundTags[ob.tag] = true;
    }
  });

  var dnsServers = Object.keys(dnsServersMap).map(function (tag) {
    var entry = deepMerge({ tag: tag }, dnsServersMap[tag]);
    if (entry.detour && !validOutboundTags[entry.detour]) {
      delete entry.detour;
    }
    return entry;
  });

  var dnsRules = Array.isArray(dns.rules)
    ? dns.rules.map(function (rule) {
        return JSON.parse(JSON.stringify(rule));
      })
    : [];

  var configRules = Array.isArray(config.rules) ? config.rules : [];
  var definitions = new Map();
  function canonicalRuleSet(item) {
    return JSON.stringify(item, function (key, value) {
      if (!value || typeof value !== "object" || Array.isArray(value)) return value;
      var sorted = Object.create(null);
      Object.keys(value).sort().forEach(function (k) { sorted[k] = value[k]; });
      return sorted;
    });
  }
  function addRuleSet(item) {
    if (!item || !item.tag) throw new Error("rule_set 缺少有效定义");
    var existing = definitions.get(item.tag);
    if (existing && canonicalRuleSet(existing) !== canonicalRuleSet(item)) {
      throw new Error("rule_set 定义冲突: " + item.tag);
    }
    definitions.set(item.tag, deepMerge({}, item));
  }
  configRules.forEach(function (rule) { addRuleSet(buildSingBoxRuleSet(rule, ghProxy)); });
  [config.route, dns].forEach(function (section) {
    if (section && Array.isArray(section.rule_set)) section.rule_set.forEach(addRuleSet);
  });
  var routeRuleSet = Array.from(definitions.values());

  var ge114 = isSingBoxGe114(resolvedCompat);

  // DNS 1.14+ RealIP CN response evaluation pipeline (evaluate + match_response + geoip-cn + respond)
  var evalCfg = dns.evaluate_cn_fallback;
  if (evalCfg && typeof evalCfg === "object" && evalCfg.enabled === true) {
    if (ge114 && resolvedCompat.dns_evaluate !== false) {
      var cnServer = "";
      if (typeof evalCfg.server === "string" && evalCfg.server.trim() && dnsServersMap[evalCfg.server.trim()]) {
        cnServer = evalCfg.server.trim();
      } else if (dnsServersMap.local) {
        cnServer = "local";
      } else if (dnsServers.length > 0 && dnsServers[0].tag) {
        cnServer = dnsServers[0].tag;
      }
      if (!cnServer) throw new Error("dns.evaluate_cn_fallback 缺少 DNS 服务器");
      var usedTags = Object.create(null);
      function inspectDnsRules(rules, path) {
        rules.forEach(function (rule, index) {
          var label = path + "[" + index + "]";
          if (rule.tag) usedTags[rule.tag] = true;
          ["strategy", "ip_is_private", "ip_cidr", "geoip", "ip_accept_any"].forEach(function (key) {
            if ((key === "strategy" || !rule.match_response) && Object.prototype.hasOwnProperty.call(rule, key)) {
              throw new Error(label + "." + key + " 与 evaluate_cn_fallback 冲突");
            }
          });
          if (Array.isArray(rule.rules)) inspectDnsRules(rule.rules, label + ".rules");
        });
      }
      inspectDnsRules(dnsRules, "dns.rules");
      var responseTag = "pg_cn_resp";
      for (var suffix = 2; usedTags[responseTag]; suffix++) responseTag = "pg_cn_resp_" + suffix;
      var hasGeoipCn = routeRuleSet.some(function (rs) {
        return rs && rs.tag === "geoip-cn";
      });
      if (!hasGeoipCn) {
        var geoipCnRuleSet = buildSingBoxRuleSet({ type: "geoip", category: "cn" }, ghProxy);
        if (geoipCnRuleSet) {
          routeRuleSet.push(geoipCnRuleSet);
        }
      }
      var evalRule = {
        action: "evaluate",
        server: cnServer,
        tag: responseTag,
      };
      var respondRule = {
        match_response: responseTag,
        rule_set: ["geoip-cn"],
        action: "respond",
      };
      if (evalCfg.race !== false) {
        respondRule.race = true;
      }
      dnsRules.push(evalRule);
      dnsRules.push(respondRule);
      var fbServer =
        typeof evalCfg.fallback_server === "string" ? evalCfg.fallback_server.trim() : "";
      var dnsFinalTag = dns.final || "public";
      if (fbServer && dnsServersMap[fbServer] && fbServer !== dnsFinalTag) {
        dnsRules.push({
          match_response: responseTag,
          server: fbServer,
        });
      }
    } else {
      degradations.push({
        capability_id: "dns_evaluate",
        action: "fallback",
        target: "dns.rules",
        message:
          "目标内核 sing-box " +
          resolvedCompat.semver +
          " 低于 1.14.0，不支持 DNS 响应评估防污染（evaluate / match_response），已自动回退为标准 rule_set 静态 DNS 规则，原配置保留",
      });
    }
  }

  var routeRules = [];
  var overlayPrepend =
    overlay && Array.isArray(overlay.route_prepend_rules)
      ? overlay.route_prepend_rules
      : [];
  var policyRouteRules = config.route && Array.isArray(config.route.rules) ? config.route.rules : [];
  overlayPrepend.concat(policyRouteRules).forEach(function (rule) {
    var cloned = deepMerge({}, rule);
    if (cloned.outbound && !validOutboundTags[cloned.outbound]) {
      return;
    }
    routeRules.push(cloned);
  });

  routeRules.push({ ip_is_private: true, outbound: "🎯 全球直连" });
  routeRules.push({ clash_mode: "direct", outbound: "🎯 全球直连" });
  routeRules.push({ clash_mode: "global", outbound: "GLOBAL" });

  // LAN device routing (client_routes): placed AFTER hijack-dns, sniff, ip_is_private, clash_mode
  // and BEFORE general domain/geosite rules so per-device policy overrides general rules safely.
  var usedNeighborMatcher = false;
  var clientRoutes = Array.isArray(config.client_routes) ? config.client_routes : [];
  clientRoutes.forEach(function (cr, idx) {
    if (!cr || typeof cr !== "object" || cr.enabled === false) {
      return;
    }
    var tag =
      typeof cr.tag === "string" && cr.tag.trim()
        ? cr.tag.trim()
        : "client-route-" + idx;
    var match = cr.match && typeof cr.match === "object" ? cr.match : {};
    var ips = Array.isArray(match.source_ip_cidr)
      ? match.source_ip_cidr
          .map(function (v) {
            return String(v || "").trim();
          })
          .filter(Boolean)
      : [];
    var macs = Array.isArray(match.source_mac_address)
      ? match.source_mac_address
          .map(function (v) {
            return String(v || "").trim().toLowerCase();
          })
          .filter(Boolean)
      : [];
    var hosts = Array.isArray(match.source_hostname)
      ? match.source_hostname
          .map(function (v) {
            return String(v || "").trim();
          })
          .filter(Boolean)
      : [];

    if (ips.length === 0 && macs.length === 0 && hosts.length === 0) {
      return;
    }

    var rawTarget = String(cr.outbound || cr.to || "").trim();
    var targetLow = rawTarget.toLowerCase();
    var isReject = targetLow === "reject";
    var resolvedTarget = targetLow === "direct" ? "🎯 全球直连" : rawTarget;
    if (!isReject && !Object.prototype.hasOwnProperty.call(validOutboundTags, resolvedTarget)) {
      degradations.push({
        capability_id: "client_route_target",
        action: cr.strict === true ? "block_with_warning" : "omit_safely",
        target: "client_routes." + tag,
        message: "设备分流规则 " + tag + " 的目标 " + resolvedTarget + " 无可用节点，已被裁剪，" +
          (cr.strict === true ? "严格模式阻止发布" : "已跳过该规则，流量将继续匹配后续规则"),
      });
      return;
    }

    var buildTargetRule = function (baseObj) {
      if (isReject) {
        baseObj.action = "reject";
      } else {
        baseObj.outbound = resolvedTarget;
      }
      return baseObj;
    };

    if (ge114) {
      var ruleObj = {};
      if (ips.length > 0) ruleObj.source_ip_cidr = ips;
      if (macs.length > 0) {
        ruleObj.source_mac_address = macs;
        usedNeighborMatcher = true;
      }
      if (hosts.length > 0) {
        ruleObj.source_hostname = hosts;
        usedNeighborMatcher = true;
      }
      routeRules.push(buildTargetRule(ruleObj));
      return;
    }

    // Target kernel < 1.14.0
    if (macs.length === 0 && hosts.length === 0) {
      routeRules.push(buildTargetRule({ source_ip_cidr: ips }));
      return;
    }

    var capId = macs.length > 0 ? "source_mac_rule" : "source_hostname_rule";
    var matcherDesc =
      macs.length > 0 && hosts.length > 0
        ? "MAC/主机名"
        : macs.length > 0
          ? "MAC 地址"
          : "设备主机名";

    if (ips.length > 0) {
      routeRules.push(buildTargetRule({ source_ip_cidr: ips }));
      degradations.push({
        capability_id: capId,
        action: "fallback",
        target: "client_routes." + tag,
        message:
          "设备分流规则 " +
          tag +
          " 的 " +
          matcherDesc +
          " 匹配需 sing-box >= 1.14.0（当前 " +
          resolvedCompat.semver +
          "），已自动回退为仅按 source_ip_cidr 匹配，原配置保留",
      });
      return;
    }

    if (cr.strict === true) {
      degradations.push({
        capability_id: capId,
        action: "block_with_warning",
        target: "client_routes." + tag,
        message:
          "严格模式设备分流规则 " +
          tag +
          " 仅配置了 " +
          matcherDesc +
          " 匹配且无 source_ip_cidr 回退，当前目标内核 sing-box " +
          resolvedCompat.semver +
          "（需 >= 1.14.0）无法执行；请升级内核至 >= 1.14.0、补充 source_ip_cidr 回退或关闭 strict 模式",
      });
      return;
    }

    degradations.push({
      capability_id: capId,
      action: "fallback",
      target: "client_routes." + tag,
      message:
        "设备分流规则 " +
        tag +
        " 仅包含需 sing-box >= 1.14.0 的 " +
        matcherDesc +
        " 匹配（当前 " +
        resolvedCompat.semver +
        "），发布时已安全跳过，原配置保留",
    });
  });

  configRules.forEach(function (rule) {
    var tag = getRuleTag(rule);
    if (rule.outbound === "REJECT") {
      routeRules.push({
        rule_set: tag,
        action: "reject",
      });
      return;
    }
    if (!validOutboundTags[rule.outbound]) {
      return;
    }
    routeRules.push({
      rule_set: tag,
      outbound: rule.outbound,
    });
  });

  var defined = new Set(routeRuleSet.map(function (rs) { return rs.tag; }));
  function checkReferences(rules) {
    rules.forEach(function (rule) {
      if (rule.rule_set !== undefined) [].concat(rule.rule_set).forEach(function (tag) {
        if (!defined.has(tag)) throw new Error("未定义的 rule_set: " + tag);
      });
      if (Array.isArray(rule.rules)) checkReferences(rule.rules);
    });
  }
  checkReferences(routeRules);
  checkReferences(dnsRules);

  function resolverTag(value) { return typeof value === "string" ? value : value && value.server; }
  function domainHost(host) {
    return host && !/^\d+\.\d+\.\d+\.\d+$/.test(host) && host.indexOf(":") < 0;
  }
  function bootstrap(tag, path) {
    if (!tag || !Object.prototype.hasOwnProperty.call(dnsServersMap, tag)) return false;
    var server = dnsServersMap[tag];
    if (!server || path.includes(tag) || (server.detour && server.detour !== "🎯 全球直连") ||
        ["fakeip", "rcode"].includes(server.type)) return false;
    if (server.domain_resolver) return bootstrap(resolverTag(server.domain_resolver), path.concat(tag));
    return !domainHost(server.server);
  }
  var resolver = (config.route && config.route.default_domain_resolver) || dns.default_domain_resolver;
  if (resolver && !bootstrap(resolverTag(resolver), [])) {
    throw new Error("default_domain_resolver 无效或无法直接启动: " + resolverTag(resolver));
  }
  var inferred = ["public", "local"].concat(Object.keys(dnsServersMap)).find(function (tag) {
    return bootstrap(tag, []);
  });
  if (!resolver && inferred) resolver = { server: inferred };
  outbounds.forEach(function (node) {
    if (domainHost(node.server) && !bootstrap(resolverTag(node.domain_resolver || resolver), [])) {
      throw new Error(node.tag + " 域名节点缺少可用的 default_domain_resolver");
    }
  });

  var rawFinal = config.final || "🐠 漏网之鱼";
  var resolvedFinal = validOutboundTags[rawFinal]
    ? rawFinal
    : validOutboundTags["🚀 默认代理"]
      ? "🚀 默认代理"
      : "🎯 全球直连";

  var output = {
    log: {
      level: "info",
      timestamp: true,
    },
    dns: {
      servers: dnsServers,
      rules: dnsRules,
      strategy: dns.strategy || "ipv4_only",
      final: dns.final || resolverTag(resolver) || Object.keys(dnsServersMap)[0],
      independent_cache:
        typeof dns.independent_cache === "boolean"
          ? dns.independent_cache
          : false,
      cache_capacity:
        typeof dns.cache_capacity === "number" ? dns.cache_capacity : 10240,
    },
    inbounds: [],
    outbounds: outbounds,
    route: {
      auto_detect_interface: true,
      rule_set: routeRuleSet,
      rules: routeRules,
      final: resolvedFinal,
      default_domain_resolver: resolver,
    },
    experimental: {
      cache_file: {
        enabled: true,
      },
    },
  };

  if (dns.client_subnet) {
    output.dns.client_subnet = dns.client_subnet;
  }
  if (typeof dns.disable_cache === "boolean") {
    output.dns.disable_cache = dns.disable_cache;
  }
  if (typeof dns.disable_expire === "boolean") {
    output.dns.disable_expire = dns.disable_expire;
  }

  // DNS 1.14+ optimistic cache (precedence: explicit policy.yaml > System Settings Tier B toggle > default OFF)
  var hasExplicitOpt =
    Object.prototype.hasOwnProperty.call(dns, "optimistic") &&
    dns.optimistic !== null &&
    dns.optimistic !== undefined;
  var optValueToEmit = null;
  if (hasExplicitOpt) {
    if (dns.optimistic === true) {
      optValueToEmit = true;
    } else if (dns.optimistic && typeof dns.optimistic === "object" && dns.optimistic.enabled === true) {
      var optTimeout =
        typeof dns.optimistic.timeout === "string" ? dns.optimistic.timeout.trim() : "";
      optValueToEmit = optTimeout ? { enabled: true, timeout: optTimeout } : true;
    }
  } else if (resolvedCompat.dns_optimistic_toggle === true && ge114) {
    optValueToEmit = true;
  }
  if (optValueToEmit !== null) {
    if (!ge114) {
      degradations.push({
        capability_id: "dns_optimistic",
        action: "omit_safely",
        target: "dns.optimistic",
        message:
          "目标内核 sing-box " +
          resolvedCompat.semver +
          " 低于 1.14.0，不支持 DNS 乐观缓存（dns.optimistic），发布时已安全跳过，原配置保留",
      });
    } else if (output.dns.disable_cache === true || output.dns.disable_expire === true) {
      degradations.push({
        capability_id: "dns_optimistic",
        action: "omit_safely",
        target: "dns.optimistic",
        message:
          "DNS 乐观缓存与 dns.disable_cache / dns.disable_expire 冲突，发布时已安全省略 dns.optimistic",
      });
    } else {
      output.dns.optimistic = optValueToEmit;
    }
  }

  // DNS 1.14+ global query timeout (emitted only when explicitly configured in policy.yaml and kernel >= 1.14.0)
  if (typeof dns.timeout === "string" && dns.timeout.trim()) {
    var trimmedDnsTimeout = dns.timeout.trim();
    if (ge114) {
      output.dns.timeout = trimmedDnsTimeout;
    } else {
      degradations.push({
        capability_id: "dns_timeout",
        action: "omit_safely",
        target: "dns.timeout",
        message:
          "目标内核 sing-box " +
          resolvedCompat.semver +
          " 低于 1.14.0，不支持 DNS 全局超时（dns.timeout），发布时已安全跳过，原配置保留",
      });
    }
  }

  var leases = overlay && overlay.route && overlay.route.dhcp_lease_files;
  if (leases == null && config.route) leases = config.route.dhcp_lease_files;
  if (leases !== undefined && leases !== null) {
    if (!Array.isArray(leases) || !leases.every(function (path) {
      return typeof path === "string" && /^\/[A-Za-z0-9_./-]+$/.test(path) &&
        path.split("/").slice(1).every(function (part) { return part && part !== "." && part !== ".."; });
    })) throw new Error("route.dhcp_lease_files 必须是无相对路径段的绝对文件路径列表");
    if (ge114) output.route.dhcp_lease_files = leases.slice();
    else if (leases.length) degradations.push({
      capability_id: "source_hostname_rule", action: "omit_safely", target: "route.dhcp_lease_files",
      message: "目标 sing-box 低于 1.14.0，已跳过 route.dhcp_lease_files",
    });
  }
  if (usedNeighborMatcher) {
    output.route.find_neighbor = true;
  }

  if (overlay && overlay.log) {
    output.log = deepMerge({}, overlay.log);
  }

  if (overlay && Array.isArray(overlay.inbounds)) {
    output.inbounds = overlay.inbounds.slice();
  }

  var proxyEngine =
    overlay && typeof overlay.proxy_engine === "string"
      ? overlay.proxy_engine.trim().toLowerCase()
      : "";

  if (proxyEngine === "tun") {
    var hasTunInbound = output.inbounds.some(function (ib) {
      return ib && ib.type === "tun";
    });
    if (!hasTunInbound) {
      var tunAddress =
        overlay && Array.isArray(overlay.tun_address) && overlay.tun_address.length > 0
          ? overlay.tun_address.slice()
          : typeof (overlay && overlay.tun_address) === "string" && overlay.tun_address.trim()
            ? [overlay.tun_address.trim()]
            : ["172.19.0.1/30"];
      var tunInbound = {
        type: "tun",
        tag: (overlay && overlay.tun_tag) || "tun-in",
        interface_name: (overlay && overlay.tun_interface_name) || "tun0",
        address: tunAddress,
        auto_route: false,
        stack: (overlay && overlay.tun_stack) || "mixed",
      };
      if (overlay && typeof overlay.tun_mtu === "number" && overlay.tun_mtu > 0) {
        tunInbound.mtu = Math.floor(overlay.tun_mtu);
      }
      output.inbounds = [tunInbound].concat(
        output.inbounds.filter(function (ib) {
          return !ib || ib.type !== "tproxy";
        }),
      );
    }
  }

  // Native gateway outbound anti-loop mark (default 512 == 0x0200).
  // Only injected when declared via overlay so legacy overlays remain 100% unchanged.
  var resolvedDefaultMark = null;
  if (overlay && typeof overlay === "object") {
    var rawMark =
      overlay.default_mark !== undefined
        ? overlay.default_mark
        : overlay.route_default_mark !== undefined
          ? overlay.route_default_mark
          : overlay.route && overlay.route.default_mark !== undefined
            ? overlay.route.default_mark
            : undefined;
    if (typeof rawMark === "number" && Number.isFinite(rawMark) && rawMark > 0) {
      resolvedDefaultMark = Math.floor(rawMark);
    } else if (typeof rawMark === "string" && rawMark.trim() !== "") {
      var parsedMark = Number(rawMark.trim());
      if (Number.isFinite(parsedMark) && parsedMark > 0) {
        resolvedDefaultMark = Math.floor(parsedMark);
      }
    } else if (
      rawMark === undefined &&
      (overlay.native_gateway === true || proxyEngine === "tun")
    ) {
      resolvedDefaultMark = 512;
    }
  }
  if (resolvedDefaultMark !== null) {
    output.route.default_mark = resolvedDefaultMark;
  }

  if (overlay && overlay.experimental) {
    output.experimental = deepMerge(output.experimental, overlay.experimental);
  }

  if (!output.route.default_domain_resolver) {
    delete output.route.default_domain_resolver;
  }

  var raServer =
    remoteAccess && typeof remoteAccess === "object" ? remoteAccess : null;
  if (
    raServer &&
    Array.isArray(raServer.legacy_strip_targets) &&
    raServer.legacy_strip_targets.length > 0
  ) {
    stripLegacyTakeoverInbounds(output, raServer.legacy_strip_targets);
  } else if (
    raServer &&
    Array.isArray(raServer.legacy_strip_tags) &&
    raServer.legacy_strip_tags.length > 0
  ) {
    throw new Error("存量入站接管抑制必须同时提供类型与 source_fingerprint，已拒绝仅按 tag 静默删除");
  }

  var adapted = applySingBoxCompatAdapters(output, resolvedCompat, degradations);
  if (raServer && raServer.enabled === true) {
    applyManagedRemoteAccessSingBox(adapted, raServer, resolvedCompat, degradations);
  }
  return adapted;
}

var RA_LAN_OUTBOUND_TAG = "ra-lan";
var RA_EXIT_OUTBOUND_TAG = "ra-exit";
var RA_LAN_ROUTING_MARK = 16896;   // 0x4200 = 0x4000 | 0x0200 (preserves anti-loop bit)
var RA_EXIT_ROUTING_MARK = 33280;  // 0x8200 = 0x8000 | 0x0200

var RA_BASE_PROTECTED_CIDRS = [
  "0.0.0.0/8",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "169.254.169.254/32",
  "198.18.0.0/15",
  "224.0.0.0/4",
  "240.0.0.0/4",
  "255.255.255.255/32",
  "::/128",
  "::1/128",
  "::ffff:0:0/96",
  "64:ff9b::/96",
  "fe80::/10",
  "ff00::/8",
  "fd00:ec2::254/128",
];

var RA_NON_PUBLIC_V4_CIDRS = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.88.99.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/4",
  "240.0.0.0/4",
];

function isManagedRATag(tag) {
  return typeof tag === "string" && tag.trim().toLowerCase().indexOf("ra-") === 0;
}

function parseIPv4ToUint32(ipStr) {
  if (typeof ipStr !== "string") return null;
  var parts = ipStr.trim().split(".");
  if (parts.length !== 4) return null;
  var acc = 0;
  for (var i = 0; i < 4; i++) {
    if (!/^\d{1,3}$/.test(parts[i])) return null;
    var octet = Number(parts[i]);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    acc = acc * 256 + octet;
  }
  return acc;
}

function uint32ToIPv4(num) {
  var n = Math.floor(num);
  return (
    Math.floor(n / 16777216) +
    "." +
    (Math.floor(n / 65536) & 255) +
    "." +
    (Math.floor(n / 256) & 255) +
    "." +
    (n & 255)
  );
}

function parseIPv4CidrInterval(raw) {
  if (typeof raw !== "string") return null;
  var trimmed = raw.trim();
  if (!trimmed || trimmed.indexOf(":") !== -1) return null;
  var slash = trimmed.indexOf("/");
  var ipPart = slash === -1 ? trimmed : trimmed.slice(0, slash);
  var prefix = slash === -1 ? 32 : Number(trimmed.slice(slash + 1));
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  var base = parseIPv4ToUint32(ipPart);
  if (base === null) return null;
  if (prefix === 0) return [0, 4294967295];
  var size = Math.pow(2, 32 - prefix);
  var start = Math.floor(base / size) * size;
  return [start, start + size - 1];
}

function trailingZerosUint32(n) {
  if (n === 0) return 32;
  var u = n >>> 0;
  var count = 0;
  while ((u & 1) === 0 && count < 32) {
    u = u >>> 1;
    count++;
  }
  return count;
}

function computePublicUnicastV4Cidrs(extraExcludedCidrs) {
  var intervals = [];
  var allExcluded = RA_NON_PUBLIC_V4_CIDRS.concat(
    Array.isArray(extraExcludedCidrs) ? extraExcludedCidrs : []
  );
  allExcluded.forEach(function (entry) {
    var iv = parseIPv4CidrInterval(entry);
    if (iv) intervals.push(iv);
  });
  intervals.sort(function (a, b) {
    return a[0] !== b[0] ? a[0] - b[0] : a[1] - b[1];
  });

  var merged = [];
  intervals.forEach(function (iv) {
    if (merged.length === 0) {
      merged.push([iv[0], iv[1]]);
      return;
    }
    var last = merged[merged.length - 1];
    if (iv[0] <= last[1] + 1) {
      if (iv[1] > last[1]) last[1] = iv[1];
    } else {
      merged.push([iv[0], iv[1]]);
    }
  });

  var allowedIntervals = [];
  var cursor = 0;
  merged.forEach(function (iv) {
    if (cursor < iv[0]) {
      allowedIntervals.push([cursor, iv[0] - 1]);
    }
    if (iv[1] + 1 > cursor) {
      cursor = iv[1] + 1;
    }
  });
  if (cursor <= 4294967295) {
    allowedIntervals.push([cursor, 4294967295]);
  }

  var cidrs = [];
  allowedIntervals.forEach(function (iv) {
    var lo = iv[0];
    var hi = iv[1];
    while (lo <= hi) {
      var maxAlign = lo === 0 ? 32 : trailingZerosUint32(lo);
      var remain = hi - lo + 1;
      var maxSpan = Math.floor(Math.log(remain) / Math.LN2);
      var shift = Math.min(maxAlign, maxSpan);
      if (shift > 31) shift = 31; // Never emit 0.0.0.0/0
      var blockSize = Math.pow(2, shift);
      while (lo + blockSize - 1 > hi && shift > 0) {
        shift--;
        blockSize = Math.pow(2, shift);
      }
      cidrs.push(uint32ToIPv4(lo) + "/" + (32 - shift));
      lo += blockSize;
    }
  });
  return cidrs;
}

function ipLiteralToHostCidr(ipStr) {
  if (typeof ipStr !== "string") return "";
  var trimmed = ipStr.trim();
  if (!trimmed) return "";
  if (trimmed.indexOf("/") !== -1) return trimmed;
  if (trimmed.indexOf(":") !== -1) return trimmed + "/128";
  if (parseIPv4ToUint32(trimmed) !== null) return trimmed + "/32";
  return "";
}

var RA_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
var RA_SHA256_RE = /^[0-9a-f]{64}$/i;

function isValidUUID(value) {
  return typeof value === "string" && value.length === 36 && RA_UUID_RE.test(value);
}

function canonicalJSONString(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(function (item) {
      return item === undefined ? "null" : canonicalJSONString(item);
    }).join(",") + "]";
  }
  var keys = Object.keys(value).filter(function (k) {
    return value[k] !== undefined;
  }).sort();
  return "{" + keys.map(function (k) {
    return JSON.stringify(k) + ":" + canonicalJSONString(value[k]);
  }).join(",") + "}";
}

function sha256HexUtf8(text) {
  if (typeof __pgSha256Hex === "function") {
    return String(__pgSha256Hex(text)).toLowerCase();
  }
  if (typeof require === "function") {
    var nodeCrypto = require("crypto");
    return nodeCrypto.createHash("sha256").update(String(text), "utf8").digest("hex").toLowerCase();
  }
  throw new Error("当前运行环境不支持 SHA-256 指纹校验，拒绝执行存量入站接管抑制");
}

function stripLegacyTakeoverInbounds(output, stripTargets) {
  var targetsByTag = Object.create(null);
  stripTargets.forEach(function (entry) {
    if (!entry || typeof entry !== "object") return;
    var tag = typeof entry.tag === "string" ? entry.tag.trim() : "";
    if (!tag) return;
    targetsByTag[tag] = {
      type: typeof entry.type === "string" ? entry.type.trim().toLowerCase() : "vmess",
      source_fingerprint:
        typeof entry.source_fingerprint === "string"
          ? entry.source_fingerprint.trim().toLowerCase()
          : "",
    };
  });
  if (Object.keys(targetsByTag).length === 0) return;

  var actuallyStrippedTags = Object.create(null);
  if (Array.isArray(output.inbounds)) {
    var keptInbounds = [];
    output.inbounds.forEach(function (ib) {
      if (!ib || typeof ib !== "object") {
        keptInbounds.push(ib);
        return;
      }
      var t = typeof ib.tag === "string" ? ib.tag.trim() : "";
      var spec = targetsByTag[t];
      if (!spec) {
        keptInbounds.push(ib);
        return;
      }
      var actualType = typeof ib.type === "string" ? ib.type.trim().toLowerCase() : "";
      if (!spec.type || actualType !== spec.type) {
        throw new Error(
          "接管标记与现有入站 " + t + " 的类型不匹配（期望 " + spec.type + "，实际 " + (actualType || "unknown") + "），已拒绝静默删除，请重新确认"
        );
      }
      if (!RA_SHA256_RE.test(spec.source_fingerprint)) {
        throw new Error(
          "接管标记缺少合法的 source_fingerprint，已拒绝按 tag 静默删除入站 " + t + "，请重新确认"
        );
      }
      var actualFp = sha256HexUtf8(canonicalJSONString(ib));
      if (actualFp !== spec.source_fingerprint) {
        throw new Error(
          "接管标记与现有入站 " + t + " 的内容指纹不匹配，已拒绝静默删除，请重新确认"
        );
      }
      actuallyStrippedTags[t] = true;
    });
    output.inbounds = keptInbounds;
  }

  if (Object.keys(actuallyStrippedTags).length === 0) return;

  if (output.route && Array.isArray(output.route.rules)) {
    output.route.rules = output.route.rules.filter(function (rule) {
      if (!rule || typeof rule !== "object" || rule.inbound === undefined) return true;
      if (typeof rule.inbound === "string") {
        return !actuallyStrippedTags[rule.inbound.trim()];
      }
      if (Array.isArray(rule.inbound)) {
        var kept = rule.inbound.filter(function (x) {
          return typeof x !== "string" || !actuallyStrippedTags[x.trim()];
        });
        if (kept.length === 0) return false;
        rule.inbound = kept;
      }
      return true;
    });
  }
}

function buildManagedInboundObject(ep, certChainPath, certKeyPath) {
  var proto = String(ep.protocol || "").trim().toLowerCase();
  if (proto !== "trojan" && proto !== "vmess" && proto !== "hysteria2") {
    throw new Error("不支持的受管远程接入协议: " + proto);
  }
  var tag = String(ep.tag || "").trim();
  if (!isManagedRATag(tag)) {
    throw new Error("受管远程接入入站 tag 必须以 ra- 开头: " + tag);
  }
  var listen = String(ep.bind_address || "").trim();
  if (!listen || listen === "0.0.0.0" || listen === "::" || listen === "*") {
    throw new Error("受管远程接入入站禁止通配绑定地址: " + tag);
  }
  var listenPort = Number(ep.listen_port);
  if (!Number.isInteger(listenPort) || listenPort < 1 || listenPort > 65535) {
    throw new Error("受管远程接入入站端口无效: " + tag);
  }
  if (!certChainPath || !certKeyPath) {
    throw new Error("受管远程接入入站缺少 TLS 证书链或私钥路径: " + tag);
  }

  var users = [];
  (Array.isArray(ep.users) ? ep.users : []).forEach(function (u) {
    if (!u || typeof u !== "object") return;
    var uname = String(u.name || "").trim();
    var secret = String(u.secret || "").trim();
    if (!uname || !secret) return;
    if (proto === "vmess") {
      if (!isValidUUID(secret)) {
        throw new Error("受管 VMess 入站凭据必须为合法的 36 位 UUID (" + tag + ")");
      }
      users.push({ name: uname, uuid: secret, alterId: 0 });
    } else {
      users.push({ name: uname, password: secret });
    }
  });
  if (users.length === 0) {
    return null;
  }

  // Strict sing-box 1.12.25 & 1.14.9 intersection:
  // - Always TLS enabled with certificate_path & key_path
  // - Never emit removed legacy sniff / sniff_override_destination / sniff_timeout / domain_strategy
  // - Never emit trojan fallback / fallback_for_alpn
  // - Never emit hysteria2 masquerade / obfs / bandwidth / v1.14-only QUIC fields
  return {
    type: proto,
    tag: tag,
    listen: listen,
    listen_port: listenPort,
    users: users,
    tls: {
      enabled: true,
      certificate_path: certChainPath,
      key_path: certKeyPath,
    },
  };
}

function scopeNormalSniffRules(output, normalInboundTags) {
  if (!output.route || !Array.isArray(output.route.rules)) return;
  var scoped = [];
  output.route.rules.forEach(function (rule) {
    if (!rule || typeof rule !== "object" || rule.action !== "sniff") {
      scoped.push(rule);
      return;
    }
    var cloned = deepMerge({}, rule);
    if (cloned.inbound === undefined || cloned.inbound === null) {
      if (normalInboundTags.length === 0) {
        return; // Drop unscoped sniff rule when no normal inbounds exist so ra-* is never sniffed
      }
      cloned.inbound = normalInboundTags.slice();
      scoped.push(cloned);
      return;
    }
    var refs = Array.isArray(cloned.inbound) ? cloned.inbound : [cloned.inbound];
    var nonRa = refs.filter(function (t) {
      return typeof t === "string" && t.trim() && !isManagedRATag(t);
    });
    if (nonRa.length === 0) {
      return;
    }
    cloned.inbound = nonRa;
    scoped.push(cloned);
  });
  output.route.rules = scoped;
}

function assertManagedSingBoxACL(output, activeManagedSpecs, aclCount) {
  if (!output || !Array.isArray(output.inbounds) || !Array.isArray(output.outbounds) || !output.route || !Array.isArray(output.route.rules)) {
    throw new Error("受管远程接入后置校验失败：sing-box 结构不完整");
  }
  var outboundMap = Object.create(null);
  output.outbounds.forEach(function (ob) {
    if (ob && ob.tag) outboundMap[ob.tag] = ob;
  });
  var raLan = outboundMap[RA_LAN_OUTBOUND_TAG];
  if (!raLan || raLan.type !== "direct" || raLan.routing_mark !== RA_LAN_ROUTING_MARK) {
    throw new Error("受管远程接入后置校验失败：缺少合法的 ra-lan 直连出站或 routing_mark 异常");
  }
  var needsExit = activeManagedSpecs.some(function (ep) { return ep.scope === "lan_direct_exit"; });
  var raExit = outboundMap[RA_EXIT_OUTBOUND_TAG];
  if (needsExit) {
    if (!raExit || raExit.type !== "direct" || raExit.routing_mark !== RA_EXIT_ROUTING_MARK) {
      throw new Error("受管远程接入后置校验失败：缺少合法的 ra-exit 直连出站或 routing_mark 异常");
    }
  } else if (raExit) {
    throw new Error("受管远程接入后置校验失败：仅内网模式禁止生成 ra-exit 出站");
  }

  var forbiddenInboundFields = [
    "sniff",
    "sniff_override_destination",
    "sniff_timeout",
    "domain_strategy",
    "udp_disable_domain_unmapping",
    "fallback",
    "fallback_for_alpn",
    "masquerade",
    "obfs",
  ];
  var activeTags = activeManagedSpecs.map(function (ep) { return ep.tag; });
  var foundRaInbounds = Object.create(null);
  output.inbounds.forEach(function (ib) {
    if (!ib || !isManagedRATag(ib.tag)) return;
    foundRaInbounds[ib.tag] = ib;
    if (!Array.isArray(ib.users) || ib.users.length === 0) {
      throw new Error("受管远程接入后置校验失败：禁止空用户入站 " + ib.tag);
    }
    if (!ib.tls || ib.tls.enabled !== true || !ib.tls.certificate_path || !ib.tls.key_path) {
      throw new Error("受管远程接入后置校验失败：入站缺少完整 TLS 证书路径 " + ib.tag);
    }
    forbiddenInboundFields.forEach(function (field) {
      if (Object.prototype.hasOwnProperty.call(ib, field)) {
        throw new Error("受管远程接入后置校验失败：入站包含禁用字段 " + field + " (" + ib.tag + ")");
      }
    });
  });
  activeTags.forEach(function (tag) {
    if (!foundRaInbounds[tag]) {
      throw new Error("受管远程接入后置校验失败：受管入站缺失 " + tag);
    }
  });

  if (aclCount < 3 || output.route.rules.length < aclCount) {
    throw new Error("受管远程接入后置校验失败：ACL 规则集被截断");
  }
  var aclRules = output.route.rules.slice(0, aclCount);
  if (aclRules[0].action !== "reject" || !Array.isArray(aclRules[0].ip_cidr) || aclRules[0].ip_cidr.length === 0) {
    throw new Error("受管远程接入后置校验失败：第 1 条规则必须阻断受保护地址");
  }
  if (aclRules[1].action !== "reject" || !Array.isArray(aclRules[1].domain_regex) || aclRules[1].domain_regex.indexOf(".+") === -1) {
    throw new Error("受管远程接入后置校验失败：第 2 条规则必须阻断未验证域名目标");
  }
  var catchAll = aclRules[aclRules.length - 1];
  if (
    catchAll.action !== "reject" ||
    !Array.isArray(catchAll.inbound) ||
    !activeTags.every(function (t) { return catchAll.inbound.indexOf(t) !== -1; })
  ) {
    throw new Error("受管远程接入后置校验失败：末尾缺少覆盖全部受管入站的兜底 reject 规则");
  }
  aclRules.forEach(function (rule) {
    if (rule.outbound !== undefined) {
      if (rule.outbound !== RA_LAN_OUTBOUND_TAG && rule.outbound !== RA_EXIT_OUTBOUND_TAG) {
        throw new Error("受管远程接入后置校验失败：受管规则禁止路由至非受管出站 " + rule.outbound);
      }
      if (!outboundMap[rule.outbound]) {
        throw new Error("受管远程接入后置校验失败：引用了不存在的出站 " + rule.outbound);
      }
      if (rule.outbound === RA_EXIT_OUTBOUND_TAG) {
        if (!Array.isArray(rule.ip_cidr) || rule.ip_cidr.length === 0 || rule.ip_cidr.indexOf("0.0.0.0/0") !== -1 || rule.ip_cidr.indexOf("::/0") !== -1) {
          throw new Error("受管远程接入后置校验失败：ra-exit 禁止使用裸 0.0.0.0/0 或空前缀集");
        }
      }
    }
  });

  // Verify no rule AFTER the ACL block is an unscoped sniff or touches ra-* tags
  output.route.rules.slice(aclCount).forEach(function (rule) {
    if (!rule || typeof rule !== "object") return;
    if (rule.action === "sniff") {
      if (!rule.inbound || (Array.isArray(rule.inbound) && rule.inbound.length === 0)) {
        throw new Error("受管远程接入后置校验失败：检测到未限定入站的 sniff 规则");
      }
      var sRefs = Array.isArray(rule.inbound) ? rule.inbound : [rule.inbound];
      if (sRefs.some(isManagedRATag)) {
        throw new Error("受管远程接入后置校验失败：sniff 规则禁止作用于受管入站");
      }
    }
    if (isManagedRATag(rule.outbound)) {
      throw new Error("受管远程接入后置校验失败：普通路由规则禁止引用受管出站 " + rule.outbound);
    }
  });
}

function applyManagedRemoteAccessSingBox(output, raServer, resolvedCompat, degradations) {
  var rawEndpoints = Array.isArray(raServer.endpoints) ? raServer.endpoints : [];
  if (rawEndpoints.length === 0) {
    return;
  }

  var certChainPath = typeof raServer.cert_chain_path === "string" ? raServer.cert_chain_path.trim() : "";
  var certKeyPath = typeof raServer.cert_key_path === "string" ? raServer.cert_key_path.trim() : "";

  var existingInbounds = Array.isArray(output.inbounds) ? output.inbounds : [];
  var normalInboundTags = [];
  var existingTags = Object.create(null);
  existingInbounds.forEach(function (ib) {
    if (!ib || typeof ib !== "object") return;
    var t = typeof ib.tag === "string" ? ib.tag.trim() : "";
    if (!t) return;
    if (isManagedRATag(t)) {
      throw new Error("普通网关 overlay 禁止包含受管保留入站标签: " + t);
    }
    existingTags[t] = true;
    normalInboundTags.push(t);
  });

  var compatTags = Array.isArray(resolvedCompat && resolvedCompat.tags)
    ? resolvedCompat.tags.map(function (t) { return String(t || "").trim().toLowerCase(); })
    : [];
  var tagsKnown = Boolean(
    (resolvedCompat && resolvedCompat.tags_known === true) || compatTags.length > 0
  );
  var hasQuicTag = compatTags.indexOf("with_quic") !== -1;

  var activeManagedSpecs = [];
  var managedInbounds = [];
  rawEndpoints.forEach(function (ep) {
    if (!ep || typeof ep !== "object") return;
    var ib = buildManagedInboundObject(ep, certChainPath, certKeyPath);
    if (!ib) {
      // Zero valid non-revoked users -> NEVER emit inbound listener
      return;
    }
    if (existingTags[ib.tag]) {
      throw new Error("受管远程接入入站 tag 重复冲突: " + ib.tag);
    }
    if (ib.type === "hysteria2" && tagsKnown && !hasQuicTag) {
      if (Array.isArray(degradations)) {
        degradations.push({
          capability_id: "remote_access_hysteria2_quic",
          action: "block_with_warning",
          target: ib.tag,
          message:
            "目标网关 sing-box 缺少编译标签 with_quic，禁止启用 Hysteria2 受管远程接入入站 (" +
            ib.tag +
            ")",
        });
      }
    }
    existingTags[ib.tag] = true;
    managedInbounds.push(ib);
    activeManagedSpecs.push({
      id: String(ep.id || ""),
      tag: ib.tag,
      protocol: ib.type,
      bind_address: ib.listen,
      listen_port: ib.listen_port,
      family: String(ep.family || "ipv4"),
      scope: ep.scope === "lan_direct_exit" ? "lan_direct_exit" : "lan_only",
      lan_cidrs: Array.isArray(ep.lan_cidrs) ? ep.lan_cidrs.slice() : [],
      allowed_ports: Array.isArray(ep.allowed_ports) ? ep.allowed_ports.slice() : [],
      users: ib.users.map(function (u) { return u.name; }),
    });
  });

  if (managedInbounds.length === 0) {
    return;
  }

  // Scope any normal/adapter-generated sniff rules strictly to non-ra-* inbounds
  scopeNormalSniffRules(output, normalInboundTags);

  output.inbounds = existingInbounds.concat(managedInbounds);

  // Append dedicated direct outbounds with anti-loop preserving routing_mark
  var hasExitEndpoint = activeManagedSpecs.some(function (ep) {
    return ep.scope === "lan_direct_exit";
  });
  output.outbounds = Array.isArray(output.outbounds) ? output.outbounds : [];
  output.outbounds.push({
    type: "direct",
    tag: RA_LAN_OUTBOUND_TAG,
    routing_mark: RA_LAN_ROUTING_MARK,
  });
  if (hasExitEndpoint) {
    output.outbounds.push({
      type: "direct",
      tag: RA_EXIT_OUTBOUND_TAG,
      routing_mark: RA_EXIT_ROUTING_MARK,
    });
  }

  // Assemble protected addresses set (bind addresses + router/mgmt addresses + loopback/link-local/metadata/reserved/multicast)
  var protectedCidrs = [];
  var protectedSeen = Object.create(null);
  function addProtected(raw) {
    var c = ipLiteralToHostCidr(raw);
    if (c && !protectedSeen[c]) {
      protectedSeen[c] = true;
      protectedCidrs.push(c);
    }
  }
  activeManagedSpecs.forEach(function (ep) {
    addProtected(ep.bind_address);
  });
  if (Array.isArray(raServer.protected_cidrs)) {
    raServer.protected_cidrs.forEach(addProtected);
  }
  RA_BASE_PROTECTED_CIDRS.forEach(addProtected);

  var allRaTags = activeManagedSpecs.map(function (ep) { return ep.tag; });
  var aclRules = [];

  // Rule 1: Priority reject protected addresses (gateway bind, router/mgmt, loopback, link-local, metadata, reserved/multicast)
  aclRules.push({
    inbound: allRaTags.slice(),
    ip_cidr: protectedCidrs,
    action: "reject",
  });

  // Rule 2: Reject unverified domain targets (prevent DNS rebinding; Phase 1B enforces IP-literal destination decisions)
  aclRules.push({
    inbound: allRaTags.slice(),
    domain_regex: [".+"],
    action: "reject",
  });

  // Rule 3: Per-endpoint authorized LAN CIDR allow rules (separate ip_version 4 / 6)
  activeManagedSpecs.forEach(function (ep) {
    var v4Cidrs = [];
    var v6Cidrs = [];
    ep.lan_cidrs.forEach(function (c) {
      if (typeof c !== "string" || !c.trim()) return;
      if (c.indexOf(":") !== -1) v6Cidrs.push(c.trim());
      else v4Cidrs.push(c.trim());
    });
    var ports = ep.allowed_ports.filter(function (p) {
      return Number.isInteger(p) && p >= 1 && p <= 65535;
    });

    if (v4Cidrs.length > 0) {
      var r4 = {
        inbound: [ep.tag],
        auth_user: ep.users.slice(),
        ip_version: 4,
        ip_cidr: v4Cidrs,
        action: "route",
        outbound: RA_LAN_OUTBOUND_TAG,
      };
      if (ports.length > 0) r4.port = ports.slice();
      aclRules.push(r4);
    }
    if (v6Cidrs.length > 0) {
      var r6 = {
        inbound: [ep.tag],
        auth_user: ep.users.slice(),
        ip_version: 6,
        ip_cidr: v6Cidrs,
        action: "route",
        outbound: RA_LAN_OUTBOUND_TAG,
      };
      if (ports.length > 0) r6.port = ports.slice();
      aclRules.push(r6);
    }
  });

  // Rule 4: Per-endpoint lan_direct_exit rules (reject private first, then strict public unicast IPv4 prefixes -> ra-exit)
  if (hasExitEndpoint) {
    activeManagedSpecs.forEach(function (ep) {
      if (ep.scope !== "lan_direct_exit") return;
      aclRules.push({
        inbound: [ep.tag],
        ip_is_private: true,
        action: "reject",
      });
      var publicV4 = computePublicUnicastV4Cidrs(protectedCidrs);
      aclRules.push({
        inbound: [ep.tag],
        auth_user: ep.users.slice(),
        ip_version: 4,
        ip_cidr: publicV4,
        action: "route",
        outbound: RA_EXIT_OUTBOUND_TAG,
      });
    });
  }

  // Rule 5: Permanent catch-all reject for all managed inbounds
  aclRules.push({
    inbound: allRaTags.slice(),
    action: "reject",
  });

  output.route = output.route || {};
  output.route.rules = aclRules.concat(Array.isArray(output.route.rules) ? output.route.rules : []);

  // Mandatory post-generation integrity & ordering assertion
  assertManagedSingBoxACL(output, activeManagedSpecs, aclRules.length);
}

function parseSingSSPluginOpts(pluginName, optsStr) {
  var low = String(pluginName || "").trim().toLowerCase();
  if (!low) return null;
  var kv = {};
  if (typeof optsStr === "string" && optsStr.trim()) {
    optsStr.split(";").forEach(function (part) {
      var trimmed = part.trim();
      if (!trimmed) return;
      var eq = trimmed.indexOf("=");
      if (eq === -1) {
        kv[trimmed] = true;
      } else {
        kv[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
      }
    });
  }
  if (low === "obfs-local" || low === "simple-obfs" || low === "obfs") {
    var obfsOpts = {};
    if (kv.obfs) obfsOpts.mode = kv.obfs;
    if (kv["obfs-host"]) obfsOpts.host = kv["obfs-host"];
    return { plugin: "obfs", opts: obfsOpts };
  }
  if (low === "v2ray-plugin") {
    var v2Opts = { mode: kv.mode || "websocket" };
    if (kv.tls) v2Opts.tls = true;
    if (kv.host) v2Opts.host = kv.host;
    if (kv.path) v2Opts.path = kv.path;
    if (kv.mux === "0" || kv.mux === "false") v2Opts.mux = false;
    if (kv["skip-cert-verify"] === "true" || kv["skip-cert-verify"] === true) {
      v2Opts["skip-cert-verify"] = true;
    }
    return { plugin: "v2ray-plugin", opts: v2Opts };
  }
  return { plugin: low, opts: kv };
}

function singNodeToClashProxy(node) {
  if (!node || !node.type || !node.server || !node.server_port) {
    return null;
  }
  var proxy = {};
  proxy.name = node.tag;
  proxy.server = node.server;
  proxy.port = node.server_port;

  var nodeType = String(node.type || "").toLowerCase();

  if (nodeType === "shadowsocks") {
    proxy.type = "ss";
    proxy.cipher = node.method || "aes-256-gcm";
    proxy.password = node.password || "";
    proxy.udp = true;
    if (node.plugin) {
      var parsedPlugin = parseSingSSPluginOpts(node.plugin, node.plugin_opts || "");
      if (parsedPlugin && parsedPlugin.plugin) {
        proxy.plugin = parsedPlugin.plugin;
        if (parsedPlugin.opts && Object.keys(parsedPlugin.opts).length) {
          proxy["plugin-opts"] = parsedPlugin.opts;
        }
      }
    }
  } else if (nodeType === "vmess") {
    proxy.type = "vmess";
    proxy.uuid = node.uuid || "";
    proxy.alterId = typeof node.alter_id === "number" ? node.alter_id : 0;
    proxy.cipher = node.security || "auto";
    proxy.udp = true;
    if (node.tls && node.tls.enabled) {
      proxy.tls = true;
      if (node.tls.server_name) proxy.servername = node.tls.server_name;
      if (node.tls.insecure) proxy["skip-cert-verify"] = true;
      if (Array.isArray(node.tls.alpn) && node.tls.alpn.length) {
        proxy.alpn = node.tls.alpn;
      }
      if (node.tls.utls && node.tls.utls.fingerprint) {
        proxy["client-fingerprint"] = node.tls.utls.fingerprint;
      }
    }
    if (node.transport) {
      if (node.transport.type === "ws") {
        proxy.network = "ws";
        var wsOpts = {};
        if (node.transport.path) wsOpts.path = node.transport.path;
        if (node.transport.headers) wsOpts.headers = node.transport.headers;
        if (Object.keys(wsOpts).length) proxy["ws-opts"] = wsOpts;
      } else if (node.transport.type === "grpc") {
        proxy.network = "grpc";
        var grpcOpts = {};
        if (node.transport.service_name) {
          grpcOpts["grpc-service-name"] = node.transport.service_name;
        }
        if (Object.keys(grpcOpts).length) proxy["grpc-opts"] = grpcOpts;
      }
    }
  } else if (nodeType === "trojan") {
    proxy.type = "trojan";
    proxy.password = node.password || "";
    proxy.udp = true;
    if (node.tls) {
      if (node.tls.server_name) proxy.sni = node.tls.server_name;
      if (node.tls.insecure) proxy["skip-cert-verify"] = true;
      if (Array.isArray(node.tls.alpn) && node.tls.alpn.length) {
        proxy.alpn = node.tls.alpn;
      }
      if (node.tls.utls && node.tls.utls.fingerprint) {
        proxy["client-fingerprint"] = node.tls.utls.fingerprint;
      }
    }
    if (node.transport) {
      if (node.transport.type === "ws") {
        proxy.network = "ws";
        var trojanWsOpts = {};
        if (node.transport.path) trojanWsOpts.path = node.transport.path;
        if (node.transport.headers)
          trojanWsOpts.headers = node.transport.headers;
        if (Object.keys(trojanWsOpts).length) proxy["ws-opts"] = trojanWsOpts;
      } else if (node.transport.type === "grpc") {
        proxy.network = "grpc";
        var trojanGrpcOpts = {};
        if (node.transport.service_name) {
          trojanGrpcOpts["grpc-service-name"] = node.transport.service_name;
        }
        if (Object.keys(trojanGrpcOpts).length)
          proxy["grpc-opts"] = trojanGrpcOpts;
      }
    }
  } else if (nodeType === "vless") {
    proxy.type = "vless";
    proxy.uuid = node.uuid || "";
    proxy.udp = true;
    if (node.flow) proxy.flow = node.flow;
    if (node.tls && node.tls.enabled) {
      proxy.tls = true;
      if (node.tls.server_name) proxy.servername = node.tls.server_name;
      if (node.tls.insecure) proxy["skip-cert-verify"] = true;
      if (Array.isArray(node.tls.alpn) && node.tls.alpn.length) {
        proxy.alpn = node.tls.alpn;
      }
      if (node.tls.reality && node.tls.reality.enabled) {
        var realityOpts = {};
        if (node.tls.reality.public_key) {
          realityOpts["public-key"] = node.tls.reality.public_key;
        }
        if (node.tls.reality.short_id) {
          realityOpts["short-id"] = node.tls.reality.short_id;
        }
        if (Object.keys(realityOpts).length) {
          proxy["reality-opts"] = realityOpts;
        }
      }
      if (node.tls.utls && node.tls.utls.fingerprint) {
        proxy["client-fingerprint"] = node.tls.utls.fingerprint;
      }
    }
    if (node.transport) {
      if (node.transport.type === "ws") {
        proxy.network = "ws";
        var vlessWsOpts = {};
        if (node.transport.path) vlessWsOpts.path = node.transport.path;
        if (node.transport.headers)
          vlessWsOpts.headers = node.transport.headers;
        if (Object.keys(vlessWsOpts).length) proxy["ws-opts"] = vlessWsOpts;
      } else if (node.transport.type === "grpc") {
        proxy.network = "grpc";
        var vlessGrpcOpts = {};
        if (node.transport.service_name) {
          vlessGrpcOpts["grpc-service-name"] = node.transport.service_name;
        }
        if (Object.keys(vlessGrpcOpts).length)
          proxy["grpc-opts"] = vlessGrpcOpts;
      }
    }
  } else if (nodeType === "hysteria2") {
    proxy.type = "hysteria2";
    if (node._tls_pin_sha256) proxy.fingerprint = node._tls_pin_sha256;
    proxy.password = node.password || "";
    proxy.udp = true;
    if (node.tls) {
      if (node.tls.server_name) proxy.sni = node.tls.server_name;
      if (node.tls.insecure) proxy["skip-cert-verify"] = true;
      if (Array.isArray(node.tls.alpn) && node.tls.alpn.length) {
        proxy.alpn = node.tls.alpn;
      }
    }
    if (node.obfs && node.obfs.type) {
      proxy.obfs = node.obfs.type;
      if (node.obfs.password) proxy["obfs-password"] = node.obfs.password;
    }
    if (Array.isArray(node.server_ports) && node.server_ports.length) {
      proxy.ports = node.server_ports
        .map(function (p) {
          return String(p).replace(/:/g, "-");
        })
        .join(",");
    }
    if (typeof node.up_mbps === "number" && node.up_mbps > 0) {
      proxy.up = String(node.up_mbps) + " Mbps";
    }
    if (typeof node.down_mbps === "number" && node.down_mbps > 0) {
      proxy.down = String(node.down_mbps) + " Mbps";
    }
  } else if (nodeType === "tuic") {
    proxy.type = "tuic";
    proxy.uuid = node.uuid || "";
    if (node.password) proxy.password = node.password;
    proxy.udp = true;
    if (node.tls) {
      if (node.tls.server_name) proxy.sni = node.tls.server_name;
      if (node.tls.insecure) proxy["skip-cert-verify"] = true;
      if (node.tls.disable_sni) proxy["disable-sni"] = true;
      if (Array.isArray(node.tls.alpn) && node.tls.alpn.length) {
        proxy.alpn = node.tls.alpn;
      }
    }
    if (node.congestion_control) {
      proxy["congestion-controller"] = String(node.congestion_control).replace(/_/g, "-");
    }
    if (node.udp_relay_mode) {
      proxy["udp-relay-mode"] = node.udp_relay_mode;
    }
  } else if (nodeType === "anytls") {
    proxy.type = "anytls";
    proxy.password = node.password || "";
    proxy.udp = true;
    if (node.tls) {
      if (node.tls.server_name) proxy.sni = node.tls.server_name;
      if (node.tls.insecure) proxy["skip-cert-verify"] = true;
      if (Array.isArray(node.tls.alpn) && node.tls.alpn.length) {
        proxy.alpn = node.tls.alpn;
      }
      if (node.tls.utls && node.tls.utls.fingerprint) {
        proxy["client-fingerprint"] = node.tls.utls.fingerprint;
      }
    }
    if (node.idle_session_check_interval) {
      proxy["idle-session-check-interval"] = parseDurationSeconds(node.idle_session_check_interval, 30);
    }
    if (node.idle_session_timeout) {
      proxy["idle-session-timeout"] = parseDurationSeconds(node.idle_session_timeout, 30);
    }
    if (typeof node.min_idle_session === "number") {
      proxy["min-idle-session"] = node.min_idle_session;
    }
  } else {
    // Unknown outbound type: cleanly exclude from Mihomo/Clash instead of emitting a broken proxy
    return null;
  }

  var detour = normalizeDetour(node.detour);
  if (detour) {
    proxy["dialer-proxy"] = detour;
  }

  return proxy;
}

function normalizeClashGroupType(type) {
  return type === "urltest" ? "url-test" : "select";
}

function overlayRuleToPolicyLine(rule) {
  if (!rule || !rule.type || !rule.outbound) {
    return "";
  }
  if (rule.type === "domain" && rule.value) {
    return "DOMAIN," + rule.value + "," + rule.outbound;
  }
  if (rule.type === "domain-suffix" && rule.value) {
    return "DOMAIN-SUFFIX," + rule.value + "," + rule.outbound;
  }
  if (rule.type === "ip-cidr" && rule.cidr) {
    return (
      "IP-CIDR," +
      rule.cidr +
      "," +
      rule.outbound +
      (rule.no_resolve ? ",no-resolve" : "")
    );
  }
  return "";
}

function managedRemoteAccessRuleToPolicyLine(rule) {
  if (!rule || !rule.type || !rule.outbound) {
    return "";
  }
  if (rule.type === "domain" && rule.value) {
    return "DOMAIN," + rule.value + "," + rule.outbound;
  }
  if (rule.type === "domain-suffix" && rule.value) {
    return "DOMAIN-SUFFIX," + rule.value + "," + rule.outbound;
  }
  if ((rule.type === "ip-cidr" || rule.type === "ip-cidr6") && rule.cidr) {
    var cidr = String(rule.cidr).trim();
    var ruleKind =
      rule.type === "ip-cidr6" || cidr.indexOf(":") !== -1 ? "IP-CIDR6" : "IP-CIDR";
    return (
      ruleKind +
      "," +
      cidr +
      "," +
      rule.outbound +
      (rule.no_resolve ? ",no-resolve" : "")
    );
  }
  return "";
}

function formatClashDNSServer(entry) {
  if (!entry) return "";
  if (typeof entry === "string") return entry.trim();
  var server = entry.server ? String(entry.server).trim() : "";
  if (!server) return "";
  var type = entry.type ? String(entry.type).toLowerCase() : "";
  if (type === "https") {
    if (server.indexOf("https://") === 0) return server;
    var path = entry.path ? String(entry.path) : "/dns-query";
    if (path.charAt(0) !== "/") path = "/" + path;
    return "https://" + server + path;
  }
  if (type === "tls") {
    if (server.indexOf("tls://") === 0) return server;
    return "tls://" + server;
  }
  return server;
}

function pushUnique(list, item) {
  if (item && list.indexOf(item) === -1) {
    list.push(item);
  }
}

function isIPv4Literal(value) {
  return typeof value === "string" && /^\d{1,3}(\.\d{1,3}){3}$/.test(value.trim());
}

function buildClashDNS(dnsConfig) {
  var cfg = dnsConfig && typeof dnsConfig === "object" ? dnsConfig : {};
  var serverMap = cfg.servers && typeof cfg.servers === "object" ? cfg.servers : {};

  // Plain-IP bootstrap resolvers for DoH hostnames (e.g. dns.alidns.com)
  var defaultNameserver = [];
  if (serverMap.local && isIPv4Literal(serverMap.local.server)) {
    pushUnique(defaultNameserver, String(serverMap.local.server).trim());
  }
  pushUnique(defaultNameserver, "223.5.5.5");
  pushUnique(defaultNameserver, "119.29.29.29");

  // Reliable domestic resolvers for normal queries & proxy node hostname resolution
  var nameserver = [];
  ["local", "public"].forEach(function (name) {
    pushUnique(nameserver, formatClashDNSServer(serverMap[name]));
  });
  if (nameserver.length === 0) {
    nameserver = ["223.5.5.5", "https://dns.alidns.com/dns-query"];
  }
  var proxyServerNameserver = nameserver.slice();

  // Foreign fallback over DoH (never plaintext UDP 8.8.8.8)
  var fallback = [];
  if (serverMap.foreign) {
    var foreignType = serverMap.foreign.type
      ? String(serverMap.foreign.type).toLowerCase()
      : "";
    var foreignServer = serverMap.foreign.server
      ? String(serverMap.foreign.server).trim()
      : "";
    if (foreignType === "https" || foreignType === "tls") {
      pushUnique(fallback, formatClashDNSServer(serverMap.foreign));
    } else if (foreignServer) {
      pushUnique(fallback, "https://" + foreignServer + "/dns-query");
    }
  }
  pushUnique(fallback, "https://8.8.8.8/dns-query");
  pushUnique(fallback, "https://1.1.1.1/dns-query");

  return {
    enable: true,
    ipv6: false,
    "enhanced-mode": "fake-ip",
    "default-nameserver": defaultNameserver,
    "proxy-server-nameserver": proxyServerNameserver,
    nameserver: nameserver,
    fallback: fallback,
  };
}

function generateClash(config, proxies, clientOverlay) {
  var settings = (config && config.settings) || {};
  var ghProxy = settings.gh_proxy || "";
  var rawProxyList = Array.isArray(proxies) ? proxies : [];
  var overlay =
    clientOverlay && typeof clientOverlay === "object" ? deepMerge({}, clientOverlay) : {};
  var overlayGroups = Array.isArray(overlay.groups) ? overlay.groups : [];
  var overlayRulesPrepend = Array.isArray(overlay.rules_prepend)
    ? overlay.rules_prepend
    : [];
  var candidateNodes = rawProxyList.filter(function (n) {
    return !!singNodeToClashProxy(n);
  });
  var proxyList = resolveClientProxies("clash", config, candidateNodes, overlay);
  var overlayNodes = overlay.nodes && Array.isArray(overlay.nodes.clash) ? overlay.nodes.clash : [];
  var clashProxies = [];
  var proxyNames = [];
  proxyList.forEach(function (n) {
    var converted = singNodeToClashProxy(n);
    if (converted) {
      clashProxies.push(converted);
      proxyNames.push(converted.name);
    }
  });
  overlayNodes.forEach(function (node) {
    clashProxies.push(deepMerge({}, node));
  });

  var regions = Array.isArray(config.regions) ? config.regions : [];
  var normalRegions = regions.filter(function (r) {
    return r.id !== "🐸 手动选择" && r.id !== "♻️ 自动选择";
  });

  var activeRegionIds = {};
  var proxyGroups = [];

  normalRegions.forEach(function (region) {
    var regex = compileFilterRegExp(region.filter || ".*", /.*/);
    var matched = orderByPrefer(
      proxyList.filter(function (node) {
        return node.detour !== region.id && regex.test(node.tag);
      }).map(function (node) { return node.tag; }),
      region,
    );
    if (matched.length === 0) {
      return;
    }

    activeRegionIds[region.id] = true;

    var group = {
      name: region.id,
      type: normalizeClashGroupType(region.type),
      proxies: matched,
    };
    if (region.type === "fallback") {
      group.type = "fallback";
      group.url = "http://www.gstatic.com/generate_204";
      group.interval = regionProbeSeconds(region);
    }
    if (group.type === "url-test") {
      group.url = "http://www.gstatic.com/generate_204";
      group.interval = parseDurationSeconds(region.interval || "10m", 600);
      group.tolerance =
        typeof region.tolerance === "number" ? region.tolerance : 100;
    }
    proxyGroups.push(group);
  });

  var regionProxyGroups = proxyGroups.slice();
  var clashBaseKnown = {
    DIRECT: true,
    REJECT: true,
    "REJECT-DROP": true,
    "🐸 手动选择": true,
    "♻️ 自动选择": true,
    "🍃 延迟辅助": true,
    GLOBAL: true,
    "🎯 全球直连": true,
  };
  clashProxies.forEach(function (p) {
    if (p && p.name) {
      clashBaseKnown[p.name] = true;
    }
  });
  Object.keys(activeRegionIds).forEach(function (id) {
    clashBaseKnown[id] = true;
  });

  var clashCandidateGroups = [];
  (config.groups || []).forEach(function (group) {
    if (!group || !group.id) return;
    clashCandidateGroups.push({
      id: group.id,
      kind: "service",
      isSubnet: false,
      children: Array.isArray(group.children) ? group.children.slice() : [],
      raw: group,
    });
  });
  overlayGroups.forEach(function (group) {
    if (!group || !group.id) return;
    clashCandidateGroups.push({
      id: group.id,
      kind: "overlay",
      isSubnet: false,
      children: Array.isArray(group.children) ? group.children.slice() : [],
      raw: group,
    });
  });

  var resolvedClashGroups = prunePolicyGroups(
    clashCandidateGroups,
    clashBaseKnown,
  );
  var activeServiceIds = {};
  var serviceProxyGroups = [];
  var resolvedOverlayGroups = [];
  resolvedClashGroups.forEach(function (entry) {
    var group = entry.raw;
    if (entry.kind === "service") {
      activeServiceIds[group.id] = true;
      serviceProxyGroups.push({
        name: group.id,
        type: normalizeClashGroupType(group.type),
        proxies: entry.children,
      });
    } else if (entry.kind === "overlay") {
      var item = {
        name: group.id,
        type: normalizeClashGroupType(group.type),
        proxies: entry.children,
      };
      if (group.type === "fallback") {
        item.type = "fallback";
        item.url = group.url || "http://www.gstatic.com/generate_204";
        item.interval = parseDurationSeconds(group.interval || "60s", 60);
      }
      if (item.type === "url-test") {
        item.url = "http://www.gstatic.com/generate_204";
        item.interval = parseDurationSeconds(group.interval || "10m", 600);
        item.tolerance =
          typeof group.tolerance === "number" ? group.tolerance : 100;
      }
      resolvedOverlayGroups.push(item);
    }
  });

  proxyGroups = regionProxyGroups.concat(serviceProxyGroups);

  proxyGroups.push({
    name: "🐸 手动选择",
    type: "select",
    proxies: proxyNames.length ? proxyNames.slice() : ["DIRECT"],
  });

  proxyGroups.push({
    name: "♻️ 自动选择",
    type: "url-test",
    proxies: proxyNames.length ? proxyNames.slice() : ["DIRECT"],
    url: "http://www.gstatic.com/generate_204",
    interval: 600,
    tolerance: 100,
  });

  proxyGroups.push({
    name: "🍃 延迟辅助",
    type: "url-test",
    proxies: activeServiceIds["🚀 默认代理"]
      ? ["🚀 默认代理", "DIRECT"]
      : ["DIRECT"],
    url: "http://www.gstatic.com/generate_204",
    interval: 300,
    tolerance: 50,
  });

  proxyGroups.push({
    name: "GLOBAL",
    type: "select",
    proxies: proxyNames.length ? proxyNames.slice() : ["DIRECT"],
  });

  proxyGroups.push({
    name: "🎯 全球直连",
    type: "select",
    proxies: ["DIRECT"],
  });

  resolvedOverlayGroups.forEach(function (item) {
    proxyGroups.push(item);
  });

  var finalClashKnown = {
    DIRECT: true,
    REJECT: true,
    "REJECT-DROP": true,
    PASS: true,
  };
  clashProxies.forEach(function (p) {
    if (p && p.name) finalClashKnown[p.name] = true;
  });
  proxyGroups.forEach(function (g) {
    if (g && g.name) finalClashKnown[g.name] = true;
  });

  var configRules = Array.isArray(config.rules) ? config.rules : [];
  var ruleProviders = {};
  configRules.forEach(function (rule) {
    if (!finalClashKnown[rule.outbound]) {
      return;
    }
    var tag = getRuleTag(rule);
    var resolved = resolveRulesetURL(rule, "clash", ghProxy);
    if (resolved.kind !== "remote") {
      return;
    }
    var behavior = "classical";
    if (rule.type === "geosite") behavior = "domain";
    if (rule.type === "geoip" || rule.type === "geoip-lite")
      behavior = "ipcidr";
    if (rule.behavior) behavior = rule.behavior;
    var provider = {
      type: "http",
      behavior: behavior,
      url: resolved.url,
      path: "./ruleset/" + tag + (rule.format === "mrs" ? ".mrs" : ".yaml"),
      interval: 86400,
    };
    if (rule.format) provider.format = rule.format;
    ruleProviders[tag] = provider;
  });

  var rules = [];
  var raRulesPrepend = Array.isArray(overlay._ra_rules_prepend)
    ? overlay._ra_rules_prepend
    : [];
  var seenManagedClashRules = Object.create(null);
  raRulesPrepend.forEach(function (rule) {
    if (!rule || !rule.outbound || !finalClashKnown[rule.outbound]) {
      return;
    }
    var line = managedRemoteAccessRuleToPolicyLine(rule);
    if (line && !seenManagedClashRules[line]) {
      seenManagedClashRules[line] = true;
      rules.push(line);
    }
  });
  overlayRulesPrepend.forEach(function (rule) {
    if (!rule || !rule.outbound || !finalClashKnown[rule.outbound]) {
      return;
    }
    var line = overlayRuleToPolicyLine(rule);
    if (line && !(raRulesPrepend.length > 0 && seenManagedClashRules[line])) {
      rules.push(line);
    }
  });
  configRules.forEach(function (rule) {
    if (!finalClashKnown[rule.outbound]) {
      return;
    }
    var tag = getRuleTag(rule);
    var resolved = resolveRulesetURL(rule, "clash", ghProxy);
    if (resolved.kind === "inline") {
      rules = rules.concat(buildInlineRules(resolved, rule.outbound));
      return;
    }
    if (resolved.kind === "remote") {
      var isIP =
        rule.type === "geoip" ||
        rule.type === "geoip-lite" ||
        rule.behavior === "ipcidr";
      rules.push(
        "RULE-SET," + tag + "," + rule.outbound + (isIP ? ",no-resolve" : ""),
      );
    }
  });
  rules.push("GEOIP,CN,DIRECT,no-resolve");
  var rawClashFinal = config.final || "🐠 漏网之鱼";
  var resolvedClashFinal = finalClashKnown[rawClashFinal]
    ? rawClashFinal
    : finalClashKnown["🚀 默认代理"]
      ? "🚀 默认代理"
      : "DIRECT";
  rules.push("MATCH," + resolvedClashFinal);

  return {
    "mixed-port": 7890,
    "allow-lan": true,
    mode: "rule",
    "log-level": "info",
    "external-controller": "127.0.0.1:9090",
    "unified-delay": true,
    proxies: clashProxies,
    "proxy-groups": proxyGroups,
    "rule-providers": ruleProviders,
    rules: rules,
    dns: buildClashDNS(config.dns),
  };
}

var SURGE_SUPPORTED_SS2022_METHODS = {
  "2022-blake3-aes-128-gcm": true,
  "2022-blake3-aes-256-gcm": true,
};

function isSurgeCompatible(node) {
  if (!node || typeof node !== "object") {
    return false;
  }
  var t = String(node.type || "").trim().toLowerCase();
  var server = String(node.server || "").trim();
  var rawPort = node.server_port;
  var port;
  if (typeof rawPort === "number") {
    port = rawPort;
  } else if (typeof rawPort === "string") {
    var trimmedPort = rawPort.trim();
    if (!/^[0-9]+$/.test(trimmedPort)) {
      return false;
    }
    port = Number(trimmedPort);
  } else {
    return false;
  }
  if (!t || !server || !Number.isInteger(port) || port < 1 || port > 65535) {
    return false;
  }
  var trType = node.transport && node.transport.type ? String(node.transport.type).trim().toLowerCase() : "";
  if (t === "trojan") {
    return trType === "" || trType === "ws";
  }
  if (t === "vmess") {
    return trType === "" || trType === "ws";
  }
  if (t === "shadowsocks") {
    var method = String(node.method || "").trim().toLowerCase();
    if (method.indexOf("2022-") === 0 && !SURGE_SUPPORTED_SS2022_METHODS[method]) return false;
    var plugin = String(node.plugin || "").trim().toLowerCase();
    return plugin === "" || plugin === "obfs-local" || plugin === "simple-obfs" || plugin === "obfs";
  }
  if (t === "hysteria2") {
    return !node._tls_pin_sha256 && !(node.obfs && String(node.obfs.type || "").trim());
  }
  if (t === "anytls") {
    return true;
  }
  return false;
}

function appendSurgeWsParams(parts, transport) {
  if (!transport || transport.type !== "ws") return;
  parts.push("ws=true");
  if (transport.path) parts.push("ws-path=" + transport.path);
  var hostHdr = transport.headers && (transport.headers.Host || transport.headers.host);
  if (hostHdr) parts.push("ws-headers=Host:" + hostHdr);
}

function singNodeToSurgeLine(node) {
  if (!isSurgeCompatible(node)) {
    return null;
  }
  var name = node.tag;
  var type = String(node.type || "").toLowerCase();
  var portStr = String(Number(node.server_port));
  var parts = [];
  if (type === "shadowsocks") {
    parts.push("ss", node.server, portStr);
    parts.push("encrypt-method=" + (node.method || "aes-256-gcm"));
    parts.push("password=" + (node.password || ""));
    parts.push("udp-relay=true");
    if (node.plugin) {
      var parsedObfs = parseSingSSPluginOpts(node.plugin, node.plugin_opts || "");
      if (parsedObfs && parsedObfs.plugin === "obfs" && parsedObfs.opts) {
        if (parsedObfs.opts.mode) parts.push("obfs=" + parsedObfs.opts.mode);
        if (parsedObfs.opts.host) parts.push("obfs-host=" + parsedObfs.opts.host);
      }
    }
  } else if (type === "trojan") {
    parts.push("trojan", node.server, portStr);
    parts.push("password=" + (node.password || ""));
    parts.push("skip-cert-verify=" + (node.tls && node.tls.insecure ? "true" : "false"));
    if (node.tls && node.tls.server_name) {
      parts.push("sni=" + node.tls.server_name);
    }
    appendSurgeWsParams(parts, node.transport);
  } else if (type === "vmess") {
    parts.push("vmess", node.server, portStr);
    parts.push("username=" + (node.uuid || ""));
    parts.push("vmess-aead=true");
    if (node.tls && node.tls.enabled) {
      parts.push("tls=true");
      if (node.tls.server_name) parts.push("sni=" + node.tls.server_name);
      if (node.tls.insecure) parts.push("skip-cert-verify=true");
    }
    appendSurgeWsParams(parts, node.transport);
  } else if (type === "hysteria2") {
    parts.push("hysteria2", node.server, portStr);
    parts.push("password=" + (node.password || ""));
    if (node.tls && node.tls.server_name) parts.push("sni=" + node.tls.server_name);
    if (node.tls && node.tls.insecure) parts.push("skip-cert-verify=true");
    if (typeof node.down_mbps === "number" && node.down_mbps > 0) {
      parts.push("download-bandwidth=" + node.down_mbps);
    }
  } else if (type === "anytls") {
    parts.push("anytls", node.server, portStr);
    parts.push("password=" + (node.password || ""));
    if (node.tls && node.tls.server_name) parts.push("sni=" + node.tls.server_name);
    if (node.tls && node.tls.insecure) parts.push("skip-cert-verify=true");
  } else {
    return null;
  }
  var detour = normalizeDetour(node.detour);
  if (detour) {
    parts.push("underlying-proxy=" + detour);
  }
  return name + " = " + parts.join(", ");
}

// Surge refuses the whole profile if a rule or underlying-proxy points at an undefined policy
// (e.g. a region group that has no Surge-compatible nodes). Prune invalid chains and groups to a
// fixed point, then comment out rules pointing at unknown policies.
function dropSurgeRulesWithUnknownPolicy(lines) {
  var builtin = ["DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP", "REJECT-NO-DROP"];
  var current = lines.slice();

  while (true) {
    var knownProxies = {};
    var knownGroups = {};
    var known = {};
    builtin.forEach(function (n) { known[n] = true; });
    var section = "";
    current.forEach(function (line) {
      var trimmed = line.trim();
      var m = /^\[(.+)\]$/.exec(trimmed);
      if (m) { section = m[1]; return; }
      if (!trimmed || trimmed.charAt(0) === "#" || trimmed.charAt(0) === ";") return;
      var eqIdx = line.indexOf(" = ");
      if (eqIdx <= 0) eqIdx = line.indexOf("=");
      if (eqIdx <= 0) return;
      var entryName = line.slice(0, eqIdx).trim();
      if (!entryName) return;
      if (section === "Proxy") {
        knownProxies[entryName] = true;
        known[entryName] = true;
      } else if (section === "Proxy Group") {
        knownGroups[entryName] = true;
        known[entryName] = true;
      }
    });

    var changed = false;
    section = "";
    current = current.map(function (line) {
      var trimmed = line.trim();
      var m = /^\[(.+)\]$/.exec(trimmed);
      if (m) { section = m[1]; return line; }
      if (!trimmed || trimmed.charAt(0) === "#" || trimmed.charAt(0) === ";") return line;
      if (section === "Proxy") {
        var meta = parseSurgeProxyLineMeta(line);
        if (meta && meta.hasRawDetour) {
          var target = meta.detour;
          if (
            !target ||
            target === meta.name ||
            target === "COMPATIBLE" ||
            (!knownProxies[target] && !knownGroups[target])
          ) {
            changed = true;
            return "# [skipped: underlying-proxy '" + target + "' not available in Surge] " + line;
          }
        }
        return line;
      }
      if (section === "Proxy Group") {
        var gMeta = parseSurgeGroupLineMeta(line);
        if (!gMeta || gMeta.isSubnet) return line;
        var keptMembers = gMeta.children.filter(function (x) {
          return x !== gMeta.id && !!known[x];
        });
        if (keptMembers.length === gMeta.children.length) {
          if (keptMembers.length === 0 && !gMeta.hasDynamicSelector) {
            changed = true;
            return "# [skipped: no available members] " + line;
          }
          return line;
        }
        changed = true;
        if (keptMembers.length === 0 && !gMeta.hasDynamicSelector) {
          return "# [skipped: no available members] " + line;
        }
        return (
          gMeta.id +
          " = " +
          [gMeta.groupType].concat(keptMembers, gMeta.options).join(", ")
        );
      }
      return line;
    });

    if (!changed) {
      break;
    }
  }

  var finalKnown = {};
  builtin.forEach(function (n) { finalKnown[n] = true; });
  var sec = "";
  current.forEach(function (line) {
    var trimmed = line.trim();
    var m = /^\[(.+)\]$/.exec(trimmed);
    if (m) { sec = m[1]; return; }
    if (!trimmed || trimmed.charAt(0) === "#" || trimmed.charAt(0) === ";") return;
    if (sec === "Proxy" || sec === "Proxy Group") {
      var eqIdx = line.indexOf(" = ");
      if (eqIdx <= 0) eqIdx = line.indexOf("=");
      if (eqIdx > 0) {
        finalKnown[line.slice(0, eqIdx).trim()] = true;
      }
    }
  });

  sec = "";
  return current.map(function (line) {
    var trimmed = line.trim();
    var m = /^\[(.+)\]$/.exec(trimmed);
    if (m) { sec = m[1]; return line; }
    if (sec !== "Rule" || !trimmed || trimmed.charAt(0) === "#") return line;
    var parts = line.split(",");
    var policy = (parts[0] === "FINAL" ? parts[1] : parts[2]) || "";
    policy = policy.trim();
    if (policy && !finalKnown[policy]) {
      return "# [skipped: policy '" + policy + "' not available in Surge] " + line;
    }
    return line;
  });
}

function generateSurge(config, proxies, clientOverlay) {
  var settings = (config && config.settings) || {};
  var ghProxy = settings.gh_proxy || "";
  var overlay =
    clientOverlay && typeof clientOverlay === "object" ? deepMerge({}, clientOverlay) : {};
  var candidateNodes = (Array.isArray(proxies) ? proxies : []).filter(isSurgeCompatible);
  var proxyList = resolveClientProxies("surge", config, candidateNodes, overlay);
  var surgeExtra =
    overlay.surge && typeof overlay.surge === "object" ? overlay.surge : {};
  var overlayGroups = Array.isArray(overlay.groups) ? overlay.groups : [];
  var overlayRulesPrepend = Array.isArray(overlay.rules_prepend)
    ? overlay.rules_prepend
    : [];
  var surgeNodes =
    overlay.nodes && Array.isArray(overlay.nodes.surge)
      ? overlay.nodes.surge
      : [];
  var surgeGroupOverrides =
    overlay.group_overrides &&
    overlay.group_overrides.surge &&
    typeof overlay.group_overrides.surge === "object"
      ? overlay.group_overrides.surge
      : {};
  var proxyNames = proxyList.map(function (p) {
    return p.tag;
  });

  var lines = [];
  lines.push("[General]");
  if (
    surgeExtra.general_extra &&
    typeof surgeExtra.general_extra === "object"
  ) {
    Object.keys(surgeExtra.general_extra).forEach(function (key) {
      lines.push(key + " = " + surgeExtra.general_extra[key]);
    });
  } else {
    lines.push("loglevel = notify");
    lines.push("skip-proxy = 127.0.0.1, localhost");
    lines.push("ipv6 = false");
  }
  lines.push("");

  lines.push("[Proxy]");
  proxyList.forEach(function (node) {
    var line = singNodeToSurgeLine(node);
    if (line) {
      lines.push(line);
    }
  });
  lines.push("COMPATIBLE = direct");
  (Array.isArray(surgeExtra.extra_proxies)
    ? surgeExtra.extra_proxies
    : []
  ).forEach(function (line) {
    lines.push(line);
  });
  surgeNodes.forEach(function (node) {
    if (node && node.line) {
      lines.push(node.line);
    }
  });
  lines.push("");

  var regions = Array.isArray(config.regions) ? config.regions : [];
  var normalRegions = regions.filter(function (r) {
    return r.id !== "🐸 手动选择" && r.id !== "♻️ 自动选择";
  });

  var activeRegionIds = {};
  var regionLines = [];
  normalRegions.forEach(function (region) {
    var regex = compileFilterRegExp(region.filter || ".*", /.*/);
    var matched = orderByPrefer(
      proxyList.filter(function (node) {
        return node.detour !== region.id && regex.test(node.tag);
      }).map(function (node) { return node.tag; }),
      region,
    );
    if (matched.length === 0) {
      return;
    }
    activeRegionIds[region.id] = true;
    if (region.type === "fallback") {
      regionLines.push(
        region.id +
          " = fallback, " +
          matched.join(", ") +
          ", url = http://www.gstatic.com/generate_204, interval = " +
          regionProbeSeconds(region) +
          ", timeout = 5",
      );
    } else if (region.type === "urltest") {
      regionLines.push(
        region.id +
          " = url-test, " +
          matched.join(", ") +
          ", url = http://www.gstatic.com/generate_204, interval = " +
          parseDurationSeconds(region.interval || "10m", 600) +
          ", tolerance = " +
          (typeof region.tolerance === "number" ? region.tolerance : 100),
      );
    } else {
      regionLines.push(region.id + " = select, " + matched.join(", "));
    }
  });

  var surgeBaseKnown = {
    DIRECT: true,
    REJECT: true,
    "REJECT-DROP": true,
    "REJECT-TINYGIF": true,
    "REJECT-NO-DROP": true,
    COMPATIBLE: true,
    "🐸 手动选择": true,
    "♻️ 自动选择": true,
    "🍃 延迟辅助": true,
    GLOBAL: true,
    "🎯 全球直连": true,
  };
  proxyNames.forEach(function (name) {
    if (name) surgeBaseKnown[name] = true;
  });
  (Array.isArray(surgeExtra.extra_proxies) ? surgeExtra.extra_proxies : [])
    .concat(
      surgeNodes.map(function (n) {
        return n && n.line ? n.line : "";
      }),
    )
    .forEach(function (line) {
      var meta = parseSurgeProxyLineMeta(line);
      if (meta && meta.name) {
        surgeBaseKnown[meta.name] = true;
      }
    });
  Object.keys(activeRegionIds).forEach(function (id) {
    surgeBaseKnown[id] = true;
  });

  var surgeCandidateGroups = [];
  (config.groups || []).forEach(function (group) {
    if (!group || !group.id) return;
    surgeCandidateGroups.push({
      id: group.id,
      kind: "service",
      isSubnet: false,
      children: Array.isArray(group.children) ? group.children.slice() : [],
      raw: group,
    });
  });
  overlayGroups.forEach(function (group) {
    if (!group || !group.id) return;
    var override = surgeGroupOverrides[group.id] || {};
    var children = Array.isArray(override.children)
      ? override.children.slice()
      : Array.isArray(group.children)
        ? group.children.slice()
        : [];
    surgeCandidateGroups.push({
      id: group.id,
      kind: "overlay",
      isSubnet: false,
      children: children,
      raw: group,
    });
  });
  (Array.isArray(surgeExtra.extra_groups)
    ? surgeExtra.extra_groups
    : []
  ).forEach(function (line) {
    var meta = parseSurgeGroupLineMeta(line);
    if (meta) {
      surgeCandidateGroups.push({
        id: meta.id,
        kind: "extra",
        isSubnet: meta.isSubnet,
        hasDynamicSelector: meta.hasDynamicSelector,
        groupType: meta.groupType,
        options: meta.options,
        children: meta.children,
        raw: line,
      });
    }
  });

  var resolvedSurgeGroups = prunePolicyGroups(
    surgeCandidateGroups,
    surgeBaseKnown,
  );
  var activeServiceIds = {};
  var finalSurgeKnown = deepMerge({}, surgeBaseKnown);
  resolvedSurgeGroups.forEach(function (entry) {
    finalSurgeKnown[entry.id] = true;
    if (entry.kind === "service") {
      activeServiceIds[entry.id] = true;
    }
  });

  lines.push("[Proxy Group]");
  resolvedSurgeGroups.forEach(function (entry) {
    if (entry.kind !== "service") return;
    lines.push(entry.id + " = select, " + entry.children.join(", "));
  });

  regionLines.forEach(function (line) {
    lines.push(line);
  });

  lines.push(
    "🐸 手动选择 = select, " +
      (proxyNames.length ? proxyNames.join(", ") : "COMPATIBLE"),
  );
  lines.push(
    "♻️ 自动选择 = url-test, " +
      (proxyNames.length ? proxyNames.join(", ") : "COMPATIBLE") +
      ", url = http://www.gstatic.com/generate_204, interval = 600, tolerance = 100",
  );
  lines.push(
    "🍃 延迟辅助 = url-test, " +
      (activeServiceIds["🚀 默认代理"] ? "🚀 默认代理, DIRECT" : "DIRECT") +
      ", url = http://www.gstatic.com/generate_204, interval = 300, tolerance = 50",
  );

  lines.push(
    "GLOBAL = select, " +
      (proxyNames.length ? proxyNames.join(", ") : "COMPATIBLE"),
  );
  lines.push("🎯 全球直连 = select, DIRECT");
  resolvedSurgeGroups.forEach(function (entry) {
    if (entry.kind !== "overlay") return;
    var group = entry.raw;
    var children = entry.children;
    if (group.type === "fallback") {
      lines.push(
        group.id + " = fallback, " + children.join(", ") +
          ", url = " + (group.url || "http://www.gstatic.com/generate_204") +
          ", interval = " + parseDurationSeconds(group.interval || "60s", 60) + ", timeout = 5",
      );
      return;
    }
    if (group.type === "urltest") {
      lines.push(
        group.id +
          " = url-test, " +
          children.join(", ") +
          ", url = http://www.gstatic.com/generate_204, interval = " +
          parseDurationSeconds(group.interval || "10m", 600) +
          ", tolerance = " +
          (typeof group.tolerance === "number" ? group.tolerance : 100),
      );
      return;
    }
    lines.push(group.id + " = select, " + children.join(", "));
  });
  resolvedSurgeGroups.forEach(function (entry) {
    if (entry.kind !== "extra") return;
    if (entry.isSubnet) {
      lines.push(entry.raw);
      return;
    }
    var children = Array.isArray(entry.children) ? entry.children : [];
    var options = Array.isArray(entry.options) ? entry.options : [];
    if (children.length === 0 && !entry.hasDynamicSelector) {
      return;
    }
    var parts = [entry.groupType || "select"].concat(children, options);
    lines.push(entry.id + " = " + parts.join(", "));
  });
  lines.push("");

  lines.push("[Rule]");
  var raSurgeRulesPrepend = Array.isArray(overlay._ra_rules_prepend)
    ? overlay._ra_rules_prepend
    : [];
  var seenManagedSurgeRules = Object.create(null);
  raSurgeRulesPrepend.forEach(function (rule) {
    var line = managedRemoteAccessRuleToPolicyLine(rule);
    if (line && !seenManagedSurgeRules[line]) {
      seenManagedSurgeRules[line] = true;
      lines.push(line);
    }
  });
  (Array.isArray(surgeExtra.extra_rules_prepend)
    ? surgeExtra.extra_rules_prepend
    : []
  ).forEach(function (line) {
    if (line && !(raSurgeRulesPrepend.length > 0 && seenManagedSurgeRules[line])) {
      lines.push(line);
    }
  });
  overlayRulesPrepend.forEach(function (rule) {
    var line = overlayRuleToPolicyLine(rule);
    if (line && !(raSurgeRulesPrepend.length > 0 && seenManagedSurgeRules[line])) {
      lines.push(line);
    }
  });
  (Array.isArray(surgeExtra.process_rules)
    ? surgeExtra.process_rules
    : []
  ).forEach(function (line) {
    lines.push(line);
  });
  var configRules = Array.isArray(config.rules) ? config.rules : [];
  configRules.forEach(function (rule) {
    var resolved = resolveRulesetURL(rule, "surge", ghProxy);
    if (resolved.kind === "inline") {
      (resolved.payload.domain_suffix || []).forEach(function (item) {
        lines.push("DOMAIN-SUFFIX," + item + "," + rule.outbound);
      });
      (resolved.payload.domain || []).forEach(function (item) {
        lines.push("DOMAIN," + item + "," + rule.outbound);
      });
      (resolved.payload.domain_keyword || []).forEach(function (item) {
        lines.push("DOMAIN-KEYWORD," + item + "," + rule.outbound);
      });
      return;
    }
    if (resolved.kind === "remote") {
      lines.push("RULE-SET," + resolved.url + "," + rule.outbound);
    }
    if (resolved.kind === "surge-multi") {
      (resolved.urls || []).forEach(function (url) {
        lines.push("RULE-SET," + url + "," + rule.outbound);
      });
    }
    if (resolved.kind === "invalid") {
      lines.push("# [no surge source] " + (rule.category || rule.tag || "?") + " -> " + rule.outbound);
    }
  });
  lines.push("GEOIP,CN,DIRECT");
  var rawSurgeFinal = config.final || "🐠 漏网之鱼";
  var resolvedSurgeFinal = finalSurgeKnown[rawSurgeFinal]
    ? rawSurgeFinal
    : activeServiceIds["🚀 默认代理"]
      ? "🚀 默认代理"
      : "DIRECT";
  lines.push("FINAL," + resolvedSurgeFinal);

  if (surgeExtra.host && typeof surgeExtra.host === "object") {
    lines.push("");
    lines.push("[Host]");
    Object.keys(surgeExtra.host).forEach(function (key) {
      lines.push(key + " = " + surgeExtra.host[key]);
    });
  }

  if (surgeExtra.mitm && typeof surgeExtra.mitm === "object") {
    lines.push("");
    lines.push("[MITM]");
    Object.keys(surgeExtra.mitm).forEach(function (key) {
      lines.push(key + " = " + surgeExtra.mitm[key]);
    });
  }

  (Array.isArray(surgeExtra.wireguard_sections)
    ? surgeExtra.wireguard_sections
    : []
  ).forEach(function (section) {
    lines.push("");
    lines.push(section);
  });

  return dropSurgeRulesWithUnknownPolicy(lines).join("\n") + "\n";
}

function detectTarget(input, args) {
  var req =
    input && input.$options && input.$options._req ? input.$options._req : null;

  if (req && req.query && req.query.target) {
    return req.query.target.toLowerCase();
  }

  if (args.target) {
    return args.target.toLowerCase();
  }

  if (req && req.headers) {
    var ua = (
      req.headers["user-agent"] ||
      req.headers["User-Agent"] ||
      ""
    ).toLowerCase();
    if (ua.indexOf("clash") !== -1 || ua.indexOf("mihomo") !== -1) {
      return "clash";
    }
    if (ua.indexOf("surge") !== -1) {
      return "surge";
    }
  }

  return "singbox";
}

// ---------------------------------------------------------------------------
// Per-device home WireGuard. Secrets live in SECRETS_DIR/home-wg.json.
// The subscription URL carries ?device=<id>; only that device's key is injected
// as the node "🏠 WG". Without a known device the node is absent and groups fall
// back to their other members (unknown children are dropped).
var HOME_WG_NAME = "🏠 WG";

function detectDevice(input, args) {
  var req = input && input.$options && input.$options._req ? input.$options._req : null;
  if (req && req.query && req.query.device) return String(req.query.device).toLowerCase();
  return args && args.device ? String(args.device).toLowerCase() : "";
}

function applyHomeWG(overlay, homeWg, device) {
  var o = JSON.parse(JSON.stringify(overlay || {}));
  var dev = homeWg && homeWg.devices && device ? homeWg.devices[device] : null;
  if (!dev) return o;
  o.nodes = o.nodes || {};
  o.nodes.clash = Array.isArray(o.nodes.clash) ? o.nodes.clash : [];
  o.nodes.surge = Array.isArray(o.nodes.surge) ? o.nodes.surge : [];
  o.nodes.clash.push({
    name: HOME_WG_NAME,
    type: "wireguard",
    server: homeWg.endpoint,
    port: homeWg.port,
    ip: dev.ip,
    "private-key": dev.private_key,
    "public-key": homeWg.public_key,
    "allowed-ips": ["0.0.0.0/0"],
    mtu: 1280,
    udp: true,
  });
  var testUrl = dev.test_url || homeWg.test_url || "";
  var surgeWgLine = HOME_WG_NAME + " = wireguard, section-name=HomeWG" + (testUrl ? ", test-url=" + testUrl : "");
  o.nodes.surge.push({
    name: HOME_WG_NAME,
    line: surgeWgLine,
  });
  o.surge = o.surge || {};
  var wgDns = dev.dns || homeWg.dns || "";
  var wgSectionLines = [
    "[WireGuard HomeWG]",
    "private-key = " + dev.private_key,
    "self-ip = " + dev.ip,
  ];
  if (wgDns) {
    wgSectionLines.push("dns-server = " + wgDns);
  }
  wgSectionLines.push("mtu = 1280");
  wgSectionLines.push(
    'peer = (public-key = ' +
      homeWg.public_key +
      ', allowed-ips = "0.0.0.0/0, ::/0", endpoint = ' +
      homeWg.endpoint +
      ":" +
      homeWg.port +
      ", keepalive = 25)",
  );
  o.surge.wireguard_sections = (o.surge.wireguard_sections || []).concat([
    wgSectionLines.join("\n"),
  ]);
  return o;
}

var HOME_GROUP_NAME = "🏠 Home";
var HOME_SAFE_FALLBACK_GROUP_NAME = "🏠 Home (Remote)";

function isSafeClientSecret(value) {
  if (typeof value !== "string" || !value) return false;
  for (var i = 0; i < value.length; i++) {
    var code = value.charCodeAt(i);
    var ch = value.charAt(i);
    if (code < 0x20 || code === 0x7f || ch === "," || ch === "\r" || ch === "\n" || ch === "=") {
      return false;
    }
  }
  return true;
}

function isSafeClientToken(value) {
  if (typeof value !== "string" || !value.trim()) return false;
  for (var i = 0; i < value.length; i++) {
    var code = value.charCodeAt(i);
    var ch = value.charAt(i);
    if (code < 0x20 || code === 0x7f || ch === "," || ch === "\r" || ch === "\n") {
      return false;
    }
  }
  return true;
}

function buildManagedClashProxy(ep, fqdn, name) {
  var proto = String(ep.protocol || "").trim().toLowerCase();
  var port = Number(ep.port);
  var secret = String(ep.secret || "");
  if (!isSafeClientSecret(secret)) {
    throw new Error("受管客户端凭据包含非法字符");
  }
  if (proto === "trojan") {
    return {
      name: name,
      type: "trojan",
      server: fqdn,
      port: port,
      password: secret,
      sni: fqdn,
      "skip-cert-verify": false,
      udp: true,
    };
  }
  if (proto === "vmess") {
    if (!isValidUUID(secret)) {
      throw new Error("受管 Clash VMess 客户端凭据必须为合法的 36 位 UUID");
    }
    return {
      name: name,
      type: "vmess",
      server: fqdn,
      port: port,
      uuid: secret,
      alterId: 0,
      cipher: "auto",
      tls: true,
      servername: fqdn,
      "skip-cert-verify": false,
      udp: true,
    };
  }
  if (proto === "hysteria2") {
    return {
      name: name,
      type: "hysteria2",
      server: fqdn,
      port: port,
      password: secret,
      sni: fqdn,
      "skip-cert-verify": false,
      udp: true,
    };
  }
  throw new Error("不支持的受管客户端协议: " + proto);
}

function buildManagedSurgeProxyLine(ep, fqdn, name) {
  var proto = String(ep.protocol || "").trim().toLowerCase();
  var port = String(Number(ep.port));
  var secret = String(ep.secret || "");
  if (!isSafeClientSecret(secret)) {
    throw new Error("受管 Surge 客户端凭据包含非法字符（禁止逗号、等号、换行或控制字符）");
  }
  if (!isSafeClientToken(name) || !isSafeClientToken(fqdn)) {
    throw new Error("受管 Surge 客户端节点名或域名包含非法字符");
  }
  if (proto === "trojan") {
    return (
      name +
      " = trojan, " +
      fqdn +
      ", " +
      port +
      ", password=" +
      secret +
      ", sni=" +
      fqdn +
      ", skip-cert-verify=false"
    );
  }
  if (proto === "vmess") {
    if (!isValidUUID(secret)) {
      throw new Error("受管 Surge VMess 客户端凭据必须为合法的 36 位 UUID");
    }
    return (
      name +
      " = vmess, " +
      fqdn +
      ", " +
      port +
      ", username=" +
      secret +
      ", vmess-aead=true, tls=true, sni=" +
      fqdn +
      ", skip-cert-verify=false"
    );
  }
  if (proto === "hysteria2") {
    return (
      name +
      " = hysteria2, " +
      fqdn +
      ", " +
      port +
      ", password=" +
      secret +
      ", sni=" +
      fqdn +
      ", skip-cert-verify=false"
    );
  }
  throw new Error("不支持的受管 Surge 客户端协议: " + proto);
}

function dedupStringList(items) {
  var out = [];
  var seen = Object.create(null);
  (Array.isArray(items) ? items : []).forEach(function (v) {
    if (typeof v === "string" && v && !seen[v]) {
      seen[v] = true;
      out.push(v);
    }
  });
  return out;
}

function isExactSameClashProxy(a, b) {
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  return canonicalJSONString(a) === canonicalJSONString(b);
}

function allocateUniqueManagedProxyName(baseName, takenMap) {
  var candidate = baseName + " (Managed)";
  var idx = 2;
  while (takenMap[candidate]) {
    candidate = baseName + " (Managed " + idx + ")";
    idx++;
  }
  return candidate;
}

function applyRemoteAccessClient(overlay, raClient, target, renderMeta, mainProxies) {
  var o = JSON.parse(JSON.stringify(overlay || {}));
  if (!raClient || typeof raClient !== "object") return o;
  var endpoints = Array.isArray(raClient.endpoints) ? raClient.endpoints : [];
  if (endpoints.length === 0) return o;
  var fqdn = typeof raClient.fqdn === "string" ? raClient.fqdn.trim() : "";
  if (!fqdn) return o;

  var tgt = String(target || "").trim().toLowerCase();
  if (tgt !== "clash" && tgt !== "surge") return o;

  var conflicts = [];
  if (renderMeta && typeof renderMeta === "object") {
    if (!Array.isArray(renderMeta.remote_access_conflicts)) {
      renderMeta.remote_access_conflicts = [];
    }
    conflicts = renderMeta.remote_access_conflicts;
  }

  o.nodes = o.nodes && typeof o.nodes === "object" ? o.nodes : {};
  o.nodes.clash = Array.isArray(o.nodes.clash) ? o.nodes.clash : [];
  o.nodes.surge = Array.isArray(o.nodes.surge) ? o.nodes.surge : [];
  o.groups = Array.isArray(o.groups) ? o.groups : [];
  o.rules_prepend = Array.isArray(o.rules_prepend) ? o.rules_prepend : [];

  // Index ALL existing proxy names (both mainProxies from nodes.json and overlay nodes)
  // so a same-name user proxy (even with same server/port but different credentials!) is NEVER overwritten or skipped.
  var existingProxies = Object.create(null);
  if (Array.isArray(mainProxies)) {
    mainProxies.forEach(function (mp) {
      if (mp && typeof mp === "object" && typeof mp.tag === "string" && mp.tag.trim()) {
        existingProxies[mp.tag.trim()] = { source: "main_proxy", raw: mp };
      }
    });
  }
  if (tgt === "clash") {
    o.nodes.clash.forEach(function (p) {
      if (p && p.name) {
        existingProxies[p.name] = { source: "overlay", proxy: p };
      }
    });
  } else {
    var extraProxies =
      o.surge && Array.isArray(o.surge.extra_proxies) ? o.surge.extra_proxies : [];
    extraProxies.forEach(function (line) {
      var meta = parseSurgeProxyLineMeta(line);
      if (meta && meta.name) existingProxies[meta.name] = { source: "overlay", line: String(line).trim() };
    });
    o.nodes.surge.forEach(function (n) {
      if (n && n.name) existingProxies[n.name] = { source: "overlay", line: String(n.line || "").trim() };
    });
  }

  var hasHomeWG = Boolean(existingProxies[HOME_WG_NAME]);
  var injectedProxyNames = [];
  var allLanCidrs = [];
  var seenLanCidrs = Object.create(null);

  endpoints.forEach(function (ep) {
    if (!ep || typeof ep !== "object") return;
    var baseName =
      typeof ep.proxy_name === "string" && ep.proxy_name.trim()
        ? ep.proxy_name.trim()
        : "Home-" + String(ep.id || ep.protocol || "ra");
    var finalName = baseName;
    var existing = existingProxies[finalName];

    if (tgt === "clash") {
      var candidateProxy = buildManagedClashProxy(ep, fqdn, baseName);
      var exactSame =
        existing &&
        existing.source === "overlay" &&
        isExactSameClashProxy(existing.proxy, candidateProxy);
      if (existing && !exactSame) {
        finalName = allocateUniqueManagedProxyName(baseName, existingProxies);
        candidateProxy = buildManagedClashProxy(ep, fqdn, finalName);
        conflicts.push({
          code: "RA_CLIENT_PROXY_NAME_CONFLICT",
          severity: "warning",
          target: tgt,
          device: String(raClient.device || ""),
          proxy_name: baseName,
          resolved_name: finalName,
          message:
            "存量配置中已存在同名节点「" +
            baseName +
            "」，已保留原节点并将受管回家节点命名为「" +
            finalName +
            "」",
        });
      }
      if (!exactSame) {
        o.nodes.clash.push(candidateProxy);
      }
      existingProxies[finalName] = { source: "managed", proxy: candidateProxy };
    } else {
      var candidateLine = buildManagedSurgeProxyLine(ep, fqdn, baseName);
      var exactSameSurge =
        existing &&
        existing.source === "overlay" &&
        existing.line === candidateLine;
      if (existing && !exactSameSurge) {
        finalName = allocateUniqueManagedProxyName(baseName, existingProxies);
        candidateLine = buildManagedSurgeProxyLine(ep, fqdn, finalName);
        conflicts.push({
          code: "RA_CLIENT_PROXY_NAME_CONFLICT",
          severity: "warning",
          target: tgt,
          device: String(raClient.device || ""),
          proxy_name: baseName,
          resolved_name: finalName,
          message:
            "存量配置中已存在同名节点「" +
            baseName +
            "」，已保留原节点并将受管回家节点命名为「" +
            finalName +
            "」",
        });
      }
      if (!exactSameSurge) {
        o.nodes.surge.push({ name: finalName, line: candidateLine });
      }
      existingProxies[finalName] = { source: "managed", line: candidateLine };
    }
    injectedProxyNames.push(finalName);

    (Array.isArray(ep.lan_cidrs) ? ep.lan_cidrs : []).forEach(function (cidr) {
      if (typeof cidr === "string" && cidr.trim() && !seenLanCidrs[cidr.trim()]) {
        seenLanCidrs[cidr.trim()] = true;
        allLanCidrs.push(cidr.trim());
      }
    });
  });

  if (injectedProxyNames.length === 0) return o;

  // Inspect existing 🏠 Home group across overlay.groups, group_overrides.surge, and surge.extra_groups
  var existingHomeGroup = null;
  for (var i = 0; i < o.groups.length; i++) {
    if (o.groups[i] && o.groups[i].id === HOME_GROUP_NAME) {
      existingHomeGroup = o.groups[i];
      break;
    }
  }
  var surgeOverrideHome =
    tgt === "surge" &&
    o.group_overrides &&
    o.group_overrides.surge &&
    o.group_overrides.surge[HOME_GROUP_NAME]
      ? o.group_overrides.surge[HOME_GROUP_NAME]
      : null;

  var surgeExtraHomeMeta = null;
  if (tgt === "surge" && o.surge && Array.isArray(o.surge.extra_groups)) {
    for (var j = 0; j < o.surge.extra_groups.length; j++) {
      var gm = parseSurgeGroupLineMeta(o.surge.extra_groups[j]);
      if (gm && gm.id === HOME_GROUP_NAME) {
        surgeExtraHomeMeta = gm;
        break;
      }
    }
  }

  function listHasDirect(arr) {
    return (Array.isArray(arr) ? arr : []).some(function (c) {
      var low = String(c || "").trim().toLowerCase();
      return low === "direct" || low === "🎯 全球直连";
    });
  }

  var targetHomeGroup = HOME_GROUP_NAME;
  var managedMembers = dedupStringList(
    injectedProxyNames.concat(hasHomeWG ? [HOME_WG_NAME] : [])
  );

  if (!existingHomeGroup && !surgeExtraHomeMeta) {
    // Missing 🏠 Home group -> create select group with qualified members only
    o.groups.push({
      id: HOME_GROUP_NAME,
      type: "select",
      children: managedMembers,
    });
  } else {
    var existingType = existingHomeGroup
      ? String(existingHomeGroup.type || "select").trim().toLowerCase()
      : String(surgeExtraHomeMeta.groupType || "select").trim().toLowerCase();
    var existingChildren = existingHomeGroup
      ? Array.isArray(existingHomeGroup.children)
        ? existingHomeGroup.children.slice()
        : []
      : Array.isArray(surgeExtraHomeMeta.children)
        ? surgeExtraHomeMeta.children.slice()
        : [];
    var overrideChildren =
      surgeOverrideHome && Array.isArray(surgeOverrideHome.children)
        ? surgeOverrideHome.children.slice()
        : [];
    var hasDirect =
      listHasDirect(existingChildren) || listHasDirect(overrideChildren);
    var isConflict =
      existingType !== "select" || hasDirect || Boolean(surgeExtraHomeMeta);

    if (!isConflict && existingHomeGroup) {
      // Safe select 🏠 Home without DIRECT -> stably deduplicate & merge (preserving 🏠 WG)
      existingHomeGroup.children = dedupStringList(
        injectedProxyNames
          .concat(existingChildren)
          .concat(hasHomeWG ? [HOME_WG_NAME] : [])
      );
      if (surgeOverrideHome && Array.isArray(surgeOverrideHome.children)) {
        surgeOverrideHome.children = dedupStringList(
          injectedProxyNames
            .concat(surgeOverrideHome.children)
            .concat(hasHomeWG ? [HOME_WG_NAME] : [])
        );
      }
    } else {
      // Conflict (e.g. fallback with DIRECT or non-select 🏠 Home):
      // NEVER silently overwrite existing 🏠 Home or fall back to DIRECT; route managed LAN rules
      // through an independent safe select group and report structured conflict for preview/check.
      var existingGroupIds = Object.create(null);
      o.groups.forEach(function (g) {
        if (g && g.id) existingGroupIds[g.id] = true;
      });
      targetHomeGroup = HOME_SAFE_FALLBACK_GROUP_NAME;
      var gIdx = 2;
      while (existingGroupIds[targetHomeGroup]) {
        targetHomeGroup = HOME_SAFE_FALLBACK_GROUP_NAME + " " + gIdx;
        gIdx++;
      }
      o.groups.push({
        id: targetHomeGroup,
        type: "select",
        children: managedMembers,
      });
      conflicts.push({
        code: "RA_CLIENT_HOME_GROUP_CONFLICT",
        severity: "warning",
        target: tgt,
        device: String(raClient.device || ""),
        group: HOME_GROUP_NAME,
        existing_type: existingType,
        has_direct: hasDirect,
        managed_group: targetHomeGroup,
        message:
          "存量 client-overlay 中的「" +
          HOME_GROUP_NAME +
          "」策略组为 " +
          existingType +
          (hasDirect ? "（含 DIRECT 回落）" : "") +
          "，与受管远程接入安全策略冲突；已保留原组不静默覆盖，并创建独立安全 select 组「" +
          targetHomeGroup +
          "」承接回家流量",
        recommendation:
          "建议将 client-overlay.json 中的「🏠 Home」改为 select 并移除 DIRECT（可保留 🏠 WG）后重新发布",
      });
    }
  }

  // Build prepended anti-recursion & LAN CIDR rules (placed before general private direct rules)
  var raPrepend = [
    { type: "domain", value: fqdn, outbound: "DIRECT" },
  ];
  allLanCidrs.forEach(function (cidr) {
    raPrepend.push({
      type: cidr.indexOf(":") !== -1 ? "ip-cidr6" : "ip-cidr",
      cidr: cidr,
      outbound: targetHomeGroup,
      no_resolve: true,
    });
  });
  o._ra_rules_prepend = raPrepend;

  return o;
}

async function operator(input) {
  var args = typeof $arguments !== "undefined" ? $arguments : {};
  var target = detectTarget(input, args);
  var subName = args.name || "main";
  var subType = args.type || "subscription";

  var configRaw = await produceArtifact({
    type: "file",
    name: args.rules || "rules",
  });
  var config = JSON.parse(configRaw);

  var overlayName =
    target === "singbox"
      ? args["singbox-overlay"] || "singbox-overlay"
      : args["client-overlay"] || "client-overlay";
  var o1Raw = await produceArtifact({ type: "file", name: overlayName });
  var overlay = JSON.parse(o1Raw);
  if (target !== "singbox") {
    var homeWg = null;
    try {
      homeWg = JSON.parse(await produceArtifact({ type: "file", name: args["home-wg"] || "home-wg" }));
    } catch (_err) {
      homeWg = null;
    }
    overlay = applyHomeWG(overlay, homeWg, detectDevice(input, args));
  }

  var proxies = [];
  var result = await produceArtifact({
    name: subName,
    type: subType,
    platform: "sing-box",
    produceType: "internal",
  });
  proxies = Array.isArray(result) ? result : [];

  if (target === "clash") {
    input.$content = toYAML(generateClash(config, proxies, overlay));
  } else if (target === "surge") {
    input.$content = generateSurge(config, proxies, overlay);
  } else {
    input.$content = JSON.stringify(
      generateSingBox(config, proxies, overlay),
      null,
      2,
    );
  }

  return input;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    generateSingBox: generateSingBox,
    resolveSingBoxCompat: resolveSingBoxCompat,
    generateClash: generateClash,
    generateSurge: generateSurge,
    applyHomeWG: applyHomeWG,
    applyRemoteAccessClient: applyRemoteAccessClient,
    computePublicUnicastV4Cidrs: computePublicUnicastV4Cidrs,
    overlayRuleToPolicyLine: overlayRuleToPolicyLine,
    resolveRulesetURL: resolveRulesetURL,
    getRuleTag: getRuleTag,
    buildOutbounds: buildOutbounds,
    toYAML: toYAML,
  };
}
