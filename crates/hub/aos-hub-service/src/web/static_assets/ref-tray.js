// First-party, same-origin "My System" composition tray and local snapshot
// catalog overlay (`/_assets/ref-tray.js`).
//
// Strictly compatible with `default-src 'self'; frame-ancestors 'none'`:
// zero inline styles, zero dynamic code execution, zero raw HTML string
// interpolation. Persists tray state exclusively in `localStorage`
// (`aos-hub:system-tray:v1:{slug}`) and reads optional local host snapshot
// overlay state from `sessionStorage` (`aos-hub:snapshot-overlay:v1`) — never
// encoding personal drafts in URL query parameters so public SSR pages stay
// 100% edge-cache pure.
(function () {
  "use strict";

  var OVERLAY_KEY = "aos-hub:snapshot-overlay:v1";
  var memoryFallback = Object.create(null);
  var composerSnapshotsByAnchor = Object.create(null);
  var composerSnapshotsByPath = Object.create(null);

  // Capture composer state (including exact path segments and secrets) even
  // when `ref-composer.js` emits initial change events before `initTray` runs.
  document.addEventListener("aos:composer-change", function (event) {
    var detail = event && event.detail;
    if (!detail || typeof detail !== "object") return;
    if (detail.anchor) composerSnapshotsByAnchor[detail.anchor] = detail;
    if (detail.domId) composerSnapshotsByAnchor[detail.domId] = detail;
    if (Array.isArray(detail.path) && detail.path.length > 0) {
      composerSnapshotsByPath[detail.path.join(".")] = detail;
    }
  });

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function isTypingTarget(target) {
    return Boolean(
      target instanceof Element &&
        target.closest("input, textarea, select, [contenteditable]")
    );
  }

  function parseRegistrySlug() {
    var pageData = readPageData();
    if (pageData && pageData.slug) return pageData.slug;
    var nav = document.querySelector("[data-registry-slug]");
    if (nav && nav.getAttribute("data-registry-slug")) {
      return nav.getAttribute("data-registry-slug");
    }
    var compareScope = document.querySelector("[data-ref-compare-scope]");
    if (compareScope && compareScope.getAttribute("data-ref-slug")) {
      return compareScope.getAttribute("data-ref-slug");
    }
    var path = window.location.pathname || "";
    var marker = path.indexOf("/-/");
    if (marker > 1) {
      return path.slice(1, marker);
    }
    return null;
  }

  function readPageData() {
    if (window.AosRefPageData && typeof window.AosRefPageData === "object") {
      return window.AosRefPageData;
    }
    var island = document.getElementById("ref-page-data");
    if (!island) return null;
    try {
      return JSON.parse(island.textContent);
    } catch (_) {
      return null;
    }
  }

  function isPlainObject(val) {
    return Boolean(val && typeof val === "object" && !Array.isArray(val));
  }

  function storageKey(slug) {
    return "aos-hub:system-tray:v1:" + slug;
  }

  function emptyTray(slug) {
    return {
      v: 1,
      slug: slug,
      release: null,
      platform: null,
      packages: {},
      overrides: {},
      effects: {},
    };
  }

  function sanitizeTray(raw, slug) {
    var clean = emptyTray(slug);
    if (!isPlainObject(raw)) return clean;

    if (typeof raw.release === "string" && raw.release.trim()) {
      clean.release = raw.release.trim();
    }
    if (typeof raw.platform === "string" && raw.platform.trim()) {
      clean.platform = raw.platform.trim();
    }

    if (isPlainObject(raw.packages)) {
      Object.keys(raw.packages).forEach(function (k) {
        var entry = raw.packages[k];
        if (!k || k.charAt(0) === "@" || !isPlainObject(entry)) return;
        clean.packages[k] = {
          name: typeof entry.name === "string" && entry.name ? entry.name : k,
          version: typeof entry.version === "string" && entry.version ? entry.version : null,
          platform: typeof entry.platform === "string" && entry.platform ? entry.platform : null,
          release: typeof entry.release === "string" && entry.release ? entry.release : null,
        };
      });
    }

    if (isPlainObject(raw.overrides)) {
      Object.keys(raw.overrides).forEach(function (k) {
        var entry = raw.overrides[k];
        if (!k || !isPlainObject(entry)) return;
        if (typeof entry.assignment !== "string" || !entry.assignment.trim()) return;
        var pathSegs = Array.isArray(entry.path)
          ? entry.path.filter(function (s) {
              return typeof s === "string" && s.length > 0;
            })
          : k.split(".").filter(Boolean);
        if (pathSegs.length === 0) return;
        var secrets = Array.isArray(entry.secrets)
          ? entry.secrets.filter(function (s) {
              return typeof s === "string" && s.trim().length > 0;
            })
          : [];
        clean.overrides[k] = {
          package: typeof entry.package === "string" ? entry.package : "",
          path: pathSegs,
          assignment: entry.assignment.trim(),
          secrets: secrets,
        };
      });
    }

    if (isPlainObject(raw.effects)) {
      Object.keys(raw.effects).forEach(function (k) {
        var entry = raw.effects[k];
        if (!k || !isPlainObject(entry)) return;
        if (
          typeof entry.ability !== "string" ||
          !entry.ability ||
          typeof entry.operation !== "string" ||
          !entry.operation ||
          typeof entry.assignment !== "string" ||
          !entry.assignment.trim()
        ) {
          return;
        }
        var handlers = Array.isArray(entry.handlers)
          ? entry.handlers.filter(function (h) {
              return typeof h === "string" && h.trim().length > 0;
            })
          : [];
        var secrets = Array.isArray(entry.secrets)
          ? entry.secrets.filter(function (s) {
              return typeof s === "string" && s.trim().length > 0;
            })
          : [];
        clean.effects[k] = {
          package: typeof entry.package === "string" ? entry.package : "",
          ability: entry.ability,
          operation: entry.operation,
          instance:
            typeof entry.instance === "string" && entry.instance.trim()
              ? entry.instance.trim()
              : "main",
          assignment: entry.assignment.trim(),
          handlers: handlers,
          handlerAvailable: Boolean(entry.handlerAvailable),
          secrets: secrets,
        };
      });
    }

    return clean;
  }

  function loadTray(slug) {
    var key = storageKey(slug);
    try {
      var raw = window.localStorage && window.localStorage.getItem(key);
      if (raw) {
        return sanitizeTray(JSON.parse(raw), slug);
      }
    } catch (_) {
      if (memoryFallback[key]) return sanitizeTray(memoryFallback[key], slug);
    }
    return emptyTray(slug);
  }

  function saveTray(tray) {
    var key = storageKey(tray.slug);
    memoryFallback[key] = tray;
    try {
      if (window.localStorage) {
        window.localStorage.setItem(key, JSON.stringify(tray));
      }
    } catch (_) {
      /* in-memory fallback retained */
    }
  }

  function copyText(text, button) {
    if (!navigator.clipboard || !button) return;
    if (!button.hasAttribute("data-orig-label")) {
      button.setAttribute("data-orig-label", button.textContent);
    }
    var orig = button.getAttribute("data-orig-label");
    navigator.clipboard
      .writeText(text)
      .then(function () {
        if (button._copyTimer) clearTimeout(button._copyTimer);
        button.textContent = "Copied";
        button._copyTimer = setTimeout(function () {
          button.textContent = orig;
          button._copyTimer = null;
        }, 1400);
      })
      .catch(function () {});
  }

  function downloadFile(filename, content) {
    if (typeof Blob === "undefined" || typeof URL === "undefined" || !URL.createObjectURL) {
      return;
    }
    var blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  var NIX_RESERVED_KEYWORDS = Object.create(null);
  [
    "assert",
    "else",
    "if",
    "in",
    "inherit",
    "let",
    "or",
    "rec",
    "then",
    "with",
  ].forEach(function (kw) {
    NIX_RESERVED_KEYWORDS[kw] = true;
  });

  function isBareNixIdent(seg) {
    return /^[A-Za-z_][A-Za-z0-9_'-]*$/.test(seg) && !NIX_RESERVED_KEYWORDS[seg];
  }

  function nixIdent(seg) {
    return isBareNixIdent(seg) ? seg : nixString(seg);
  }

  function nixAttrPath(segments) {
    return segments.map(nixIdent).join(".");
  }

  function nixString(str) {
    return (
      '"' +
      String(str)
        .replace(/\\/g, "\\\\")
        .replace(/"/g, '\\"')
        .replace(/\$\{/g, "\\${")
        .replace(/\n/g, "\\n")
        .replace(/\r/g, "\\r")
        .replace(/\t/g, "\\t") +
      '"'
    );
  }

  function indent(level) {
    return "  ".repeat(level);
  }

  function extractSecretsFromAssignment(assignment) {
    var found = [];
    if (typeof assignment !== "string") return found;
    var re = /\{\s*secretRef\s*=\s*"((?:\\.|[^"\\])*)"\s*;\s*\}/g;
    var match;
    while ((match = re.exec(assignment)) !== null) {
      var name = match[1].replace(/\\(.)/g, "$1").trim();
      if (name && found.indexOf(name) === -1) found.push(name);
    }
    return found;
  }

  // Extracts the right-hand-side Nix expression from a single `path = expr;`
  // assignment and normalizes continuation-line indentation to 0-based so it
  // can be re-indented cleanly at any nesting depth without double-indenting.
  function extractNormalizedRhs(assignment) {
    var text = String(assignment || "").trim();
    var inStr = false;
    var escaped = false;
    var eqIdx = -1;
    for (var i = 0; i < text.length; i += 1) {
      var ch = text.charAt(i);
      if (inStr) {
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === '"') {
          inStr = false;
        }
      } else if (ch === '"') {
        inStr = true;
      } else if (ch === "=") {
        eqIdx = i;
        break;
      }
    }
    var rhs = eqIdx >= 0 ? text.slice(eqIdx + 1).trim() : text;
    if (rhs.charAt(rhs.length - 1) === ";") {
      rhs = rhs.slice(0, -1).trim();
    }
    var rawLines = rhs.split("\n");
    if (rawLines.length <= 1) return rhs;

    var minPad = Infinity;
    for (var r = 1; r < rawLines.length; r += 1) {
      if (!rawLines[r].trim()) continue;
      var leading = rawLines[r].match(/^ */)[0].length;
      if (leading < minPad) minPad = leading;
    }
    if (!Number.isFinite(minPad) || minPad <= 0) return rawLines.join("\n");

    return rawLines
      .map(function (ln, idx) {
        if (idx === 0 || !ln.trim()) return ln;
        return ln.slice(minPad);
      })
      .join("\n");
  }

  function formatRhsAtDepth(rhs, depth) {
    var lines = String(rhs || "null").split("\n");
    if (lines.length <= 1) return lines[0];
    var pad = indent(depth);
    return lines
      .map(function (ln, idx) {
        return idx === 0 ? ln : pad + ln;
      })
      .join("\n");
  }

  // Parses a simple Nix string list (`[ "a" "b" ]` or `[ ]`) into string items.
  // Returns null if the expression contains non-literal elements.
  function parseSimpleNixStringList(rhs) {
    var trimmed = String(rhs || "").trim();
    if (trimmed.charAt(0) !== "[" || trimmed.charAt(trimmed.length - 1) !== "]") {
      return null;
    }
    var inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    var items = [];
    var i = 0;
    while (i < inner.length) {
      while (i < inner.length && /\s/.test(inner.charAt(i))) i += 1;
      if (i >= inner.length) break;
      if (inner.charAt(i) !== '"') return null;
      i += 1;
      var buf = "";
      var closed = false;
      while (i < inner.length) {
        var ch = inner.charAt(i);
        if (ch === "\\") {
          if (i + 1 >= inner.length) return null;
          var next = inner.charAt(i + 1);
          if (next === "n") buf += "\n";
          else if (next === "r") buf += "\r";
          else if (next === "t") buf += "\t";
          else buf += next;
          i += 2;
        } else if (ch === '"') {
          closed = true;
          i += 1;
          break;
        } else {
          buf += ch;
          i += 1;
        }
      }
      if (!closed) return null;
      items.push(buf);
    }
    return items;
  }

  function formatDesiredPackagesRhs(pkgs) {
    if (pkgs.length === 0) return "[ ]";
    return (
      "[\n" +
      pkgs
        .map(function (name) {
          return "  " + nixString(name);
        })
        .join("\n") +
      "\n]"
    );
  }

  function buildNixAttrTree(entries) {
    var root = { children: Object.create(null), value: null, pathLabel: "" };
    var conflicts = [];

    entries.forEach(function (entry) {
      var segs = Array.isArray(entry.path) ? entry.path.filter(Boolean) : [];
      if (segs.length === 0) return;
      var fullLabel = nixAttrPath(segs);
      var node = root;
      for (var i = 0; i < segs.length - 1; i += 1) {
        var seg = segs[i];
        if (!node.children[seg]) {
          node.children[seg] = {
            children: Object.create(null),
            value: null,
            pathLabel: nixAttrPath(segs.slice(0, i + 1)),
          };
        }
        node = node.children[seg];
        if (node.value !== null) {
          conflicts.push({
            reason:
              "Path conflict: " +
              fullLabel +
              " is nested under already-assigned " +
              node.pathLabel +
              "; skipped to keep Nix valid.",
            pathLabel: fullLabel,
            rhs: entry.rhs,
          });
          return;
        }
      }
      var leafSeg = segs[segs.length - 1];
      if (!node.children[leafSeg]) {
        node.children[leafSeg] = {
          children: Object.create(null),
          value: null,
          pathLabel: fullLabel,
        };
      }
      var leaf = node.children[leafSeg];
      if (Object.keys(leaf.children).length > 0) {
        conflicts.push({
          reason:
            "Path conflict: " +
            fullLabel +
            " conflicts with more-specific child attributes; skipped to keep Nix valid.",
          pathLabel: fullLabel,
          rhs: entry.rhs,
        });
        return;
      }
      if (leaf.value !== null) {
        conflicts.push({
          reason:
            "Duplicate assignment for " +
            fullLabel +
            "; kept earlier value and skipped duplicate.",
          pathLabel: fullLabel,
          rhs: entry.rhs,
        });
        return;
      }
      leaf.value = entry.rhs;
    });

    return { root: root, conflicts: conflicts };
  }

  function renderAttrTree(node, depth) {
    var lines = [];
    var keys = Object.keys(node.children).sort();
    keys.forEach(function (key) {
      var chain = [key];
      var cur = node.children[key];
      while (cur.value === null) {
        var subKeys = Object.keys(cur.children);
        if (subKeys.length !== 1) break;
        var only = subKeys[0];
        chain.push(only);
        cur = cur.children[only];
      }
      var pathExpr = nixAttrPath(chain);
      if (cur.value !== null) {
        lines.push(indent(depth) + pathExpr + " = " + formatRhsAtDepth(cur.value, depth) + ";");
      } else {
        lines.push(indent(depth) + pathExpr + " = {");
        lines = lines.concat(renderAttrTree(cur, depth + 1));
        lines.push(indent(depth) + "};");
      }
    });
    return lines;
  }

  // --- Ability satisfaction analysis -------------------------------------
  function analyzeSatisfaction(tray) {
    var results = [];
    var stagedPkgs = isPlainObject(tray.packages) ? tray.packages : {};
    var effects = isPlainObject(tray.effects) ? tray.effects : {};
    Object.keys(effects)
      .sort()
      .forEach(function (key) {
        var eff = effects[key];
        if (!isPlainObject(eff)) return;
        var handlers = Array.isArray(eff.handlers) ? eff.handlers : [];
        var baseHandlers = handlers.filter(function (h) {
          return typeof h === "string" && h.charAt(0) === "@";
        });
        var pkgHandlers = handlers.filter(function (h) {
          return typeof h === "string" && h.length > 0 && h.charAt(0) !== "@";
        });
        var stagedPkgHandlers = pkgHandlers.filter(function (h) {
          return Boolean(stagedPkgs[h]);
        });
        var activeHandlers = baseHandlers.concat(stagedPkgHandlers);
        var state;
        var detail;
        if (activeHandlers.length === 1) {
          state = "satisfied";
          detail =
            baseHandlers.length === 1
              ? "Built-in release handler (" + baseHandlers[0] + ")"
              : "Staged handler package: " + stagedPkgHandlers[0];
        } else if (activeHandlers.length > 1) {
          state = "multi";
          detail =
            "Multiple active handlers (" +
            activeHandlers.join(", ") +
            "); verify handler selection priority";
        } else if (pkgHandlers.length > 1) {
          state = "multi";
          detail =
            "Multiple release handlers available (" +
            pkgHandlers.join(", ") +
            "); none staged yet";
        } else if (pkgHandlers.length === 1) {
          state = "available-not-staged";
          detail =
            "Handler available in release (" +
            pkgHandlers[0] +
            "), not staged in My System";
        } else {
          state = "needs-handler";
          detail = "No handler declared in release or staged in My System";
        }
        results.push({
          key: key,
          ability: eff.ability,
          operation: eff.operation,
          instance: eff.instance,
          handlers: handlers,
          pkgHandlers: pkgHandlers,
          state: state,
          detail: detail,
        });
      });
    return results;
  }

  // --- Nix & CLI export generators ---------------------------------------
  function collectTrayEntries(tray, includeDesiredPackages) {
    var pkgs = Object.keys(isPlainObject(tray.packages) ? tray.packages : {}).sort();
    var overrideKeys = Object.keys(isPlainObject(tray.overrides) ? tray.overrides : {}).sort();
    var effectKeys = Object.keys(isPlainObject(tray.effects) ? tray.effects : {}).sort();

    var entries = [];
    var headerNotes = [];
    var desiredOverride = null;

    overrideKeys.forEach(function (k) {
      var ov = tray.overrides[k];
      if (!isPlainObject(ov) || !ov.assignment) return;
      var segs = Array.isArray(ov.path) && ov.path.length > 0 ? ov.path : k.split(".");
      var rhs = extractNormalizedRhs(ov.assignment);
      if (
        includeDesiredPackages &&
        segs.length === 3 &&
        segs[0] === "aos" &&
        segs[1] === "apm" &&
        segs[2] === "desiredPackages"
      ) {
        desiredOverride = { path: segs, rhs: rhs };
        return;
      }
      entries.push({ path: segs, rhs: rhs });
    });

    if (includeDesiredPackages) {
      if (desiredOverride) {
        var parsedList = parseSimpleNixStringList(desiredOverride.rhs);
        if (parsedList !== null) {
          var merged = parsedList.slice();
          pkgs.forEach(function (p) {
            if (merged.indexOf(p) === -1) merged.push(p);
          });
          merged.sort();
          entries.unshift({
            path: ["aos", "apm", "desiredPackages"],
            rhs: formatDesiredPackagesRhs(merged),
          });
        } else {
          if (pkgs.length > 0) {
            headerNotes.push(
              "# Note: explicit aos.apm.desiredPackages override kept; staged packages: " +
                pkgs.join(", ")
            );
          }
          entries.unshift(desiredOverride);
        }
      } else {
        if (pkgs.length === 0) {
          headerNotes.push(
            "# Stage packages with '+ Stage' to populate aos.apm.desiredPackages."
          );
        }
        entries.unshift({
          path: ["aos", "apm", "desiredPackages"],
          rhs: formatDesiredPackagesRhs(pkgs),
        });
      }
    }

    effectKeys.forEach(function (k) {
      var eff = tray.effects[k];
      if (!isPlainObject(eff) || !eff.assignment) return;
      var segs = [
        "aos",
        "abilities",
        eff.ability,
        "operations",
        eff.operation,
        "effects",
        eff.instance || "main",
      ];
      entries.push({ path: segs, rhs: extractNormalizedRhs(eff.assignment) });
    });

    return { entries: entries, headerNotes: headerNotes };
  }

  function renderNixDocument(entries, headerNotes, emptyHint) {
    var lines = ["{ ... }:", "{"];
    headerNotes.forEach(function (note) {
      lines.push("  " + note);
    });
    if (entries.length === 0) {
      if (emptyHint) lines.push("  " + emptyHint);
      lines.push("}");
      return lines.join("\n") + "\n";
    }
    var built = buildNixAttrTree(entries);
    lines = lines.concat(renderAttrTree(built.root, 1));
    if (built.conflicts.length > 0) {
      lines.push("");
      built.conflicts.forEach(function (c) {
        lines.push("  # WARNING: " + c.reason);
        var commented = (c.pathLabel + " = " + c.rhs + ";").split("\n");
        commented.forEach(function (ln) {
          lines.push("  # " + ln);
        });
      });
    }
    lines.push("}");
    return lines.join("\n") + "\n";
  }

  function generateHostNix(tray) {
    var collected = collectTrayEntries(tray, true);
    return renderNixDocument(collected.entries, collected.headerNotes, null);
  }

  function generateModuleNix(tray) {
    var collected = collectTrayEntries(tray, false);
    return renderNixDocument(
      collected.entries,
      collected.headerNotes,
      "# Stage option overrides or ability effects from the interactive composer."
    );
  }

  function generateApmCommands(tray) {
    var pkgs = Object.keys(isPlainObject(tray.packages) ? tray.packages : {}).sort();
    var lines = [];
    var seenSecrets = Object.create(null);
    function addSecrets(list, assignment) {
      var combined = (Array.isArray(list) ? list : []).concat(
        extractSecretsFromAssignment(assignment)
      );
      combined.forEach(function (s) {
        var trimmed = typeof s === "string" ? s.trim() : "";
        if (trimmed && !seenSecrets[trimmed]) {
          seenSecrets[trimmed] = true;
          lines.push("apm credential encrypt " + trimmed + " ./secret.txt");
        }
      });
    }
    Object.keys(isPlainObject(tray.overrides) ? tray.overrides : {})
      .sort()
      .forEach(function (k) {
        var ov = tray.overrides[k];
        if (isPlainObject(ov)) addSecrets(ov.secrets, ov.assignment);
      });
    Object.keys(isPlainObject(tray.effects) ? tray.effects : {})
      .sort()
      .forEach(function (k) {
        var eff = tray.effects[k];
        if (isPlainObject(eff)) addSecrets(eff.secrets, eff.assignment);
      });
    if (pkgs.length > 0) {
      lines.push("apm install " + pkgs.join(" "));
    }
    lines.push("# Save modules.d/custom.nix (or host.nix), then reconcile:");
    lines.push("apm config diff && apm config apply");
    return lines.join("\n") + "\n";
  }

  function generateHandoffCommands(tray) {
    var slug = tray.slug || "andyl/aos";
    var release = tray.release || "";
    var platform = tray.platform || "x86_64-linux";
    var arch = platform.split("-")[0] || "x86_64";
    var hubOrigin =
      (window.location && window.location.origin && window.location.origin !== "null"
        ? window.location.origin
        : "https://hub.example");
    var selectionFlag = release ? "--release " + release : "--channel stable";
    var containerTag = release || "stable";
    return [
      "# Download a signed QCOW2 image and boot a local AOS VM with your host.nix:",
      "aos image download --hub " +
        hubOrigin +
        " --registry " +
        slug +
        " " +
        selectionFlag +
        " --architecture " +
        arch +
        " --format qcow2 --output ./aos.qcow2",
      "aos vm run ./aos.qcow2 --host-config ./host.nix",
      "",
      "# Pull a signed AOS container image (see /" + slug + "/-/containers for exact authority and repository):",
      "aos container pull <OCI_AUTHORITY>/<repository>:" + containerTag,
    ].join("\n") + "\n";
  }

  // --- Tray UI & Drawer --------------------------------------------------
  function initTray() {
    var slug = parseRegistrySlug();
    var toggleBtn = document.querySelector("[data-ref-tray-toggle]");
    var badgeEl = document.querySelector("[data-ref-tray-badge]");
    if (!slug || !toggleBtn || !badgeEl) return;

    var pageData = readPageData();
    var tray = loadTray(slug);
    if (pageData) {
      if (pageData.release && !tray.release) tray.release = pageData.release;
      if (pageData.platform && !tray.platform) tray.platform = pageData.platform;
    }

    var dialog = el("dialog", "ref-tray-dialog");
    dialog.setAttribute("aria-label", "My System composition tray");
    var activeTab = "host"; // "host" | "module" | "handoff"
    document.body.appendChild(dialog);

    function counts() {
      return {
        pkgs: Object.keys(tray.packages).length,
        opts: Object.keys(tray.overrides).length + Object.keys(tray.effects).length,
      };
    }

    function syncBadge() {
      var c = counts();
      badgeEl.textContent = c.pkgs + " pkgs · " + c.opts + " opts";
      toggleBtn.hidden = false;
      syncStageButtons();
      applyCompareFilter();
    }

    function stagePackage(name, meta) {
      if (!name || name.charAt(0) === "@") return;
      tray.packages[name] = {
        name: name,
        version: (meta && meta.version) || null,
        platform: (meta && meta.platform) || tray.platform || null,
        release: (meta && meta.release) || tray.release || null,
      };
      if (meta && meta.release) tray.release = meta.release;
      if (meta && meta.platform) tray.platform = meta.platform;
      saveTray(tray);
      syncBadge();
      if (dialog.open) renderDialog();
    }

    function unstagePackage(name) {
      delete tray.packages[name];
      saveTray(tray);
      syncBadge();
      if (dialog.open) renderDialog();
    }

    function togglePackage(name, meta) {
      if (tray.packages[name]) unstagePackage(name);
      else stagePackage(name, meta);
    }

    function stageOverride(pkg, pathArr, assignment, secrets) {
      var key = Array.isArray(pathArr) ? pathArr.join(".") : String(pathArr);
      if (pkg && pkg.charAt(0) !== "@" && !tray.packages[pkg]) {
        stagePackage(pkg, {
          version: pageData && pageData.version,
          platform: pageData && pageData.platform,
          release: pageData && pageData.release,
        });
      }
      tray.overrides[key] = {
        package: pkg || "",
        path: pathArr,
        assignment: assignment,
        secrets: secrets || [],
      };
      saveTray(tray);
      syncBadge();
      if (dialog.open) renderDialog();
    }

    function stageEffect(detail) {
      var key = detail.ability + "." + detail.operation + ":" + (detail.instance || "main");
      if (detail.package && detail.package.charAt(0) !== "@" && !tray.packages[detail.package]) {
        stagePackage(detail.package, {
          release: pageData && pageData.release,
          platform: pageData && pageData.platform,
        });
      }
      tray.effects[key] = {
        package: detail.package || "",
        ability: detail.ability,
        operation: detail.operation,
        instance: detail.instance || "main",
        assignment: detail.assignment,
        handlers: detail.handlers || [],
        handlerAvailable: Boolean(detail.handlerAvailable),
        secrets: Array.isArray(detail.secrets) ? detail.secrets : [],
      };
      saveTray(tray);
      syncBadge();
      if (dialog.open) renderDialog();
    }

    function renderDialog() {
      while (dialog.firstChild) dialog.removeChild(dialog.firstChild);

      var header = el("header", "ref-tray-head");
      var titleBox = el("div", "ref-tray-title");
      titleBox.appendChild(el("h2", null, "My System"));
      titleBox.appendChild(
        el(
          "span",
          "ref-meta-label",
          tray.slug + (tray.release ? " · " + tray.release : "")
        )
      );
      var closeBtn = el("button", "button secondary ref-composer-mini-btn", "Close");
      closeBtn.type = "button";
      closeBtn.addEventListener("click", function () {
        dialog.close();
      });
      var clearBtn = el("button", "button secondary ref-composer-mini-btn", "Clear all");
      clearBtn.type = "button";
      clearBtn.addEventListener("click", function () {
        tray = emptyTray(slug);
        saveTray(tray);
        syncBadge();
        renderDialog();
      });
      var headActions = el("div", "ref-tray-head-actions");
      headActions.appendChild(clearBtn);
      headActions.appendChild(closeBtn);
      header.appendChild(titleBox);
      header.appendChild(headActions);
      dialog.appendChild(header);

      var body = el("div", "ref-tray-body");

      // Staged packages
      var pkgSec = el("section", "ref-tray-section");
      var pkgNames = Object.keys(tray.packages).sort();
      pkgSec.appendChild(el("h3", null, "Staged packages (" + pkgNames.length + ")"));
      if (pkgNames.length === 0) {
        pkgSec.appendChild(
          el("p", "dim", "No packages staged yet. Press 's' or click '+ Stage' on any package or reference page.")
        );
      } else {
        var pkgList = el("ul", "ref-tray-list");
        pkgNames.forEach(function (name) {
          var item = tray.packages[name];
          var li = el("li", "ref-tray-item");
          var link = el("a", "ref-owner ref-owner-pkg", name);
          link.href =
            "/" +
            tray.slug +
            "/-/packages/" +
            encodeURIComponent(name) +
            (item.release ? "?release=" + encodeURIComponent(item.release) : "");
          li.appendChild(link);
          if (item.version) li.appendChild(el("code", null, item.version));
          var rm = el("button", "button secondary ref-composer-mini-btn", "Remove");
          rm.type = "button";
          rm.addEventListener("click", function () {
            unstagePackage(name);
          });
          li.appendChild(rm);
          pkgList.appendChild(li);
        });
        pkgSec.appendChild(pkgList);
      }
      body.appendChild(pkgSec);

      // Staged option overrides
      var ovKeys = Object.keys(tray.overrides).sort();
      if (ovKeys.length > 0) {
        var ovSec = el("section", "ref-tray-section");
        ovSec.appendChild(el("h3", null, "Option overrides (" + ovKeys.length + ")"));
        var ovList = el("ul", "ref-tray-list");
        ovKeys.forEach(function (k) {
          var li = el("li", "ref-tray-item");
          li.appendChild(el("code", null, k));
          var rm = el("button", "button secondary ref-composer-mini-btn", "Remove");
          rm.type = "button";
          rm.addEventListener("click", function () {
            delete tray.overrides[k];
            saveTray(tray);
            syncBadge();
            renderDialog();
          });
          li.appendChild(rm);
          ovList.appendChild(li);
        });
        ovSec.appendChild(ovList);
        body.appendChild(ovSec);
      }

      // Live ability satisfaction summary
      var sat = analyzeSatisfaction(tray);
      if (sat.length > 0) {
        var satSec = el("section", "ref-tray-section");
        satSec.appendChild(el("h3", null, "Ability satisfaction (" + sat.length + ")"));
        satSec.appendChild(
          el(
            "p",
            "dim",
            "Client-side estimate from declared release handlers and staged packages — not verified host evaluation or live runtime state."
          )
        );
        var satList = el("ul", "ref-tray-list");
        sat.forEach(function (entry) {
          var li = el("li", "ref-tray-item ref-tray-sat-item");
          li.appendChild(el("code", null, entry.ability + "." + entry.operation + " [" + entry.instance + "]"));
          if (entry.state === "satisfied") {
            li.appendChild(el("span", "ref-badge ref-badge-good", "Satisfied"));
          } else if (entry.state === "needs-handler") {
            li.appendChild(el("span", "ref-badge ref-badge-readonly", "Needs handler"));
            var findLink = el("a", "ref-direct-link", "Find providers →");
            findLink.href =
              "/" +
              tray.slug +
              "/-/abilities?ability=" +
              encodeURIComponent(entry.ability) +
              "&role=handles" +
              (tray.release ? "&release=" + encodeURIComponent(tray.release) : "");
            li.appendChild(findLink);
          } else if (entry.state === "available-not-staged") {
            li.appendChild(el("span", "ref-badge ref-badge-default", "Handler not staged"));
            entry.pkgHandlers.forEach(function (h) {
              if (!tray.packages[h]) {
                var sb = el("button", "button secondary ref-composer-mini-btn", "+ Stage " + h);
                sb.type = "button";
                sb.addEventListener("click", function () {
                  stagePackage(h, { release: tray.release, platform: tray.platform });
                });
                li.appendChild(sb);
              }
            });
          } else {
            li.appendChild(el("span", "ref-badge ref-badge-default", "Multiple handlers"));
            entry.pkgHandlers.forEach(function (h) {
              if (!tray.packages[h]) {
                var sb = el("button", "button secondary ref-composer-mini-btn", "+ Stage " + h);
                sb.type = "button";
                sb.addEventListener("click", function () {
                  stagePackage(h, { release: tray.release, platform: tray.platform });
                });
                li.appendChild(sb);
              }
            });
          }
          if (entry.detail) {
            li.appendChild(el("span", "dim", entry.detail));
          }
          var rm = el("button", "button secondary ref-composer-mini-btn", "Remove");
          rm.type = "button";
          rm.addEventListener("click", function () {
            delete tray.effects[entry.key];
            saveTray(tray);
            syncBadge();
            renderDialog();
          });
          li.appendChild(rm);
          satList.appendChild(li);
        });
        satSec.appendChild(satList);
        body.appendChild(satSec);
      }

      // Export tabs
      var expSec = el("section", "ref-tray-section");
      expSec.appendChild(el("h3", null, "Export"));
      var tabs = el("div", "ref-composer-targets");
      var tabDefs = [
        { id: "host", label: "host.nix", filename: "host.nix" },
        { id: "module", label: "modules.d/custom.nix + apm", filename: "custom.nix" },
        { id: "handoff", label: "VM / Container", filename: "handoff.sh" },
      ];
      var codePre = el("pre", "ref-code-block ref-tray-export");
      var codeEl = document.createElement("code");
      codePre.appendChild(codeEl);

      var exportActions = el("div", "ref-composer-actions");
      var copyBtn = el("button", "copy", "Copy");
      copyBtn.type = "button";
      var dlBtn = el("button", "button secondary ref-composer-mini-btn", "Download .nix");
      dlBtn.type = "button";

      function updateExport() {
        var content;
        var fname = "host.nix";
        if (activeTab === "host") {
          content = generateHostNix(tray);
          fname = "host.nix";
          dlBtn.hidden = false;
        } else if (activeTab === "module") {
          content =
            generateModuleNix(tray) + "\n# Companion apm commands:\n" + generateApmCommands(tray);
          fname = "custom.nix";
          dlBtn.hidden = false;
        } else {
          content = generateHandoffCommands(tray);
          fname = "handoff.sh";
          dlBtn.hidden = true;
        }
        codeEl.textContent = content;
        dlBtn.setAttribute("data-dl-name", fname);
      }

      tabDefs.forEach(function (td) {
        var tb = el("button", "ref-composer-target-btn", td.label);
        tb.type = "button";
        tb.setAttribute("aria-pressed", td.id === activeTab ? "true" : "false");
        tb.addEventListener("click", function () {
          activeTab = td.id;
          Array.prototype.slice.call(tabs.children).forEach(function (b, i) {
            b.setAttribute("aria-pressed", tabDefs[i].id === activeTab ? "true" : "false");
          });
          updateExport();
        });
        tabs.appendChild(tb);
      });

      copyBtn.addEventListener("click", function () {
        copyText(codeEl.textContent, copyBtn);
      });
      dlBtn.addEventListener("click", function () {
        var fname = dlBtn.getAttribute("data-dl-name") || "host.nix";
        var raw = activeTab === "module" ? generateModuleNix(tray) : generateHostNix(tray);
        downloadFile(fname, raw);
      });

      exportActions.appendChild(copyBtn);
      exportActions.appendChild(dlBtn);
      expSec.appendChild(tabs);
      expSec.appendChild(codePre);
      expSec.appendChild(exportActions);
      body.appendChild(expSec);

      dialog.appendChild(body);
      updateExport();
    }

    function openTray() {
      renderDialog();
      if (dialog.showModal) dialog.showModal();
      else dialog.setAttribute("open", "");
    }

    function toggleTray() {
      if (dialog.open) dialog.close();
      else openTray();
    }

    toggleBtn.addEventListener("click", toggleTray);
    dialog.addEventListener("click", function (event) {
      if (event.target === dialog) dialog.close();
    });

    // --- Page-level `+ Stage` button injection ---------------------------
    var stageButtons = [];

    function syncStageButtons() {
      stageButtons.forEach(function (entry) {
        var staged = Boolean(tray.packages[entry.pkg]);
        entry.btn.textContent = staged ? "✓ Staged (" + entry.pkg + ")" : "+ Stage " + entry.pkg;
        entry.btn.setAttribute("aria-pressed", staged ? "true" : "false");
      });
    }

    function attachPackageStageButton(container, pkg, meta) {
      if (!container || !pkg || pkg.charAt(0) === "@") return;
      var btn = el("button", "button secondary ref-stage-btn", "+ Stage " + pkg);
      btn.type = "button";
      btn.setAttribute("data-ref-stage-pkg", pkg);
      btn.addEventListener("click", function () {
        togglePackage(pkg, meta);
      });
      container.appendChild(btn);
      stageButtons.push({ btn: btn, pkg: pkg });
    }

    if (pageData && pageData.pageKind === "docs" && pageData.package) {
      var coordActions = document.querySelector(".ref-coord-actions");
      attachPackageStageButton(coordActions, pageData.package, {
        version: pageData.version,
        platform: pageData.platform,
        release: pageData.release,
      });
    } else if (pageData && pageData.pageKind === "package" && pageData.package) {
      var h1 = document.querySelector("h1#overview");
      if (h1 && h1.parentElement) {
        var bar = el("div", "ref-stage-inline");
        attachPackageStageButton(bar, pageData.package, {
          version: pageData.version,
          platform: pageData.platform,
          release: pageData.release,
        });
        h1.insertAdjacentElement("afterend", bar);
      }
    } else if (pageData && pageData.pageKind === "abilities") {
      // Add `+ Stage handler` quick actions inside OperationDrawer footers.
      var opMap = Object.create(null);
      (pageData.operations || []).forEach(function (raw) {
        var id = raw.id || raw.domId;
        if (id) opMap[id] = raw;
      });
      Array.prototype.slice
        .call(document.querySelectorAll("details.ref-op"))
        .forEach(function (details) {
          var raw = opMap[details.id];
          if (!raw) return;
          var footer = details.querySelector(".ref-drawer-actions");
          if (!footer) return;
          var handlers = raw.h || raw.handlers || [];
          var pkg =
            handlers.find(function (h) {
              return h.charAt(0) !== "@";
            }) ||
            raw.pkg ||
            raw.package;
          if (pkg && pkg.charAt(0) !== "@") {
            attachPackageStageButton(footer, pkg, {
              release: pageData.release,
              platform: pageData.platform,
            });
          }
        });
    }

    // Wire `+ Stage override` / `+ Stage effect` inside interactive composers.
    function syncComposerStageButton(bar) {
      var composerBox = bar.closest(".ref-composer");
      var stageBtn = bar.querySelector("[data-ref-tray-stage-btn]");
      if (!composerBox || !stageBtn) return;
      var invalid = composerBox.getAttribute("data-ref-composer-valid") === "false";
      stageBtn.disabled = invalid;
      if (invalid) {
        stageBtn.title = "Fix validation issues before staging.";
      } else {
        stageBtn.removeAttribute("title");
      }
    }

    function enhanceComposerActions(bar) {
      if (bar.getAttribute("data-ref-tray-wired") === "1") {
        syncComposerStageButton(bar);
        return;
      }
      bar.setAttribute("data-ref-tray-wired", "1");
      var kind = bar.getAttribute("data-ref-composer-actions");
      var composerBox = bar.closest(".ref-composer");
      if (!composerBox) return;
      var stageBtn = el(
        "button",
        "button secondary ref-composer-mini-btn",
        kind === "operation" ? "+ Stage effect" : "+ Stage override"
      );
      stageBtn.type = "button";
      stageBtn.setAttribute("data-ref-tray-stage-btn", "1");
      stageBtn.addEventListener("click", function () {
        if (composerBox.getAttribute("data-ref-composer-valid") === "false") {
          syncComposerStageButton(bar);
          return;
        }
        var assign = composerBox.getAttribute("data-ref-composer-nix") || "";
        var pkg = composerBox.getAttribute("data-ref-composer-package") || "";
        if (!assign) return;
        if (kind === "operation") {
          var inst = composerBox.getAttribute("data-ref-composer-instance") || "main";
          var details = composerBox.closest("details.ref-op");
          var rawOp = null;
          if (pageData && details) {
            (pageData.operations || []).forEach(function (o) {
              if ((o.id || o.domId) === details.id) rawOp = o;
            });
          }
          var opSnap = details && details.id ? composerSnapshotsByAnchor[details.id] : null;
          var abilityName =
            bar.getAttribute("data-ref-ability") ||
            (opSnap && opSnap.ability) ||
            (rawOp && (rawOp.ab || rawOp.ability)) ||
            "";
          var opName =
            bar.getAttribute("data-ref-operation") ||
            (opSnap && opSnap.operation) ||
            (rawOp && (rawOp.op || rawOp.name)) ||
            "";
          if (!abilityName || !opName) {
            var combined = composerBox.getAttribute("data-ref-composer-ability") || "";
            var lastDot = combined.lastIndexOf(".");
            if (lastDot > 0) {
              abilityName = abilityName || combined.slice(0, lastDot);
              opName = opName || combined.slice(lastDot + 1);
            } else {
              abilityName = abilityName || combined;
            }
          }
          var opSecrets = (
            opSnap && Array.isArray(opSnap.secrets) ? opSnap.secrets : []
          ).concat(extractSecretsFromAssignment(assign));
          var dedupOpSecrets = [];
          opSecrets.forEach(function (s) {
            if (typeof s === "string" && s.trim() && dedupOpSecrets.indexOf(s.trim()) === -1) {
              dedupOpSecrets.push(s.trim());
            }
          });
          stageEffect({
            package: pkg,
            ability: abilityName,
            operation: opName,
            instance: inst,
            assignment: assign,
            handlers: (rawOp && (rawOp.h || rawOp.handlers)) || [],
            handlerAvailable: Boolean(rawOp && (rawOp.ha || rawOp.handlerAvailable)),
            secrets: dedupOpSecrets,
          });
        } else {
          var optDetails = composerBox.closest("details");
          var optPath = composerBox.getAttribute("data-ref-composer-path") || "";
          var optSnap =
            (optDetails && optDetails.id && composerSnapshotsByAnchor[optDetails.id]) ||
            (optPath && composerSnapshotsByPath[optPath]) ||
            null;
          var pathArr =
            optSnap && Array.isArray(optSnap.path) && optSnap.path.length > 0
              ? optSnap.path
              : optPath.split(".");
          var secrets = (
            optSnap && Array.isArray(optSnap.secrets) ? optSnap.secrets : []
          ).concat(extractSecretsFromAssignment(assign));
          var dedupSecrets = [];
          secrets.forEach(function (s) {
            if (typeof s === "string" && s.trim() && dedupSecrets.indexOf(s.trim()) === -1) {
              dedupSecrets.push(s.trim());
            }
          });
          stageOverride(pkg, pathArr, assign, dedupSecrets);
        }
        stageBtn.textContent = "✓ Staged";
        setTimeout(function () {
          stageBtn.textContent = kind === "operation" ? "+ Stage effect" : "+ Stage override";
        }, 1200);
      });
      bar.appendChild(stageBtn);
      syncComposerStageButton(bar);
    }

    Array.prototype.slice
      .call(document.querySelectorAll("[data-ref-composer-actions]"))
      .forEach(enhanceComposerActions);
    document.addEventListener("aos:composer-change", function () {
      Array.prototype.slice
        .call(document.querySelectorAll("[data-ref-composer-actions]"))
        .forEach(enhanceComposerActions);
    });

    // --- Release compare "Filter to My System" toggle --------------------
    var compareFilterBtn = document.querySelector("[data-ref-tray-filter]");
    var compareFilterActive = false;

    function applyCompareFilter() {
      if (!compareFilterBtn) return;
      compareFilterBtn.hidden = false;
      var items = Array.prototype.slice.call(
        document.querySelectorAll("[data-ref-compare-pkg]")
      );
      if (!items.length) return;
      var shown = 0;
      items.forEach(function (row) {
        var pkg = row.getAttribute("data-ref-compare-pkg") || "";
        var match = !compareFilterActive || Boolean(tray.packages[pkg]);
        row.hidden = !match;
        if (match) shown += 1;
      });
      var status = document.querySelector("[data-ref-tray-filter-status]");
      if (status) {
        if (!status.hasAttribute("data-orig-summary")) {
          status.setAttribute("data-orig-summary", status.textContent);
        }
        status.textContent = compareFilterActive
          ? "Filtered to My System: " + shown + " of " + items.length + " changed packages."
          : status.getAttribute("data-orig-summary");
      }
    }

    if (compareFilterBtn) {
      compareFilterBtn.addEventListener("click", function () {
        compareFilterActive = !compareFilterActive;
        compareFilterBtn.setAttribute(
          "aria-pressed",
          compareFilterActive ? "true" : "false"
        );
        compareFilterBtn.textContent = compareFilterActive
          ? "Showing My System (reset)"
          : "Filter to My System";
        applyCompareFilter();
      });
    }

    // --- Hotkeys `t` (toggle tray) and `s` (stage current package/row) ---
    document.addEventListener("keydown", function (event) {
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      if (isTypingTarget(event.target)) return;
      if (event.key === "t") {
        event.preventDefault();
        toggleTray();
        return;
      }
      if (event.key === "s") {
        if (dialog.open) return;
        var cursor = document.querySelector(".ref-cursor");
        var cursorPkg = cursor && cursor.getAttribute("data-ref-package");
        var targetPkg = cursorPkg || (pageData && pageData.package);
        if (targetPkg && targetPkg.charAt(0) !== "@") {
          event.preventDefault();
          togglePackage(targetPkg, {
            version: pageData && pageData.version,
            platform: pageData && pageData.platform,
            release: pageData && pageData.release,
          });
        }
      }
    });

    syncBadge();
  }

  // --- Active Local Snapshot Overlay Decorator ---------------------------
  function readOverlay() {
    try {
      var raw = window.sessionStorage && window.sessionStorage.getItem(OVERLAY_KEY);
      if (!raw) return null;
      var parsed = JSON.parse(raw);
      return isPlainObject(parsed) ? parsed : null;
    } catch (_) {
      return null;
    }
  }

  function clearOverlay() {
    try {
      if (window.sessionStorage) window.sessionStorage.removeItem(OVERLAY_KEY);
    } catch (_) {
      /* ignore */
    }
    var banner = document.getElementById("ref-snapshot-overlay-banner");
    if (banner) banner.remove();
    Array.prototype.slice
      .call(document.querySelectorAll("[data-ref-overlay-badge]"))
      .forEach(function (node) {
        node.remove();
      });
  }

  function applySnapshotOverlay() {
    var existing = document.getElementById("ref-snapshot-overlay-banner");
    if (existing) existing.remove();
    Array.prototype.slice
      .call(document.querySelectorAll("[data-ref-overlay-badge]"))
      .forEach(function (node) {
        node.remove();
      });

    var overlay = readOverlay();
    if (!overlay) return;

    var main = document.getElementById("main-content");
    if (main) {
      var banner = el("div", "ref-overlay-banner");
      banner.id = "ref-snapshot-overlay-banner";
      banner.setAttribute("role", "status");
      var pkgCount = Object.keys(overlay.packages || {}).length;
      var effCount = Object.keys(overlay.activeEffects || {}).reduce(function (acc, k) {
        return acc + (overlay.activeEffects[k] || []).length;
      }, 0);
      banner.appendChild(el("span", "ref-badge ref-badge-good", "Local snapshot overlay"));
      banner.appendChild(
        el(
          "span",
          null,
          "Local only · Never uploaded" +
            (overlay.system ? " · " + overlay.system : "") +
            " · " +
            pkgCount +
            " pkgs · " +
            effCount +
            " desired effects"
        )
      );
      var inspectLink = el("a", "ref-direct-link", "Open snapshot →");
      inspectLink.href = "/-/runtime-abilities";
      var clearBtn = el("button", "button secondary ref-composer-mini-btn", "Clear overlay");
      clearBtn.type = "button";
      clearBtn.addEventListener("click", clearOverlay);
      var actions = el("span", "ref-drawer-actions");
      actions.appendChild(inspectLink);
      actions.appendChild(clearBtn);
      banner.appendChild(actions);
      main.insertBefore(banner, main.firstChild);
    }

    var pageData = readPageData();
    if (!pageData) return;

    // 1. Decorate package version drift & OS requirement mismatch on /-/packages and /-/docs.
    if (
      (pageData.pageKind === "package" || pageData.pageKind === "docs") &&
      pageData.package
    ) {
      var overlayPkgs = isPlainObject(overlay.packages) ? overlay.packages : {};
      var snapshotVer =
        typeof overlayPkgs[pageData.package] === "string"
          ? overlayPkgs[pageData.package]
          : null;
      var hostAnchor =
        document.querySelector(".ref-coord-strip") ||
        document.querySelector("h1#overview");
      if (snapshotVer && hostAnchor) {
        var drift =
          pageData.version && snapshotVer !== pageData.version
            ? "Snapshot " + snapshotVer + " · Drift vs " + pageData.version
            : "Snapshot " + snapshotVer + " · Matches release";
        var driftBadge = el(
          "span",
          "ref-badge " +
            (pageData.version && snapshotVer !== pageData.version
              ? "ref-badge-readonly"
              : "ref-badge-good"),
          drift
        );
        driftBadge.setAttribute("data-ref-overlay-badge", "1");
        hostAnchor.appendChild(driftBadge);
      }
      if (
        isPlainObject(overlay.osRelease) &&
        pageData.packageMeta &&
        Array.isArray(pageData.packageMeta.osRequirements) &&
        hostAnchor
      ) {
        var hostOsVer =
          typeof overlay.osRelease.version === "string" ? overlay.osRelease.version : "";
        pageData.packageMeta.osRequirements.forEach(function (req) {
          if (req && req.osVersion && hostOsVer) {
            var majorMatch = req.osVersion.replace(/^[\^~>=<]+/, "").split(".")[0];
            var hostMajor = hostOsVer.split(".")[0];
            if (majorMatch && hostMajor && majorMatch !== hostMajor) {
              var warn = el(
                "span",
                "ref-badge ref-diff-badge-removed",
                "OS req warning: snapshot " + hostOsVer + " vs " + req.osVersion
              );
              warn.setAttribute("data-ref-overlay-badge", "1");
              hostAnchor.appendChild(warn);
            }
          }
        });
      }
    }

    // 2. Decorate AbilityOperationRow cards with active desired effects & bound handlers.
    var activeEffects = isPlainObject(overlay.activeEffects) ? overlay.activeEffects : {};
    var boundHandlers = isPlainObject(overlay.boundHandlers) ? overlay.boundHandlers : {};
    Array.prototype.slice
      .call(document.querySelectorAll("details.ref-op"))
      .forEach(function (row) {
        var ab = row.getAttribute("data-ref-ability") || "";
        var op = row.getAttribute("data-ref-operation") || "";
        var key = ab + "." + op;
        var head = row.querySelector(".ref-op-head");
        if (!head) return;
        var effs = activeEffects[key];
        if (effs && effs.length > 0) {
          var eb = el(
            "span",
            "ref-badge ref-badge-default",
            "Snapshot: " + effs.length + " desired"
          );
          eb.setAttribute("data-ref-overlay-badge", "1");
          head.appendChild(eb);
        }
        var hs = boundHandlers[key];
        if (hs && hs.length > 0) {
          var hb = el("span", "ref-badge ref-badge-good", "Bound: " + hs.join(", "));
          hb.setAttribute("data-ref-overlay-badge", "1");
          head.appendChild(hb);
        }
      });
  }

  function boot() {
    initTray();
    applySnapshotOverlay();
    document.addEventListener("aos:snapshot-overlay-change", applySnapshotOverlay);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
