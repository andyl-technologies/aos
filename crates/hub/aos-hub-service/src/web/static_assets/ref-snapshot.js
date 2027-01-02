// First-party, same-origin zero-upload local host snapshot inspector and
// Hub catalog overlay controller (`/_assets/ref-snapshot.js`).
//
// Strictly compatible with `default-src 'self'; frame-ancestors 'none'`:
// zero inline styles, zero dynamic code execution, zero raw HTML string
// interpolation. Parses `options.json` (`aos.module.documentation`) and/or
// `transaction.json` (`aos.package.transaction`) 100% client-side in browser
// memory without uploading bytes to the Hub. The underlying server POST form
// remains intact as the zero-JS fallback.
(function () {
  "use strict";

  var OVERLAY_KEY = "aos-hub:snapshot-overlay:v1";
  var DEFAULT_MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024;
  var MAX_RENDERED_WAVE_NODES = 200;
  var MAX_RENDERED_RETIRE = 100;

  function isPlainObject(val) {
    return Boolean(val && typeof val === "object" && !Array.isArray(val));
  }

  function utf8ByteLength(str) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(str).length;
    }
    return str.length * 2;
  }

  function formatByteLimit(bytes) {
    if (bytes >= 1024 * 1024) {
      return (bytes / (1024 * 1024)).toFixed(1) + " MiB";
    }
    return Math.ceil(bytes / 1024) + " KiB";
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  // Computes exact topological execution waves via Kahn's algorithm over all
  // deduplicated `graph.nodes` keys (preserving `graph.order` tie-breaking when
  // present), cleanly detecting cycles and unresolved dependency IDs.
  function computeExecutionWaves(graph) {
    var rawNodes = isPlainObject(graph) && isPlainObject(graph.nodes) ? graph.nodes : {};
    var validNodes = Object.create(null);
    Object.keys(rawNodes).forEach(function (id) {
      if (isPlainObject(rawNodes[id])) validNodes[id] = rawNodes[id];
    });

    var orderedIds = [];
    var seen = Object.create(null);
    if (isPlainObject(graph) && Array.isArray(graph.order)) {
      graph.order.forEach(function (id) {
        if (typeof id === "string" && validNodes[id] && !seen[id]) {
          seen[id] = true;
          orderedIds.push(id);
        }
      });
    }
    Object.keys(validNodes)
      .sort()
      .forEach(function (id) {
        if (!seen[id]) {
          seen[id] = true;
          orderedIds.push(id);
        }
      });

    var rankById = Object.create(null);
    orderedIds.forEach(function (id, idx) {
      rankById[id] = idx;
    });

    var inDegree = Object.create(null);
    var dependents = Object.create(null);
    var unresolvedById = Object.create(null);
    var unresolvedCount = 0;

    orderedIds.forEach(function (id) {
      inDegree[id] = 0;
      dependents[id] = [];
      unresolvedById[id] = [];
    });

    orderedIds.forEach(function (id) {
      var node = validNodes[id];
      var deps = Array.isArray(node.dependencies) ? node.dependencies : [];
      var seenDeps = Object.create(null);
      deps.forEach(function (depId) {
        if (typeof depId !== "string" || !depId || seenDeps[depId]) return;
        seenDeps[depId] = true;
        if (validNodes[depId]) {
          inDegree[id] += 1;
          dependents[depId].push(id);
        } else {
          unresolvedById[id].push(depId);
          unresolvedCount += 1;
        }
      });
    });

    var currentWave = orderedIds.filter(function (id) {
      return inDegree[id] === 0;
    });
    var waves = [];
    var visitedCount = 0;

    while (currentWave.length > 0) {
      currentWave.sort(function (a, b) {
        return rankById[a] - rankById[b];
      });
      var waveEntries = currentWave.map(function (id) {
        visitedCount += 1;
        return {
          id: id,
          node: validNodes[id],
          unresolvedDeps: unresolvedById[id],
        };
      });
      waves.push(waveEntries);

      var nextWave = [];
      currentWave.forEach(function (id) {
        dependents[id].forEach(function (child) {
          inDegree[child] -= 1;
          if (inDegree[child] === 0) nextWave.push(child);
        });
      });
      currentWave = nextWave;
    }

    var cycleNodes = [];
    if (visitedCount < orderedIds.length) {
      orderedIds.forEach(function (id) {
        if (inDegree[id] > 0) {
          cycleNodes.push({
            id: id,
            node: validNodes[id],
            unresolvedDeps: unresolvedById[id],
          });
        }
      });
    }

    return {
      waves: waves,
      cycleNodes: cycleNodes,
      unresolvedCount: unresolvedCount,
      totalNodes: orderedIds.length,
    };
  }

  function extractOverlaySummary(docsState) {
    var summary = {
      v: 1,
      system: null,
      osRelease: null,
      packages: {},
      activeEffects: {},
      boundHandlers: {},
      retireCount: 0,
      savedAt: Date.now(),
    };

    if (isPlainObject(docsState.optionsDoc)) {
      var doc = docsState.optionsDoc;
      if (typeof doc.system === "string" && doc.system) summary.system = doc.system;
      if (isPlainObject(doc.osRelease)) summary.osRelease = doc.osRelease;
      var docPkgs = Array.isArray(doc.packages) ? doc.packages : [];
      docPkgs.forEach(function (pkg) {
        if (
          isPlainObject(pkg) &&
          typeof pkg.name === "string" &&
          pkg.name &&
          typeof pkg.version === "string" &&
          pkg.version
        ) {
          summary.packages[pkg.name] = pkg.version;
        }
      });
      var abilities = isPlainObject(doc.abilities) ? doc.abilities : {};
      Object.keys(abilities).forEach(function (ab) {
        var ops = isPlainObject(abilities[ab]) ? abilities[ab] : {};
        Object.keys(ops).forEach(function (op) {
          var ref = ops[op];
          if (!isPlainObject(ref)) return;
          var key = ab + "." + op;
          if (Array.isArray(ref.configuredEffects) && ref.configuredEffects.length > 0) {
            summary.activeEffects[key] = ref.configuredEffects
              .filter(function (item) {
                return typeof item === "string" && item.length > 0;
              })
              .slice(0, 32);
          }
          var handlers =
            isPlainObject(ref.sources) && Array.isArray(ref.sources.handler)
              ? ref.sources.handler
                  .map(function (s) {
                    return isPlainObject(s) && typeof s.owner === "string" ? s.owner : null;
                  })
                  .filter(Boolean)
              : [];
          if (handlers.length > 0) {
            var uniq = [];
            handlers.forEach(function (h) {
              if (uniq.indexOf(h) === -1) uniq.push(h);
            });
            summary.boundHandlers[key] = uniq;
          }
        });
      });
    }

    if (isPlainObject(docsState.transactionDoc)) {
      var tx = docsState.transactionDoc;
      if (typeof tx.system === "string" && tx.system && !summary.system) {
        summary.system = tx.system;
      }
      summary.retireCount = Array.isArray(tx.retire) ? tx.retire.length : 0;
      var nodes =
        isPlainObject(tx.graph) && isPlainObject(tx.graph.nodes) ? tx.graph.nodes : {};
      Object.keys(nodes).forEach(function (id) {
        var node = nodes[id];
        if (!isPlainObject(node)) return;
        var identity = Array.isArray(node.identity) ? node.identity : [];
        var ab = identity.length >= 4 ? identity[1] : identity[0] || "";
        var op = identity.length >= 4 ? identity[2] : identity[1] || "";
        var inst = identity[identity.length - 1] || id;
        if (typeof ab === "string" && ab && typeof op === "string" && op) {
          var key = ab + "." + op;
          if (!summary.activeEffects[key]) summary.activeEffects[key] = [];
          var instStr = String(inst);
          if (summary.activeEffects[key].indexOf(instStr) === -1) {
            summary.activeEffects[key].push(instStr);
          }
          var handlerLabel =
            isPlainObject(node.handler) &&
            node.handler.kind === "process" &&
            typeof node.handler.executable === "string" &&
            node.handler.executable
              ? node.handler.executable
              : typeof node.owner === "string"
                ? node.owner
                : "";
          if (handlerLabel) {
            if (!summary.boundHandlers[key]) summary.boundHandlers[key] = [];
            if (summary.boundHandlers[key].indexOf(handlerLabel) === -1) {
              summary.boundHandlers[key].push(handlerLabel);
            }
          }
        }
      });
    }

    return summary;
  }

  function hasOverlayActive() {
    try {
      return Boolean(window.sessionStorage && window.sessionStorage.getItem(OVERLAY_KEY));
    } catch (_) {
      return false;
    }
  }

  function init() {
    var root = document.getElementById("ref-snapshot-workspace");
    var form = document.querySelector("form.document-form");
    var textarea = document.getElementById("runtime-json");
    if (!root || !form || !textarea) return;

    root.hidden = false;
    var limitAttr = Number(textarea.getAttribute("data-limit"));
    var maxSnapshotBytes =
      Number.isFinite(limitAttr) && limitAttr > 0
        ? limitAttr
        : DEFAULT_MAX_SNAPSHOT_BYTES;
    var state = { optionsDoc: null, transactionDoc: null };

    // Build enhanced zero-upload dropzone & controls.
    var header = el("div", "ref-snapshot-head");
    header.appendChild(el("span", "ref-badge ref-badge-good", "Local only · Never uploaded"));
    header.appendChild(
      el(
        "span",
        "dim",
        "Files are parsed exclusively in browser memory; nothing is sent over the network."
      )
    );
    root.appendChild(header);

    var dropzone = el("div", "ref-snapshot-dropzone");
    dropzone.setAttribute("tabindex", "0");
    dropzone.appendChild(
      el(
        "p",
        "ref-snapshot-drop-title",
        "Drop local options.json and/or transaction.json here, or select files"
      )
    );
    var fileInput = document.createElement("input");
    fileInput.type = "file";
    fileInput.multiple = true;
    fileInput.accept = "application/json,.json";
    fileInput.className = "ref-snapshot-file";
    fileInput.setAttribute("aria-label", "Select local options.json or transaction.json");
    dropzone.appendChild(fileInput);
    root.appendChild(dropzone);

    var overlayBar = el("div", "ref-snapshot-overlay-bar");
    var overlayToggle = el("label", "ref-composer-toggle");
    var overlayCb = document.createElement("input");
    overlayCb.type = "checkbox";
    overlayCb.checked = hasOverlayActive();
    overlayToggle.appendChild(overlayCb);
    overlayToggle.appendChild(
      el(
        "span",
        null,
        "Overlay on Hub catalog (stores compact summary in sessionStorage only)"
      )
    );
    var clearBtn = el("button", "button secondary ref-composer-mini-btn", "Clear snapshot");
    clearBtn.type = "button";
    overlayBar.appendChild(overlayToggle);
    overlayBar.appendChild(clearBtn);
    root.appendChild(overlayBar);

    var errorEl = el("p", "ref-composer-field-error");
    errorEl.setAttribute("role", "alert");
    errorEl.hidden = true;
    root.appendChild(errorEl);

    var output = el("div", "ref-snapshot-output");
    root.appendChild(output);

    function syncOverlayStorage() {
      try {
        if (!window.sessionStorage) return;
        if (overlayCb.checked && (state.optionsDoc || state.transactionDoc)) {
          var summary = extractOverlaySummary(state);
          window.sessionStorage.setItem(OVERLAY_KEY, JSON.stringify(summary));
        } else if (!overlayCb.checked) {
          window.sessionStorage.removeItem(OVERLAY_KEY);
        }
      } catch (_) {
        /* sessionStorage unavailable */
      }
      document.dispatchEvent(new CustomEvent("aos:snapshot-overlay-change"));
    }

    function ingestJsonText(rawText, label) {
      if (typeof rawText !== "string") {
        errorEl.textContent = (label || "Document") + ": expected UTF-8 JSON text.";
        errorEl.hidden = false;
        return;
      }
      var byteLen = utf8ByteLength(rawText);
      if (byteLen > maxSnapshotBytes) {
        errorEl.textContent =
          (label || "Document") +
          " exceeds the " +
          formatByteLimit(maxSnapshotBytes) +
          " local inspection size limit.";
        errorEl.hidden = false;
        return;
      }
      var parsed;
      try {
        parsed = JSON.parse(rawText);
      } catch (err) {
        errorEl.textContent =
          (label || "Document") +
          ": invalid JSON (" +
          (err && err.message ? err.message : "parse error") +
          ")";
        errorEl.hidden = false;
        return;
      }
      if (!isPlainObject(parsed)) {
        errorEl.textContent = "Expected a JSON object.";
        errorEl.hidden = false;
        return;
      }
      if (parsed.schema === "aos.module.documentation") {
        state.optionsDoc = parsed;
        errorEl.hidden = true;
      } else if (parsed.schema === "aos.package.transaction") {
        state.transactionDoc = parsed;
        errorEl.hidden = true;
      } else {
        errorEl.textContent =
          'Unsupported schema "' +
          String(parsed.schema || "(missing)") +
          '". Expected "aos.module.documentation" or "aos.package.transaction".';
        errorEl.hidden = false;
        return;
      }
      syncOverlayStorage();
      renderWorkspace();
    }

    function renderWorkspace() {
      while (output.firstChild) output.removeChild(output.firstChild);
      if (!state.optionsDoc && !state.transactionDoc) return;

      var optCount =
        state.optionsDoc && Array.isArray(state.optionsDoc.options)
          ? state.optionsDoc.options.length
          : 0;
      var abCount =
        state.optionsDoc && isPlainObject(state.optionsDoc.abilities)
          ? Object.keys(state.optionsDoc.abilities).length
          : 0;
      var txNodeCount =
        state.transactionDoc &&
        isPlainObject(state.transactionDoc.graph) &&
        isPlainObject(state.transactionDoc.graph.nodes)
          ? Object.keys(state.transactionDoc.graph.nodes).length
          : 0;
      var txRetireCount =
        state.transactionDoc && Array.isArray(state.transactionDoc.retire)
          ? state.transactionDoc.retire.length
          : 0;

      // Truthfulness separation banner.
      var truth = el("div", "ref-snapshot-truth-grid");
      var declaredCard = el("div", "ref-snapshot-truth-card");
      declaredCard.appendChild(el("span", "ref-badge ref-badge-default", "Declared Surface"));
      declaredCard.appendChild(
        el(
          "p",
          "dim",
          state.optionsDoc
            ? "Loaded aos.module.documentation (" +
                optCount +
                " options, " +
                abCount +
                " ability families). Static declarations, not observed live state."
            : "Not loaded — drop options.json to inspect declared options and ability contracts."
        )
      );

      var desiredCard = el("div", "ref-snapshot-truth-card");
      desiredCard.appendChild(el("span", "ref-badge ref-badge-good", "Desired Transaction"));
      desiredCard.appendChild(
        el(
          "p",
          "dim",
          state.transactionDoc
            ? "Loaded aos.package.transaction (" +
                txNodeCount +
                " desired effects, " +
                txRetireCount +
                " retirements). Planned execution graph, not executed results."
            : "Not loaded — drop transaction.json to inspect topological execution waves and retirements."
        )
      );

      var reportedCard = el("div", "ref-snapshot-truth-card");
      reportedCard.appendChild(el("span", "ref-badge ref-badge-readonly", "Reported Outputs"));
      reportedCard.appendChild(
        el(
          "p",
          "dim",
          "No NativeDeploymentReport loaded. Displayed declarations and transactions are never asserted live host outputs."
        )
      );
      truth.appendChild(declaredCard);
      truth.appendChild(desiredCard);
      truth.appendChild(reportedCard);
      output.appendChild(truth);

      // 1. Desired transaction waves + retirements.
      if (state.transactionDoc) {
        var tx = state.transactionDoc;
        var txSec = el("section", "ref-doc-section");
        txSec.appendChild(
          el(
            "h2",
            null,
            "Desired transaction waves (" +
              (Array.isArray(tx.scope) ? tx.scope.join(":") : "host") +
              " · " +
              (typeof tx.system === "string" && tx.system ? tx.system : "unknown") +
              ")"
          )
        );
        var topo = computeExecutionWaves(tx.graph);
        if (topo.cycleNodes.length > 0) {
          var cycleNames = topo.cycleNodes
            .slice(0, 12)
            .map(function (c) {
              return c.id;
            })
            .join(", ");
          var cycleWarn = el(
            "p",
            "ref-composer-field-error",
            "Dependency cycle detected involving " +
              topo.cycleNodes.length +
              " node" +
              (topo.cycleNodes.length === 1 ? "" : "s") +
              ": " +
              cycleNames +
              (topo.cycleNodes.length > 12
                ? " (+" + (topo.cycleNodes.length - 12) + " more)"
                : "")
          );
          cycleWarn.setAttribute("role", "alert");
          txSec.appendChild(cycleWarn);
        }
        if (topo.unresolvedCount > 0) {
          txSec.appendChild(
            el(
              "p",
              "ref-composer-hint",
              "Notice: " +
                topo.unresolvedCount +
                " dependency reference" +
                (topo.unresolvedCount === 1 ? "" : "s") +
                " did not match a node in graph.nodes (flagged per effect below)."
            )
          );
        }
        if (topo.waves.length === 0 && topo.cycleNodes.length === 0) {
          txSec.appendChild(el("p", "dim", "No desired effects in transaction graph."));
        } else if (topo.waves.length > 0) {
          var waveGrid = el("div", "ref-wave-grid");
          var renderedNodes = 0;
          var omittedNodes = 0;
          topo.waves.forEach(function (waveNodes, idx) {
            var remainingBudget = Math.max(0, MAX_RENDERED_WAVE_NODES - renderedNodes);
            if (remainingBudget === 0) {
              omittedNodes += waveNodes.length;
              return;
            }
            var waveBox = el("div", "ref-wave-box");
            waveBox.appendChild(
              el("h3", "ref-wave-title", "Wave " + idx + " (" + waveNodes.length + ")")
            );
            var list = el("ul", "ref-wave-list");
            var visibleSlice = waveNodes.slice(0, remainingBudget);
            var waveOmitted = waveNodes.length - visibleSlice.length;
            renderedNodes += visibleSlice.length;
            omittedNodes += waveOmitted;

            visibleSlice.forEach(function (entry) {
              var n = entry.node;
              var li = el("li", "ref-wave-node");
              var head = el("div", "ref-wave-node-head");
              head.appendChild(
                el(
                  "code",
                  null,
                  Array.isArray(n.identity) ? n.identity.join(".") : entry.id
                )
              );
              head.appendChild(
                el(
                  "span",
                  "ref-badge",
                  typeof n.owner === "string" && n.owner ? n.owner : "unknown"
                )
              );
              var phase =
                typeof n.phase === "string" && n.phase ? n.phase : "installation";
              head.appendChild(
                el(
                  "span",
                  "ref-badge " +
                    (phase === "startup" ? "ref-badge-readonly" : "ref-badge-default"),
                  phase
                )
              );
              if (typeof n.lifetime === "string" && n.lifetime) {
                head.appendChild(el("span", "ref-badge", n.lifetime));
              }
              if (isPlainObject(n.handler) && typeof n.handler.kind === "string" && n.handler.kind) {
                head.appendChild(el("span", "ref-badge", n.handler.kind));
              }
              if (entry.unresolvedDeps.length > 0) {
                head.appendChild(
                  el(
                    "span",
                    "ref-badge ref-badge-readonly",
                    "Unresolved deps (" + entry.unresolvedDeps.length + ")"
                  )
                );
              }
              li.appendChild(head);
              if (Array.isArray(n.dependencies) && n.dependencies.length > 0) {
                li.appendChild(
                  el(
                    "p",
                    "ref-composer-hint",
                    "Depends on: " + n.dependencies.join(", ")
                  )
                );
              }
              if (entry.unresolvedDeps.length > 0) {
                li.appendChild(
                  el(
                    "p",
                    "ref-composer-field-error",
                    "Missing dependency IDs: " + entry.unresolvedDeps.join(", ")
                  )
                );
              }
              list.appendChild(li);
            });
            if (waveOmitted > 0) {
              list.appendChild(
                el(
                  "li",
                  "ref-wave-node dim",
                  "+" + waveOmitted + " more nodes in wave " + idx
                )
              );
            }
            waveBox.appendChild(list);
            waveGrid.appendChild(waveBox);
          });
          txSec.appendChild(waveGrid);
          if (omittedNodes > 0) {
            txSec.appendChild(
              el(
                "p",
                "dim",
                "+" +
                  omittedNodes +
                  " more wave nodes omitted (showing first " +
                  MAX_RENDERED_WAVE_NODES +
                  " of " +
                  topo.totalNodes +
                  " to keep browser rendering responsive)."
              )
            );
          }
        }

        var retire = Array.isArray(tx.retire) ? tx.retire : [];
        var retSec = el("div", "ref-drawer-section");
        retSec.appendChild(el("h3", "ref-doc-subhead", "Retire entries (" + retire.length + ")"));
        if (retire.length === 0) {
          retSec.appendChild(el("p", "dim", "No retirements scheduled in this transaction."));
        } else {
          var rlist = el("ul", "ref-chips");
          retire.slice(0, MAX_RENDERED_RETIRE).forEach(function (rid) {
            var item = el("li", "ref-chip ref-diff-badge-removed", String(rid));
            rlist.appendChild(item);
          });
          if (retire.length > MAX_RENDERED_RETIRE) {
            rlist.appendChild(
              el(
                "li",
                "ref-chip ref-chip-more",
                "+" + (retire.length - MAX_RENDERED_RETIRE) + " more"
              )
            );
          }
          retSec.appendChild(rlist);
        }
        txSec.appendChild(retSec);
        output.appendChild(txSec);
      }

      // 2. Declared surface summary (packages, OS requirements, abilities, options count).
      if (state.optionsDoc) {
        var doc = state.optionsDoc;
        var docSec = el("section", "ref-doc-section");
        docSec.appendChild(
          el(
            "h2",
            null,
            "Declared surface (" +
              (Array.isArray(doc.scope) ? doc.scope.join(":") : "scope") +
              " · " +
              (typeof doc.system === "string" && doc.system ? doc.system : "unknown") +
              ")"
          )
        );
        var pkgs = Array.isArray(doc.packages)
          ? doc.packages.filter(isPlainObject)
          : [];
        var pkgList = el("ul", "ref-chips");
        pkgs.slice(0, 60).forEach(function (p) {
          var name = typeof p.name === "string" && p.name ? p.name : "(unnamed)";
          var ver = typeof p.version === "string" ? p.version : "";
          pkgList.appendChild(el("li", "ref-chip", ver ? name + " " + ver : name));
        });
        if (pkgs.length > 60) {
          pkgList.appendChild(el("li", "ref-chip ref-chip-more", "+" + (pkgs.length - 60) + " more"));
        }
        docSec.appendChild(el("h3", "ref-doc-subhead", "Evaluated packages (" + pkgs.length + ")"));
        docSec.appendChild(pkgList);

        var abilitiesObj = isPlainObject(doc.abilities) ? doc.abilities : {};
        var abKeys = Object.keys(abilitiesObj).sort();
        if (abKeys.length > 0) {
          docSec.appendChild(el("h3", "ref-doc-subhead", "Declared abilities (" + abKeys.length + ")"));
          var abList = el("ul", "ref-chips");
          abKeys.forEach(function (ab) {
            var ops = isPlainObject(abilitiesObj[ab]) ? Object.keys(abilitiesObj[ab]) : [];
            abList.appendChild(el("li", "ref-chip", ab + " (" + ops.length + " ops)"));
          });
          docSec.appendChild(abList);
        }
        output.appendChild(docSec);
      }
    }

    function readFiles(fileList) {
      Array.prototype.slice.call(fileList || []).forEach(function (file) {
        if (!file) return;
        if (typeof file.size === "number" && file.size > maxSnapshotBytes) {
          errorEl.textContent =
            file.name +
            " exceeds the " +
            formatByteLimit(maxSnapshotBytes) +
            " local inspection size limit.";
          errorEl.hidden = false;
          return;
        }
        file
          .text()
          .then(function (text) {
            ingestJsonText(text, file.name);
          })
          .catch(function () {
            errorEl.textContent = "Could not read local file " + file.name + ".";
            errorEl.hidden = false;
          });
      });
    }

    fileInput.addEventListener("change", function () {
      readFiles(fileInput.files);
    });
    dropzone.addEventListener("dragover", function (event) {
      event.preventDefault();
      dropzone.classList.add("ref-snapshot-drop-active");
    });
    dropzone.addEventListener("dragleave", function () {
      dropzone.classList.remove("ref-snapshot-drop-active");
    });
    dropzone.addEventListener("drop", function (event) {
      event.preventDefault();
      dropzone.classList.remove("ref-snapshot-drop-active");
      if (event.dataTransfer && event.dataTransfer.files) {
        readFiles(event.dataTransfer.files);
      }
    });

    // Intercept form submit when JS is active so pasted JSON is also inspected
    // 100% client-side with zero upload! Without JS, the form POSTs normally.
    form.addEventListener("submit", function (event) {
      var raw = textarea.value.trim();
      if (!raw) return;
      event.preventDefault();
      ingestJsonText(raw, "Pasted JSON");
    });

    overlayCb.addEventListener("change", syncOverlayStorage);
    clearBtn.addEventListener("click", function () {
      state.optionsDoc = null;
      state.transactionDoc = null;
      overlayCb.checked = false;
      errorEl.hidden = true;
      syncOverlayStorage();
      renderWorkspace();
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
