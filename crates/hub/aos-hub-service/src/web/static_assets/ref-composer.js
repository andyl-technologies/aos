// First-party, same-origin interactive typed configuration composer and
// ability effect stub builder (`/_assets/ref-composer.js`).
//
// Strictly compatible with `default-src 'self'; frame-ancestors 'none'`:
// zero inline styles, zero dynamic code execution, zero raw HTML string
// interpolation. Reads the bounded `#ref-page-data` JSON island emitted by
// reference pages and progressively enhances `[data-ref-composer-slot]`
// containers inside OptionDrawer and OperationDrawer disclosures.
(function () {
  "use strict";

  var MAX_COMPOSER_DEPTH = 10;
  var encoder = typeof TextEncoder !== "undefined" ? new TextEncoder() : null;

  function utf8Bytes(str) {
    if (encoder) return encoder.encode(str).length;
    return unescape(encodeURIComponent(str)).length;
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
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

  // --- Portable string syntax & primitive validators ---------------------
  function validateStringSyntax(syntax, value) {
    if (!syntax) {
      return /[\x00-\x1f\x7f]/.test(value)
        ? "Control characters are not permitted."
        : null;
    }
    if (syntax === "local-key-v1") {
      if (!value || !/^[A-Za-z0-9._-]+$/.test(value) || value === "." || value === "..") {
        return "Must match LocalKeyV1 ([A-Za-z0-9._-]+, not '.' or '..').";
      }
      return null;
    }
    if (syntax === "qualified-name-v1") {
      var segs = value.split(".");
      if (
        segs.length < 2 ||
        !segs.every(function (s) {
          return s.length > 0 && /^[A-Za-z0-9_-]+$/.test(s);
        })
      ) {
        return "Must match QualifiedNameV1 (two or more dot-separated [A-Za-z0-9_-]+ segments).";
      }
      return null;
    }
    if (syntax === "execution-path-v1") {
      if (value.charAt(0) !== "/") {
        return "Must be a normalized absolute path starting with '/'.";
      }
      if (value !== "/") {
        var parts = value.slice(1).split("/");
        if (
          parts.some(function (p) {
            return !p || p === "." || p === "..";
          })
        ) {
          return "Absolute path must not contain empty, '.', or '..' segments.";
        }
      }
      return null;
    }
    if (syntax === "relative-path-v1") {
      if (!value || value.charAt(0) === "/") {
        return "Must be a non-empty normalized relative path (no leading '/').";
      }
      var rparts = value.split("/");
      if (
        rparts.some(function (p) {
          return !p || p === "." || p === "..";
        })
      ) {
        return "Relative path must not contain empty, '.', or '..' segments.";
      }
      return null;
    }
    return null;
  }

  function matchCompletePattern(pattern, value) {
    try {
      var re = new RegExp("^(?:" + pattern + ")$");
      return re.test(value);
    } catch (_) {
      return true;
    }
  }

  function validateDuration(value) {
    if (!value) return "Duration is required (e.g. 30s, 5m, 1h30m, 250ms).";
    if (!/^(?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h|d))+$/.test(value)) {
      return "Expected duration literal such as 500ms, 30s, 5m, or 1h.";
    }
    return null;
  }

  function validateCidr(value) {
    if (!value) return "CIDR prefix is required (e.g. 10.0.0.0/24 or fd00::/48).";
    var slash = value.indexOf("/");
    if (slash <= 0 || slash === value.length - 1 || value.indexOf("/", slash + 1) !== -1) {
      return "Expected <address>/<prefix-length>.";
    }
    var addr = value.slice(0, slash);
    var prefixStr = value.slice(slash + 1);
    if (!/^\d+$/.test(prefixStr)) return "Prefix length must be a non-negative integer.";
    var prefix = parseInt(prefixStr, 10);
    if (addr.indexOf(":") !== -1) {
      if (!/^[0-9a-fA-F:.]+$/.test(addr) || addr.split("::").length > 2) {
        return "Invalid IPv6 address in CIDR.";
      }
      if (prefix < 0 || prefix > 128) return "IPv6 prefix length must be between 0 and 128.";
      return null;
    }
    var octets = addr.split(".");
    if (
      octets.length !== 4 ||
      !octets.every(function (o) {
        return /^\d+$/.test(o) && parseInt(o, 10) >= 0 && parseInt(o, 10) <= 255;
      })
    ) {
      return "Invalid IPv4 address in CIDR.";
    }
    if (prefix < 0 || prefix > 32) return "IPv4 prefix length must be between 0 and 32.";
    return null;
  }

  function canonicalJson(value) {
    if (value === null || typeof value !== "object") return JSON.stringify(value);
    if (Array.isArray(value)) {
      return "[" + value.map(canonicalJson).join(",") + "]";
    }
    var keys = Object.keys(value).sort();
    return (
      "{" +
      keys
        .map(function (k) {
          return JSON.stringify(k) + ":" + canonicalJson(value[k]);
        })
        .join(",") +
      "}"
    );
  }

  function valueAtPath(root, path) {
    var cur = root;
    for (var i = 0; i < path.length; i += 1) {
      if (!cur || typeof cur !== "object" || Array.isArray(cur)) return undefined;
      if (!Object.prototype.hasOwnProperty.call(cur, path[i])) return undefined;
      cur = cur[path[i]];
    }
    return cur;
  }

  function evalConstraint(constraint, val) {
    var kind = constraint.kind;
    if (kind === "boolean-value") {
      return {
        label: "Must equal " + String(constraint.value),
        ok: val === constraint.value,
      };
    }
    if (kind === "string-pattern") {
      return {
        label: "Matches /" + constraint.pattern + "/",
        ok: typeof val === "string" && matchCompletePattern(constraint.pattern, val),
      };
    }
    if (kind === "minimum-size") {
      var size = 0;
      if (typeof val === "string") size = utf8Bytes(val);
      else if (Array.isArray(val)) size = val.length;
      else if (val && typeof val === "object") size = Object.keys(val).length;
      return {
        label: "Minimum size: " + constraint.minimum + " (current: " + size + ")",
        ok: size >= constraint.minimum,
      };
    }
    if (kind === "integer-set") {
      var allowed = constraint.values || [];
      return {
        label: "Allowed integers: " + allowed.slice(0, 10).join(", ") + (allowed.length > 10 ? "…" : ""),
        ok: typeof val === "number" && allowed.indexOf(val) !== -1,
      };
    }
    if (kind === "map-keys-pattern") {
      var okKeys =
        Boolean(val) &&
        typeof val === "object" &&
        !Array.isArray(val) &&
        Object.keys(val).every(function (k) {
          return matchCompletePattern(constraint.pattern, k);
        });
      return {
        label: "Map keys match /" + constraint.pattern + "/",
        ok: okKeys,
      };
    }
    if (kind === "string-excludes") {
      var classes = constraint.classes || [];
      var okEx =
        typeof val === "string" &&
        classes.every(function (cls) {
          if (cls === "ascii-control") return !/[\x00-\x1f\x7f]/.test(val);
          if (cls === "ascii-space") return val.indexOf(" ") === -1;
          if (cls === "ascii-whitespace") return !/[ \t\n\r\f\v]/.test(val);
          if (cls === "line-break") return !/[\r\n]/.test(val);
          if (cls === "line-feed") return val.indexOf("\n") === -1;
          return true;
        });
      return {
        label: "Excludes: " + classes.join(", "),
        ok: okEx,
      };
    }
    if (kind === "at-most-one-non-null") {
      var fields = constraint.fields || [];
      var isPlainObj = Boolean(val && typeof val === "object" && !Array.isArray(val));
      var nonNull = 0;
      if (isPlainObj) {
        fields.forEach(function (f) {
          if (
            Object.prototype.hasOwnProperty.call(val, f) &&
            val[f] !== null &&
            val[f] !== undefined
          ) {
            nonNull += 1;
          }
        });
      }
      return {
        label: "At most one non-null among: " + fields.join(", "),
        ok: isPlainObj && nonNull <= 1,
      };
    }
    if (kind === "unique-at") {
      var target = valueAtPath(val, constraint.path || []);
      var okUnique = false;
      if (Array.isArray(target)) {
        var seen = Object.create(null);
        okUnique = target.every(function (item) {
          var key = canonicalJson(item);
          if (seen[key]) return false;
          seen[key] = true;
          return true;
        });
      }
      return {
        label: "Unique items at " + (constraint.path || []).join("."),
        ok: okUnique,
      };
    }
    if (kind === "disjoint-at") {
      var left = valueAtPath(val, constraint.left || []);
      var right = valueAtPath(val, constraint.right || []);
      var okDisjoint = false;
      if (Array.isArray(left) && Array.isArray(right)) {
        var rset = Object.create(null);
        right.forEach(function (item) {
          rset[canonicalJson(item)] = true;
        });
        okDisjoint = left.every(function (item) {
          return !rset[canonicalJson(item)];
        });
      }
      return {
        label:
          "Disjoint lists: " +
          (constraint.left || []).join(".") +
          " and " +
          (constraint.right || []).join("."),
        ok: okDisjoint,
      };
    }
    if (kind === "subset-unless") {
      var bypassed =
        canonicalJson(valueAtPath(val, constraint.unless_path || [])) ===
        canonicalJson(constraint.unless_equals);
      var sub = valueAtPath(val, constraint.subset || []);
      var sup = valueAtPath(val, constraint.superset || []);
      var okSub = bypassed;
      if (!okSub && Array.isArray(sub) && Array.isArray(sup)) {
        var sset = Object.create(null);
        sup.forEach(function (item) {
          sset[canonicalJson(item)] = true;
        });
        okSub = sub.every(function (item) {
          return Boolean(sset[canonicalJson(item)]);
        });
      }
      return {
        label:
          (constraint.subset || []).join(".") +
          " subset of " +
          (constraint.superset || []).join(".") +
          " unless " +
          (constraint.unless_path || []).join(".") +
          " == " +
          JSON.stringify(constraint.unless_equals),
        ok: okSub,
      };
    }
    if (kind === "structured-document") {
      var fmt = val && typeof val === "object" ? val[constraint.format_field] : null;
      var nodes = val && typeof val === "object" ? val[constraint.document_field] : null;
      return {
        label:
          "Structured document (" +
          constraint.format_field +
          " / " +
          constraint.document_field +
          ")",
        ok: typeof fmt === "string" && fmt.length > 0 && Array.isArray(nodes) && nodes.length > 0,
      };
    }
    return { label: kind, ok: true };
  }

  // --- Nix expression formatting -----------------------------------------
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
    if (isBareNixIdent(seg)) return seg;
    return nixString(seg);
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

  function toNixListItem(item, level, secretCollector) {
    if (typeof item === "number") {
      var numStr = String(item);
      return numStr.charAt(0) === "-" ? "(" + numStr + ")" : numStr;
    }
    if (item && typeof item === "object" && item.__aosKind === "raw-nix") {
      var expr = item.expr && item.expr.trim() ? item.expr.trim() : "";
      if (!expr) return "/* raw Nix expression */";
      var atomic =
        /^[0-9]+(?:\.[0-9]+)?$/.test(expr) || isBareNixIdent(expr);
      return atomic ? expr : "(" + expr + ")";
    }
    return toNix(item, level, secretCollector);
  }

  function toNix(val, level, secretCollector) {
    if (val === undefined) return "null";
    if (val === null) return "null";
    if (typeof val === "boolean") return val ? "true" : "false";
    if (typeof val === "number") return String(val);
    if (typeof val === "string") return nixString(val);
    if (val && typeof val === "object" && val.__aosKind === "opaque-reference") {
      var credName = (val.name || "").trim();
      if (credName && secretCollector) secretCollector.push(credName);
      var safeName = credName || "my-secret";
      var commentSafeName = safeName
        .replace(/\*\//g, "* /")
        .replace(/[\r\n]+/g, " ");
      return (
        "{ secretRef = " +
        nixString(safeName) +
        "; } /* apm credential encrypt " +
        commentSafeName +
        " ./secret.txt */"
      );
    }
    if (val && typeof val === "object" && val.__aosKind === "raw-nix") {
      return val.expr && val.expr.trim() ? val.expr.trim() : "/* raw Nix expression */";
    }
    if (Array.isArray(val)) {
      if (val.length === 0) return "[ ]";
      var simple = val.every(function (item) {
        return (
          item === null ||
          typeof item === "boolean" ||
          typeof item === "number" ||
          typeof item === "string"
        );
      });
      if (simple && val.length <= 4) {
        return (
          "[ " +
          val
            .map(function (item) {
              return toNixListItem(item, level + 1, secretCollector);
            })
            .join(" ") +
          " ]"
        );
      }
      return (
        "[\n" +
        val
          .map(function (item) {
            return indent(level + 1) + toNixListItem(item, level + 1, secretCollector);
          })
          .join("\n") +
        "\n" +
        indent(level) +
        "]"
      );
    }
    var keys = Object.keys(val);
    if (keys.length === 0) return "{ }";
    return (
      "{\n" +
      keys
        .map(function (k) {
          return (
            indent(level + 1) +
            nixIdent(k) +
            " = " +
            toNix(val[k], level + 1, secretCollector) +
            ";"
          );
        })
        .join("\n") +
      "\n" +
      indent(level) +
      "}"
    );
  }

  function inlineTypeLabel(t) {
    if (!t || typeof t !== "object") return "value";
    var k = t.kind;
    if (k === "bool") return "bool";
    if (k === "integer") return "int";
    if (k === "unsigned") return "uint";
    if (k === "string") return "str";
    if (k === "port") return "port";
    if (k === "path") return "path";
    if (k === "duration") return "duration";
    if (k === "cidr") return "cidr";
    if (k === "opaque-reference") return "secret-ref";
    if (k === "artifact-reference") return "artifact-ref";
    if (k === "json") return "json";
    if (k === "enum") return "enum";
    if (k === "list") return "list<" + inlineTypeLabel(t.element) + ">";
    if (k === "set") return "set<" + inlineTypeLabel(t.element) + ">";
    if (k === "attrs-of") return "attrsOf<" + inlineTypeLabel(t.value) + ">";
    if (k === "map") return "map<" + inlineTypeLabel(t.value) + ">";
    if (k === "submodule") return "submodule";
    if (k === "record") return "record";
    if (k === "document-record") return "document-record";
    if (k === "tagged-union") return "taggedUnion(" + t.tag + ")";
    if (k === "disjoint-union") return "union";
    if (k === "one-of") return "oneOf";
    if (k === "nullable") return "nullable<" + inlineTypeLabel(t.value) + ">";
    if (k === "optional") return "optional<" + inlineTypeLabel(t.value) + ">";
    if (k === "refined") return inlineTypeLabel(t.value) + " (refined)";
    if (k === "opaque") return t.signature || "opaque";
    return k || "value";
  }

  // --- Recursive Typed Field Builder (all 26 OptionType variants) --------
  // Every builder returns `{ node, getValue, validate, reset }`.
  function buildControl(schema, depth, onChange, opts) {
    opts = opts || {};
    var kind = schema && schema.kind ? schema.kind : "opaque";

    if (depth >= MAX_COMPOSER_DEPTH) {
      return buildRawNixControl(
        "Nested schema depth limit reached — enter Nix expression",
        onChange
      );
    }

    if (kind === "bool") {
      var wrap = el("label", "ref-composer-toggle");
      var cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = false;
      var lbl = el("span", "ref-composer-toggle-label", "false");
      cb.addEventListener("change", function () {
        lbl.textContent = cb.checked ? "true" : "false";
        onChange();
      });
      wrap.appendChild(cb);
      wrap.appendChild(lbl);
      return {
        node: wrap,
        getValue: function () {
          return cb.checked;
        },
        validate: function () {
          return [];
        },
        reset: function () {
          cb.checked = false;
          lbl.textContent = "false";
        },
      };
    }

    if (kind === "integer" || kind === "unsigned" || kind === "port") {
      var box = el("div", "ref-composer-scalar");
      var input = document.createElement("input");
      input.type = "number";
      input.step = "1";
      input.className = "ref-composer-input";
      var min =
        kind === "port"
          ? 1
          : kind === "unsigned"
            ? schema.min !== undefined && schema.min !== null
              ? schema.min
              : 0
            : schema.min;
      var max = kind === "port" ? 65535 : schema.max;
      if (min !== undefined && min !== null) input.min = String(min);
      if (max !== undefined && max !== null) input.max = String(max);
      input.placeholder =
        kind === "port"
          ? "1..65535"
          : min !== undefined && min !== null && max !== undefined && max !== null
            ? min + ".." + max
            : kind === "unsigned"
              ? "0.."
              : "integer";
      var errEl = el("p", "ref-composer-field-error");
      errEl.hidden = true;
      function check() {
        var raw = input.value.trim();
        var errs = [];
        if (raw === "") {
          errs.push("Integer value is required.");
        } else if (!/^-?\d+$/.test(raw)) {
          errs.push("Must be a whole integer.");
        } else {
          var num = Number(raw);
          if (!Number.isSafeInteger(num)) {
            errs.push("Integer is outside safe numeric range.");
          } else {
            if (min !== undefined && min !== null && num < min) {
              errs.push("Must be >= " + min + ".");
            }
            if (max !== undefined && max !== null && num > max) {
              errs.push("Must be <= " + max + ".");
            }
          }
        }
        errEl.textContent = errs.join(" ");
        errEl.hidden = errs.length === 0;
        input.setAttribute("aria-invalid", errs.length > 0 ? "true" : "false");
        return errs;
      }
      input.addEventListener("input", function () {
        check();
        onChange();
      });
      box.appendChild(input);
      box.appendChild(errEl);
      return {
        node: box,
        getValue: function () {
          var raw = input.value.trim();
          return /^-?\d+$/.test(raw) ? Number(raw) : 0;
        },
        validate: check,
        reset: function () {
          input.value = "";
          errEl.hidden = true;
          input.removeAttribute("aria-invalid");
        },
      };
    }

    if (kind === "string" || kind === "path" || kind === "duration" || kind === "cidr") {
      var sbox = el("div", "ref-composer-scalar");
      var srow = el("div", "ref-composer-input-row");
      var sinput = document.createElement("input");
      sinput.type = "text";
      sinput.className = "ref-composer-input";
      sinput.autocomplete = "off";
      sinput.spellcheck = false;
      if (kind === "path") sinput.placeholder = "/var/lib/example";
      else if (kind === "duration") sinput.placeholder = "30s";
      else if (kind === "cidr") sinput.placeholder = "10.0.0.0/24";
      else if (schema.pattern) sinput.placeholder = "matches /" + schema.pattern + "/";
      else sinput.placeholder = "string value";

      var maxLen = schema.max_length !== undefined ? schema.max_length : null;
      var counter = maxLen !== null ? el("span", "ref-composer-counter", "0 / " + maxLen + " B") : null;
      var serr = el("p", "ref-composer-field-error");
      serr.hidden = true;

      function checkStr() {
        var val = sinput.value;
        var bytes = utf8Bytes(val);
        if (counter) {
          counter.textContent = bytes + " / " + maxLen + " B";
          counter.classList.toggle("ref-composer-counter-over", bytes > maxLen);
        }
        var errs = [];
        if (kind === "path") {
          var pErr = validateStringSyntax("execution-path-v1", val);
          if (pErr) errs.push(pErr);
        } else if (kind === "duration") {
          var dErr = validateDuration(val);
          if (dErr) errs.push(dErr);
        } else if (kind === "cidr") {
          var cErr = validateCidr(val);
          if (cErr) errs.push(cErr);
        } else {
          if (maxLen !== null && bytes > maxLen) {
            errs.push("Exceeds maximum UTF-8 length (" + bytes + " > " + maxLen + " bytes).");
          }
          if (schema.syntax) {
            var synErr = validateStringSyntax(schema.syntax, val);
            if (synErr) errs.push(synErr);
          }
          if (schema.pattern && !matchCompletePattern(schema.pattern, val)) {
            errs.push("Does not match pattern /" + schema.pattern + "/.");
          }
        }
        serr.textContent = errs.join(" ");
        serr.hidden = errs.length === 0;
        sinput.setAttribute("aria-invalid", errs.length > 0 ? "true" : "false");
        return errs;
      }

      sinput.addEventListener("input", function () {
        checkStr();
        onChange();
      });
      srow.appendChild(sinput);
      if (counter) srow.appendChild(counter);
      sbox.appendChild(srow);
      sbox.appendChild(serr);
      return {
        node: sbox,
        getValue: function () {
          return sinput.value;
        },
        validate: checkStr,
        reset: function () {
          sinput.value = "";
          if (counter) {
            counter.textContent = "0 / " + maxLen + " B";
            counter.classList.remove("ref-composer-counter-over");
          }
          serr.hidden = true;
          sinput.removeAttribute("aria-invalid");
        },
      };
    }

    if (kind === "opaque-reference") {
      var obox = el("div", "ref-composer-secret");
      var warn = el(
        "p",
        "ref-composer-secret-note",
        "Opaque credential reference — never enter raw secrets here. Provide a credential name and encrypt locally with apm."
      );
      var oinput = document.createElement("input");
      oinput.type = "text";
      oinput.className = "ref-composer-input";
      oinput.autocomplete = "off";
      oinput.spellcheck = false;
      oinput.placeholder = "credential-name (LocalKeyV1)";
      var cmdPreview = el("code", "ref-composer-secret-cmd");
      var oerr = el("p", "ref-composer-field-error");
      oerr.hidden = true;

      function updateSecretPreview() {
        var name = oinput.value.trim() || "my-secret";
        cmdPreview.textContent = "apm credential encrypt " + name + " ./secret.txt";
      }
      function checkSecret() {
        updateSecretPreview();
        var raw = oinput.value.trim();
        var errs = [];
        if (!raw) {
          errs.push("Credential reference name is required.");
        } else {
          var synErr = validateStringSyntax("local-key-v1", raw);
          if (synErr) errs.push(synErr);
        }
        oerr.textContent = errs.join(" ");
        oerr.hidden = errs.length === 0;
        oinput.setAttribute("aria-invalid", errs.length > 0 ? "true" : "false");
        return errs;
      }
      updateSecretPreview();
      oinput.addEventListener("input", function () {
        checkSecret();
        onChange();
      });
      obox.appendChild(warn);
      obox.appendChild(oinput);
      obox.appendChild(cmdPreview);
      obox.appendChild(oerr);
      return {
        node: obox,
        getValue: function () {
          return { __aosKind: "opaque-reference", name: oinput.value.trim() };
        },
        validate: checkSecret,
        reset: function () {
          oinput.value = "";
          updateSecretPreview();
          oerr.hidden = true;
          oinput.removeAttribute("aria-invalid");
        },
      };
    }

    if (kind === "artifact-reference") {
      var abox = el("div", "ref-composer-fieldset");

      function makeArtField(fieldName, placeholder) {
        var lbl = el("label", "ref-composer-subfield");
        lbl.appendChild(el("span", "ref-composer-sublabel", fieldName));
        var inp = document.createElement("input");
        inp.type = "text";
        inp.className = "ref-composer-input";
        inp.placeholder = placeholder;
        lbl.appendChild(inp);
        return { label: lbl, input: inp };
      }

      var spField = makeArtField("store_path", "/nix/store/<hash>-<name>");
      var contentField = makeArtField("content", "sha256:<64 lowercase hex>");
      var narField = makeArtField("nar_hash", "sha256:<64 lowercase hex>");
      var closureField = makeArtField("closure", "sha256:<64 lowercase hex>");

      var aerr = el("p", "ref-composer-field-error");
      aerr.hidden = true;
      var digestRe = /^sha256:[0-9a-f]{64}$/;
      function checkArt() {
        var errs = [];
        var sp = spField.input.value.trim();
        var content = contentField.input.value.trim();
        var narHash = narField.input.value.trim();
        var closure = closureField.input.value.trim();

        if (!sp) {
          errs.push("store_path is required.");
        } else if (
          !/^\/nix\/store\/[^\s/]+(?:\/[^\s]+)?$/.test(sp) ||
          sp.split("/").indexOf("..") !== -1
        ) {
          errs.push("store_path must start with '/nix/store/' with a valid path.");
        }
        if (!digestRe.test(content)) {
          errs.push("content must match sha256:<64 lowercase hex>.");
        }
        if (!digestRe.test(narHash)) {
          errs.push("nar_hash must match sha256:<64 lowercase hex>.");
        }
        if (!digestRe.test(closure)) {
          errs.push("closure must match sha256:<64 lowercase hex>.");
        }
        aerr.textContent = errs.join(" ");
        aerr.hidden = errs.length === 0;
        return errs;
      }
      [spField, contentField, narField, closureField].forEach(function (f) {
        f.input.addEventListener("input", function () {
          checkArt();
          onChange();
        });
        abox.appendChild(f.label);
      });
      abox.appendChild(aerr);
      return {
        node: abox,
        getValue: function () {
          return {
            store_path: spField.input.value.trim(),
            content: contentField.input.value.trim(),
            nar_hash: narField.input.value.trim(),
            closure: closureField.input.value.trim(),
          };
        },
        validate: checkArt,
        reset: function () {
          spField.input.value = "";
          contentField.input.value = "";
          narField.input.value = "";
          closureField.input.value = "";
          aerr.hidden = true;
        },
      };
    }

    if (kind === "json") {
      var jbox = el("div", "ref-composer-scalar");
      var jta = document.createElement("textarea");
      jta.className = "ref-composer-textarea";
      jta.rows = 3;
      jta.spellcheck = false;
      jta.placeholder = '{"key": "value"}';
      var jerr = el("p", "ref-composer-field-error");
      jerr.hidden = true;
      var parsedJson = {};
      function checkJson() {
        var raw = jta.value.trim();
        if (!raw) {
          parsedJson = {};
          jerr.textContent = "Enter valid canonical JSON.";
          jerr.hidden = false;
          return ["Enter valid canonical JSON."];
        }
        try {
          parsedJson = JSON.parse(raw);
          jerr.hidden = true;
          return [];
        } catch (err) {
          jerr.textContent = "Invalid JSON: " + (err && err.message ? err.message : "parse error");
          jerr.hidden = false;
          return [jerr.textContent];
        }
      }
      jta.addEventListener("input", function () {
        checkJson();
        onChange();
      });
      jbox.appendChild(jta);
      jbox.appendChild(jerr);
      return {
        node: jbox,
        getValue: function () {
          return parsedJson;
        },
        validate: checkJson,
        reset: function () {
          jta.value = "";
          parsedJson = {};
          jerr.hidden = true;
        },
      };
    }

    if (kind === "enum") {
      var values = (schema.values || []).map(function (v) {
        return typeof v === "string" ? v : v.value;
      });
      if (values.length > 0 && values.length <= 6) {
        var pills = el("div", "ref-composer-pills");
        var selected = values[0];
        var buttons = [];
        values.forEach(function (val) {
          var btn = el("button", "ref-composer-pill", val);
          btn.type = "button";
          btn.setAttribute("aria-pressed", val === selected ? "true" : "false");
          btn.addEventListener("click", function () {
            selected = val;
            buttons.forEach(function (b) {
              b.setAttribute("aria-pressed", b.textContent === selected ? "true" : "false");
            });
            onChange();
          });
          buttons.push(btn);
          pills.appendChild(btn);
        });
        return {
          node: pills,
          getValue: function () {
            return selected;
          },
          validate: function () {
            return [];
          },
          reset: function () {
            selected = values[0];
            buttons.forEach(function (b) {
              b.setAttribute("aria-pressed", b.textContent === selected ? "true" : "false");
            });
          },
        };
      }
      var sel = document.createElement("select");
      sel.className = "ref-composer-select";
      values.forEach(function (val) {
        var opt = document.createElement("option");
        opt.value = val;
        opt.textContent = val;
        sel.appendChild(opt);
      });
      sel.addEventListener("change", onChange);
      return {
        node: sel,
        getValue: function () {
          return sel.value;
        },
        validate: function () {
          return values.length === 0 ? ["No enum values declared."] : [];
        },
        reset: function () {
          if (sel.options.length > 0) sel.selectedIndex = 0;
        },
      };
    }

    if (kind === "nullable" || kind === "optional") {
      var nbox = el("div", "ref-composer-nullable");
      var nhead = el("label", "ref-composer-toggle");
      var ncb = document.createElement("input");
      ncb.type = "checkbox";
      ncb.checked = false;
      var nlbl = el(
        "span",
        "ref-composer-toggle-label",
        kind === "nullable" ? "Set non-null value (currently null)" : "Set value (currently null / unset)"
      );
      nhead.appendChild(ncb);
      nhead.appendChild(nlbl);
      var innerWrap = el("div", "ref-composer-nested");
      innerWrap.hidden = true;
      var inner = buildControl(schema.value, depth + 1, onChange);
      innerWrap.appendChild(inner.node);

      ncb.addEventListener("change", function () {
        innerWrap.hidden = !ncb.checked;
        nlbl.textContent = ncb.checked
          ? "Present value"
          : kind === "nullable"
            ? "Set non-null value (currently null)"
            : "Set value (currently null / unset)";
        onChange();
      });

      nbox.appendChild(nhead);
      nbox.appendChild(innerWrap);
      return {
        node: nbox,
        getValue: function () {
          return ncb.checked ? inner.getValue() : null;
        },
        validate: function () {
          return ncb.checked ? inner.validate() : [];
        },
        reset: function () {
          ncb.checked = false;
          innerWrap.hidden = true;
          inner.reset();
        },
      };
    }

    if (kind === "list" || kind === "set") {
      var lbox = el("div", "ref-composer-collection");
      var lrows = el("div", "ref-composer-rows");
      var lactions = el("div", "ref-composer-row-actions");
      var addBtn = el("button", "button secondary ref-composer-mini-btn", "+ Add item");
      addBtn.type = "button";
      var sortBtn =
        kind === "list" && schema.canonical_order
          ? el("button", "button secondary ref-composer-mini-btn", "Sort canonically")
          : null;
      if (sortBtn) sortBtn.type = "button";
      var lerr = el("p", "ref-composer-field-error");
      lerr.hidden = true;
      var items = [];

      function addRow() {
        var rowWrap = el("div", "ref-composer-row");
        var ctrl = buildControl(schema.element, depth + 1, function () {
          checkList();
          onChange();
        });
        var rmBtn = el("button", "button secondary ref-composer-mini-btn", "Remove");
        rmBtn.type = "button";
        var entry = { wrap: rowWrap, ctrl: ctrl };
        rmBtn.addEventListener("click", function () {
          var idx = items.indexOf(entry);
          if (idx !== -1) items.splice(idx, 1);
          rowWrap.remove();
          checkList();
          onChange();
        });
        rowWrap.appendChild(ctrl.node);
        rowWrap.appendChild(rmBtn);
        lrows.appendChild(rowWrap);
        items.push(entry);
        checkList();
        onChange();
      }

      function checkList() {
        var errs = [];
        var maxItems = schema.max_items !== undefined && schema.max_items !== null ? schema.max_items : null;
        if (maxItems !== null && items.length > maxItems) {
          errs.push("At most " + maxItems + " items permitted (current: " + items.length + ").");
        }
        var vals = items.map(function (it) {
          errs = errs.concat(it.ctrl.validate());
          return it.ctrl.getValue();
        });
        if (kind === "set" || schema.unique) {
          var seen = Object.create(null);
          var dup = false;
          vals.forEach(function (v) {
            var k = canonicalJson(v);
            if (seen[k]) dup = true;
            seen[k] = true;
          });
          if (dup) errs.push("Duplicate items are not permitted.");
        }
        if (kind === "list" && schema.canonical_order && vals.length > 1) {
          var encoded = vals.map(canonicalJson);
          for (var i = 1; i < encoded.length; i += 1) {
            if (encoded[i - 1] > encoded[i]) {
              errs.push("Items must be in canonical ascending order.");
              break;
            }
          }
        }
        lerr.textContent = errs.join(" ");
        lerr.hidden = errs.length === 0;
        return errs;
      }

      addBtn.addEventListener("click", addRow);
      if (sortBtn) {
        sortBtn.addEventListener("click", function () {
          items.sort(function (a, b) {
            var ca = canonicalJson(a.ctrl.getValue());
            var cb = canonicalJson(b.ctrl.getValue());
            return ca < cb ? -1 : ca > cb ? 1 : 0;
          });
          items.forEach(function (it) {
            lrows.appendChild(it.wrap);
          });
          checkList();
          onChange();
        });
      }
      lactions.appendChild(addBtn);
      if (sortBtn) lactions.appendChild(sortBtn);
      lbox.appendChild(lrows);
      lbox.appendChild(lactions);
      lbox.appendChild(lerr);

      return {
        node: lbox,
        getValue: function () {
          return items.map(function (it) {
            return it.ctrl.getValue();
          });
        },
        validate: checkList,
        reset: function () {
          items.forEach(function (it) {
            it.wrap.remove();
          });
          items = [];
          lerr.hidden = true;
        },
      };
    }

    if (kind === "attrs-of" || kind === "map") {
      var mbox = el("div", "ref-composer-collection");
      var mrows = el("div", "ref-composer-rows");
      var mAdd = el("button", "button secondary ref-composer-mini-btn", "+ Add entry");
      mAdd.type = "button";
      var merr = el("p", "ref-composer-field-error");
      merr.hidden = true;
      var entries = [];
      var keyPlaceholder =
        kind === "attrs-of" && schema.placeholder
          ? "<" + schema.placeholder + ">"
          : kind === "map" && schema.key && schema.key.syntax
            ? schema.key.syntax
            : "key";

      function addEntry() {
        var row = el("div", "ref-composer-kv-row");
        var kInput = document.createElement("input");
        kInput.type = "text";
        kInput.className = "ref-composer-input ref-composer-key-input";
        kInput.autocomplete = "off";
        kInput.spellcheck = false;
        kInput.placeholder = keyPlaceholder;
        var vCtrl = buildControl(schema.value, depth + 1, function () {
          checkMap();
          onChange();
        });
        var rm = el("button", "button secondary ref-composer-mini-btn", "Remove");
        rm.type = "button";
        var ent = { row: row, kInput: kInput, vCtrl: vCtrl };
        kInput.addEventListener("input", function () {
          checkMap();
          onChange();
        });
        rm.addEventListener("click", function () {
          var idx = entries.indexOf(ent);
          if (idx !== -1) entries.splice(idx, 1);
          row.remove();
          checkMap();
          onChange();
        });
        row.appendChild(kInput);
        row.appendChild(vCtrl.node);
        row.appendChild(rm);
        mrows.appendChild(row);
        entries.push(ent);
        checkMap();
        onChange();
      }

      function checkMap() {
        var errs = [];
        if (kind === "map" && schema.max_entries !== undefined && entries.length > schema.max_entries) {
          errs.push("At most " + schema.max_entries + " entries permitted.");
        }
        var seen = Object.create(null);
        entries.forEach(function (ent) {
          var k = ent.kInput.value;
          if (!k) {
            errs.push("Entry key cannot be empty.");
          } else {
            if (seen[k]) errs.push('Duplicate key "' + k + '".');
            seen[k] = true;
            if (kind === "map" && schema.key) {
              if (schema.key.max_length !== undefined && utf8Bytes(k) > schema.key.max_length) {
                errs.push('Key "' + k + '" exceeds ' + schema.key.max_length + " bytes.");
              }
              if (schema.key.syntax) {
                var synErr = validateStringSyntax(schema.key.syntax, k);
                if (synErr) errs.push('Key "' + k + '": ' + synErr);
              }
            }
          }
          errs = errs.concat(ent.vCtrl.validate());
        });
        merr.textContent = errs.join(" ");
        merr.hidden = errs.length === 0;
        return errs;
      }

      mAdd.addEventListener("click", addEntry);
      mbox.appendChild(mrows);
      mbox.appendChild(mAdd);
      mbox.appendChild(merr);
      return {
        node: mbox,
        getValue: function () {
          var out = {};
          entries.forEach(function (ent) {
            var k = ent.kInput.value;
            if (k) out[k] = ent.vCtrl.getValue();
          });
          return out;
        },
        validate: checkMap,
        reset: function () {
          entries.forEach(function (ent) {
            ent.row.remove();
          });
          entries = [];
          merr.hidden = true;
        },
      };
    }

    if (kind === "submodule" || kind === "record" || kind === "document-record") {
      var fbox = el("div", "ref-composer-fieldset");
      var fieldsMap = schema.fields || {};
      var optionalSet = Object.create(null);
      (schema.optional_fields || []).forEach(function (name) {
        optionalSet[name] = true;
      });
      var defaultsSet = opts.fieldDefaults || Object.create(null);
      var fieldDescs = opts.fieldDescriptions || Object.create(null);
      var pinnedTag = opts.pinnedTag || null;
      var fieldCtrls = [];

      Object.keys(fieldsMap).forEach(function (fname) {
        if (pinnedTag && fname === pinnedTag.field) return;
        var fschema = fieldsMap[fname];
        var isOpt = Boolean(optionalSet[fname] || defaultsSet[fname] || kind === "submodule");
        var fwrap = el("div", "ref-composer-subfield");
        var fhead = el("div", "ref-composer-subhead");

        var includeCb = null;
        if (isOpt) {
          includeCb = document.createElement("input");
          includeCb.type = "checkbox";
          includeCb.checked = false;
          includeCb.setAttribute("aria-label", "Include field " + fname);
          fhead.appendChild(includeCb);
        }
        fhead.appendChild(el("code", "ref-composer-sublabel", fname));
        fhead.appendChild(el("span", "ref-type", inlineTypeLabel(fschema)));
        if (defaultsSet[fname]) {
          fhead.appendChild(el("span", "ref-badge ref-badge-default", "default"));
        } else if (optionalSet[fname]) {
          fhead.appendChild(el("span", "ref-badge ref-badge-optional", "optional"));
        } else if (kind !== "submodule") {
          fhead.appendChild(el("span", "ref-badge ref-badge-required", "required"));
        }
        fwrap.appendChild(fhead);

        if (fieldDescs[fname]) {
          fwrap.appendChild(el("p", "ref-composer-subdesc", fieldDescs[fname]));
        }

        var ctrlWrap = el("div", "ref-composer-subctrl");
        if (includeCb) ctrlWrap.hidden = true;
        var ctrl = buildControl(fschema, depth + 1, onChange);
        ctrlWrap.appendChild(ctrl.node);
        fwrap.appendChild(ctrlWrap);

        if (includeCb) {
          includeCb.addEventListener("change", function () {
            ctrlWrap.hidden = !includeCb.checked;
            onChange();
          });
        }
        fieldCtrls.push({ name: fname, includeCb: includeCb, ctrl: ctrl, ctrlWrap: ctrlWrap });
        fbox.appendChild(fwrap);
      });

      // Open submodules admit custom extra fields.
      var customEntries = [];
      if (kind === "submodule" && schema.open) {
        var customWrap = el("div", "ref-composer-open-fields");
        var customAdd = el("button", "button secondary ref-composer-mini-btn", "+ Add custom field");
        customAdd.type = "button";
        customAdd.addEventListener("click", function () {
          var crow = el("div", "ref-composer-kv-row");
          var ck = document.createElement("input");
          ck.type = "text";
          ck.className = "ref-composer-input ref-composer-key-input";
          ck.placeholder = "fieldName";
          var cv = document.createElement("input");
          cv.type = "text";
          cv.className = "ref-composer-input";
          cv.placeholder = "value";
          var crm = el("button", "button secondary ref-composer-mini-btn", "Remove");
          crm.type = "button";
          var cent = { row: crow, ck: ck, cv: cv };
          ck.addEventListener("input", onChange);
          cv.addEventListener("input", onChange);
          crm.addEventListener("click", function () {
            var i = customEntries.indexOf(cent);
            if (i !== -1) customEntries.splice(i, 1);
            crow.remove();
            onChange();
          });
          crow.appendChild(ck);
          crow.appendChild(cv);
          crow.appendChild(crm);
          customWrap.appendChild(crow);
          customEntries.push(cent);
          onChange();
        });
        fbox.appendChild(customWrap);
        fbox.appendChild(customAdd);
      }

      if (kind === "document-record" && schema.key_max_length) {
        fbox.appendChild(
          el("p", "ref-composer-hint", "Document record (max field key " + schema.key_max_length + " bytes).")
        );
      }

      return {
        node: fbox,
        getValue: function () {
          var out = {};
          if (pinnedTag) out[pinnedTag.field] = pinnedTag.value;
          fieldCtrls.forEach(function (fc) {
            if (!fc.includeCb || fc.includeCb.checked) {
              out[fc.name] = fc.ctrl.getValue();
            }
          });
          customEntries.forEach(function (ce) {
            var k = ce.ck.value.trim();
            if (k) out[k] = ce.cv.value;
          });
          return out;
        },
        validate: function () {
          var errs = [];
          fieldCtrls.forEach(function (fc) {
            if (!fc.includeCb || fc.includeCb.checked) {
              errs = errs.concat(fc.ctrl.validate());
            }
          });
          return errs;
        },
        reset: function () {
          fieldCtrls.forEach(function (fc) {
            if (fc.includeCb) {
              fc.includeCb.checked = false;
              fc.ctrlWrap.hidden = true;
            }
            fc.ctrl.reset();
          });
          customEntries.forEach(function (ce) {
            ce.row.remove();
          });
          customEntries = [];
        },
      };
    }

    if (kind === "tagged-union") {
      var tubox = el("div", "ref-composer-union");
      var tagField = schema.tag || "kind";
      var variants = schema.variants || {};
      var vkeys = Object.keys(variants);
      var tuHead = el("label", "ref-composer-subfield");
      tuHead.appendChild(el("span", "ref-composer-sublabel", tagField + " (branch)"));
      var tuSel = document.createElement("select");
      tuSel.className = "ref-composer-select";
      vkeys.forEach(function (vk) {
        var opt = document.createElement("option");
        opt.value = vk;
        opt.textContent = vk;
        tuSel.appendChild(opt);
      });
      tuHead.appendChild(tuSel);
      var tuBody = el("div", "ref-composer-nested");
      var activeCtrl = null;

      function mountVariant() {
        while (tuBody.firstChild) tuBody.removeChild(tuBody.firstChild);
        var key = tuSel.value;
        if (!key || !variants[key]) {
          activeCtrl = null;
          return;
        }
        activeCtrl = buildControl(variants[key], depth + 1, onChange, {
          pinnedTag: { field: tagField, value: key },
        });
        tuBody.appendChild(activeCtrl.node);
      }
      tuSel.addEventListener("change", function () {
        mountVariant();
        onChange();
      });
      mountVariant();
      tubox.appendChild(tuHead);
      tubox.appendChild(tuBody);
      return {
        node: tubox,
        getValue: function () {
          if (!activeCtrl) {
            var o = {};
            if (tuSel.value) o[tagField] = tuSel.value;
            return o;
          }
          var v = activeCtrl.getValue();
          if (v && typeof v === "object" && !Array.isArray(v)) {
            v[tagField] = tuSel.value;
          }
          return v;
        },
        validate: function () {
          return activeCtrl ? activeCtrl.validate() : [];
        },
        reset: function () {
          if (tuSel.options.length > 0) tuSel.selectedIndex = 0;
          mountVariant();
        },
      };
    }

    if (kind === "disjoint-union" || kind === "one-of") {
      var ubox = el("div", "ref-composer-union");
      var branches = kind === "disjoint-union" ? schema.variants || [] : schema.alternatives || [];
      var uHead = el("label", "ref-composer-subfield");
      uHead.appendChild(el("span", "ref-composer-sublabel", "Variant"));
      var uSel = document.createElement("select");
      uSel.className = "ref-composer-select";
      branches.forEach(function (br, idx) {
        var opt = document.createElement("option");
        opt.value = String(idx);
        opt.textContent = "#" + (idx + 1) + " · " + inlineTypeLabel(br);
        uSel.appendChild(opt);
      });
      uHead.appendChild(uSel);
      var uBody = el("div", "ref-composer-nested");
      var uCtrl = null;
      function mountBranch() {
        while (uBody.firstChild) uBody.removeChild(uBody.firstChild);
        var idx = parseInt(uSel.value, 10) || 0;
        if (!branches[idx]) {
          uCtrl = null;
          return;
        }
        uCtrl = buildControl(branches[idx], depth + 1, onChange);
        uBody.appendChild(uCtrl.node);
      }
      uSel.addEventListener("change", function () {
        mountBranch();
        onChange();
      });
      mountBranch();
      ubox.appendChild(uHead);
      ubox.appendChild(uBody);
      return {
        node: ubox,
        getValue: function () {
          return uCtrl ? uCtrl.getValue() : null;
        },
        validate: function () {
          return uCtrl ? uCtrl.validate() : [];
        },
        reset: function () {
          if (uSel.options.length > 0) uSel.selectedIndex = 0;
          mountBranch();
        },
      };
    }

    if (kind === "refined") {
      var rbox = el("div", "ref-composer-refined");
      var constraints = schema.constraints || [];
      var checklist = el("ul", "ref-composer-checklist");
      var checkItems = constraints.map(function (c) {
        var li = el("li", "ref-composer-check-item");
        checklist.appendChild(li);
        return { constraint: c, li: li };
      });
      var baseCtrl = buildControl(
        schema.value,
        depth + 1,
        function () {
          checkRefined();
          onChange();
        },
        opts
      );
      function checkRefined() {
        var errs = baseCtrl.validate();
        var val = baseCtrl.getValue();
        checkItems.forEach(function (ci) {
          var res = evalConstraint(ci.constraint, val);
          ci.li.textContent = (res.ok ? "✓ " : "✗ ") + res.label;
          ci.li.className =
            "ref-composer-check-item " +
            (res.ok ? "ref-composer-check-ok" : "ref-composer-check-fail");
          if (!res.ok) errs.push(res.label);
        });
        return errs;
      }
      rbox.appendChild(baseCtrl.node);
      if (constraints.length > 0) rbox.appendChild(checklist);
      checkRefined();
      return {
        node: rbox,
        getValue: function () {
          return baseCtrl.getValue();
        },
        validate: checkRefined,
        reset: function () {
          baseCtrl.reset();
          checkRefined();
        },
      };
    }

    return buildRawNixControl(schema && schema.signature ? schema.signature : "opaque", onChange);
  }

  function buildRawNixControl(signature, onChange) {
    var box = el("div", "ref-composer-scalar");
    var input = document.createElement("input");
    input.type = "text";
    input.className = "ref-composer-input";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.placeholder = "Nix expression (" + signature + ")";
    input.addEventListener("input", onChange);
    box.appendChild(input);
    return {
      node: box,
      getValue: function () {
        return { __aosKind: "raw-nix", expr: input.value };
      },
      validate: function () {
        return input.value.trim() ? [] : ["Enter a Nix expression."];
      },
      reset: function () {
        input.value = "";
      },
    };
  }

  // --- Option Composer Mount ---------------------------------------------
  function mountOptionComposer(slot, option, pageData) {
    if (slot.getAttribute("data-ref-composer-mounted") === "1") return;
    slot.setAttribute("data-ref-composer-mounted", "1");
    slot.hidden = false;

    var pkgName = pageData.package || (option.owner && option.owner.charAt(0) !== "@" ? option.owner : "custom");
    var box = el("div", "ref-composer");
    var head = el("div", "ref-composer-head");
    head.appendChild(el("h4", null, "Interactive composer"));

    if (option.readOnly) {
      head.appendChild(el("span", "ref-badge ref-badge-readonly", "read-only"));
      box.appendChild(head);
      box.appendChild(
        el(
          "p",
          "ref-composer-locked",
          "This option is declared read-only by " +
            option.owner +
            " and cannot be overridden in user configuration."
        )
      );
      slot.appendChild(box);
      return;
    }

    var target = "module"; // "module" | "host"
    var targetWrap = el("div", "ref-composer-targets");
    var btnMod = el("button", "ref-composer-target-btn", "modules.d/" + pkgName + ".nix");
    btnMod.type = "button";
    btnMod.setAttribute("aria-pressed", "true");
    var btnHost = el("button", "ref-composer-target-btn", "host.nix");
    btnHost.type = "button";
    btnHost.setAttribute("aria-pressed", "false");
    targetWrap.appendChild(btnMod);
    targetWrap.appendChild(btnHost);
    head.appendChild(targetWrap);
    box.appendChild(head);

    if (option.hasDefault) {
      var defRow = el("div", "ref-composer-default-bar");
      defRow.appendChild(
        el(
          "span",
          "ref-composer-hint",
          "Module declares a default value (not statically evaluated in documentation)."
        )
      );
      var resetBtn = el("button", "button secondary ref-composer-mini-btn", "Reset to module default");
      resetBtn.type = "button";
      defRow.appendChild(resetBtn);
      box.appendChild(defRow);
    }

    var statusEl = el("div", "ref-composer-status");
    var nixPre = el("pre", "ref-code-block ref-composer-nix");
    var nixCode = document.createElement("code");
    nixPre.appendChild(nixCode);

    var apmPre = el("pre", "ref-code-block ref-composer-apm");
    var apmCode = document.createElement("code");
    apmPre.appendChild(apmCode);

    var copyNixBtn = el("button", "copy", "Copy Nix");
    copyNixBtn.type = "button";
    copyNixBtn.setAttribute("data-ref-composer-copy", "nix");

    var copyApmBtn = el("button", "copy", "Copy apm");
    copyApmBtn.type = "button";

    var actionsBar = el("div", "ref-composer-actions");
    actionsBar.setAttribute("data-ref-composer-actions", "option");
    actionsBar.setAttribute("data-ref-option-path", option.path.join("."));
    actionsBar.appendChild(copyNixBtn);
    actionsBar.appendChild(copyApmBtn);

    var control = buildControl(option.optionType, 0, renderOutput);
    var formWrap = el("div", "ref-composer-controls");
    formWrap.appendChild(control.node);

    function renderOutput() {
      var errors = control.validate();
      var value = control.getValue();
      var secrets = [];
      var nixVal = toNix(value, 1, secrets);
      var assign = "  " + nixAttrPath(option.path) + " = " + nixVal + ";";
      var fileTarget = target === "host" ? "host.nix" : "modules.d/" + pkgName + ".nix";
      var snippet =
        target === "host"
          ? "{ ... }:\n{\n  aos.apm.desiredPackages = [ " +
            nixString(pkgName) +
            " ];\n" +
            assign +
            "\n}"
          : "{ ... }:\n{\n" + assign + "\n}";
      nixCode.textContent = snippet;

      var apmLines = [];
      if (secrets.length > 0) {
        secrets.forEach(function (s) {
          apmLines.push("apm credential encrypt " + s + " ./secret.txt");
        });
      }
      if (pkgName && pkgName.charAt(0) !== "@") {
        apmLines.push("apm install " + pkgName);
      }
      apmLines.push("# Save snippet to " + fileTarget + ", then apply:");
      apmLines.push("apm config diff && apm config apply");
      apmCode.textContent = apmLines.join("\n");

      statusEl.textContent =
        errors.length === 0
          ? "Valid · " + fileTarget
          : errors.length + " validation " + (errors.length === 1 ? "issue" : "issues");
      statusEl.className =
        "ref-composer-status " +
        (errors.length === 0 ? "ref-composer-status-ok" : "ref-composer-status-err");

      box.setAttribute("data-ref-composer-nix", assign.trim());
      box.setAttribute("data-ref-composer-full-nix", snippet);
      box.setAttribute("data-ref-composer-valid", errors.length === 0 ? "true" : "false");
      box.setAttribute("data-ref-composer-package", pkgName);
      box.setAttribute("data-ref-composer-path", option.path.join("."));

      document.dispatchEvent(
        new CustomEvent("aos:composer-change", {
          detail: {
            kind: "option",
            anchor: option.anchor,
            package: pkgName,
            path: option.path,
            assignment: assign.trim(),
            snippet: snippet,
            valid: errors.length === 0,
            secrets: secrets,
          },
        })
      );
    }

    btnMod.addEventListener("click", function () {
      target = "module";
      btnMod.setAttribute("aria-pressed", "true");
      btnHost.setAttribute("aria-pressed", "false");
      renderOutput();
    });
    btnHost.addEventListener("click", function () {
      target = "host";
      btnMod.setAttribute("aria-pressed", "false");
      btnHost.setAttribute("aria-pressed", "true");
      renderOutput();
    });
    if (option.hasDefault) {
      box.querySelector(".ref-composer-default-bar button").addEventListener("click", function () {
        control.reset();
        renderOutput();
      });
    }
    copyNixBtn.addEventListener("click", function () {
      copyText(nixCode.textContent, copyNixBtn);
    });
    copyApmBtn.addEventListener("click", function () {
      copyText(apmCode.textContent, copyApmBtn);
    });

    box.appendChild(formWrap);
    box.appendChild(statusEl);
    box.appendChild(nixPre);
    box.appendChild(apmPre);
    box.appendChild(actionsBar);
    slot.appendChild(box);
    renderOutput();
  }

  // --- Ability Operation Effect Stub Builder -----------------------------
  function mountOperationComposer(slot, op, pageData) {
    if (slot.getAttribute("data-ref-composer-mounted") === "1") return;
    slot.setAttribute("data-ref-composer-mounted", "1");
    slot.hidden = false;

    var pkgName = op.package || pageData.package || "custom";
    var box = el("div", "ref-composer ref-op-composer");
    var head = el("div", "ref-composer-head");
    head.appendChild(el("h4", null, "Nix effect stub builder"));

    var target = "module";
    var targetWrap = el("div", "ref-composer-targets");
    var btnMod = el("button", "ref-composer-target-btn", "modules.d/" + pkgName + ".nix");
    btnMod.type = "button";
    btnMod.setAttribute("aria-pressed", "true");
    var btnHost = el("button", "ref-composer-target-btn", "host.nix");
    btnHost.type = "button";
    btnHost.setAttribute("aria-pressed", "false");
    targetWrap.appendChild(btnMod);
    targetWrap.appendChild(btnHost);
    head.appendChild(targetWrap);
    box.appendChild(head);

    // Handler provenance strip.
    var prov = el("div", "ref-composer-provenance");
    var handlers = op.handlers || [];
    if (!op.handlerAvailable) {
      prov.appendChild(
        el(
          "p",
          "ref-composer-warn-note",
          "No handler is selected in this fixed point. Enabling an effect requires installing and selecting a handler module for " +
            op.ability +
            "." +
            op.name +
            "."
        )
      );
    } else if (op.multiProvider) {
      prov.appendChild(
        el(
          "p",
          "ref-composer-hint",
          "Multiple handler providers exist (" +
            handlers.join(", ") +
            "). Verify handler selection priority when composing."
        )
      );
    } else if (handlers.length > 0) {
      prov.appendChild(
        el("p", "ref-composer-hint", "Selected handler: " + handlers.join(", "))
      );
    }
    box.appendChild(prov);

    // Instance name, enable, lifetime.
    var metaGrid = el("div", "ref-composer-op-meta");
    var instLabel = el("label", "ref-composer-subfield");
    instLabel.appendChild(el("span", "ref-composer-sublabel", "Effect instance name"));
    var instInput = document.createElement("input");
    instInput.type = "text";
    instInput.className = "ref-composer-input";
    instInput.autocomplete = "off";
    instInput.spellcheck = false;
    instInput.value = "main";
    instInput.placeholder = "main";
    instLabel.appendChild(instInput);

    var lifeLabel = el("label", "ref-composer-subfield");
    lifeLabel.appendChild(el("span", "ref-composer-sublabel", "Lifetime"));
    var lifeSel = document.createElement("select");
    lifeSel.className = "ref-composer-select";
    ["instance", "transaction", "persistent"].forEach(function (mode) {
      var o = document.createElement("option");
      o.value = mode;
      o.textContent = mode;
      lifeSel.appendChild(o);
    });
    lifeLabel.appendChild(lifeSel);

    var enLabel = el("label", "ref-composer-toggle");
    var enCb = document.createElement("input");
    enCb.type = "checkbox";
    enCb.checked = true;
    enLabel.appendChild(enCb);
    enLabel.appendChild(el("span", "ref-composer-toggle-label", "enable = true"));

    metaGrid.appendChild(instLabel);
    metaGrid.appendChild(lifeLabel);
    metaGrid.appendChild(enLabel);
    box.appendChild(metaGrid);

    var instErr = el("p", "ref-composer-field-error");
    instErr.hidden = true;
    box.appendChild(instErr);

    var defaultsMap = Object.create(null);
    (op.inputDefaults || []).forEach(function (path) {
      if (path && path.length > 0) defaultsMap[path[0]] = true;
    });
    var descMap = op.inputDescs || Object.create(null);
    var inputCtrl = buildControl(op.inputType || { kind: "submodule", fields: {}, open: false }, 0, renderOpOutput, {
      fieldDefaults: defaultsMap,
      fieldDescriptions: descMap,
    });
    var inputWrap = el("div", "ref-composer-controls");
    inputWrap.appendChild(el("span", "ref-meta-label", "Effect input"));
    inputWrap.appendChild(inputCtrl.node);
    box.appendChild(inputWrap);

    var statusEl = el("div", "ref-composer-status");
    var nixPre = el("pre", "ref-code-block ref-composer-nix");
    var nixCode = document.createElement("code");
    nixPre.appendChild(nixCode);

    var copyNixBtn = el("button", "copy", "Copy Nix effect");
    copyNixBtn.type = "button";
    copyNixBtn.setAttribute("data-ref-composer-copy", "nix");

    var actionsBar = el("div", "ref-composer-actions");
    actionsBar.setAttribute("data-ref-composer-actions", "operation");
    actionsBar.setAttribute("data-ref-ability", op.ability);
    actionsBar.setAttribute("data-ref-operation", op.name);
    actionsBar.appendChild(copyNixBtn);

    function renderOpOutput() {
      var inst = instInput.value.trim();
      var errs = [];
      var iErr = validateStringSyntax("local-key-v1", inst);
      if (iErr) {
        instErr.textContent = "Instance name: " + iErr;
        instErr.hidden = false;
        errs.push(instErr.textContent);
      } else {
        instErr.hidden = true;
      }
      errs = errs.concat(inputCtrl.validate());

      var secrets = [];
      var inputVal = inputCtrl.getValue();
      var effectPath = nixAttrPath([
        "aos",
        "abilities",
        op.ability,
        "operations",
        op.name,
        "effects",
        inst || "main",
      ]);
      var effectBody = {
        enable: enCb.checked,
        lifetime: lifeSel.value,
        input: inputVal,
      };
      var assign = "  " + effectPath + " = " + toNix(effectBody, 1, secrets) + ";";
      var fileTarget = target === "host" ? "host.nix" : "modules.d/" + pkgName + ".nix";
      var snippet =
        target === "host"
          ? "{ ... }:\n{\n  aos.apm.desiredPackages = [ " +
            nixString(pkgName) +
            " ];\n" +
            assign +
            "\n}"
          : "{ ... }:\n{\n" + assign + "\n}";
      nixCode.textContent = snippet;

      statusEl.textContent =
        errs.length === 0
          ? "Valid effect stub · " + fileTarget
          : errs.length + " validation " + (errs.length === 1 ? "issue" : "issues");
      statusEl.className =
        "ref-composer-status " +
        (errs.length === 0 ? "ref-composer-status-ok" : "ref-composer-status-err");

      box.setAttribute("data-ref-composer-nix", assign.trim());
      box.setAttribute("data-ref-composer-full-nix", snippet);
      box.setAttribute("data-ref-composer-valid", errs.length === 0 ? "true" : "false");
      box.setAttribute("data-ref-composer-package", pkgName);
      box.setAttribute("data-ref-composer-ability", op.ability + "." + op.name);
      box.setAttribute("data-ref-composer-instance", inst || "main");

      document.dispatchEvent(
        new CustomEvent("aos:composer-change", {
          detail: {
            kind: "operation",
            domId: op.domId,
            package: pkgName,
            ability: op.ability,
            operation: op.name,
            instance: inst || "main",
            assignment: assign.trim(),
            snippet: snippet,
            valid: errs.length === 0,
            handlers: handlers,
            handlerAvailable: op.handlerAvailable,
            secrets: secrets,
          },
        })
      );
    }

    instInput.addEventListener("input", renderOpOutput);
    lifeSel.addEventListener("change", renderOpOutput);
    enCb.addEventListener("change", function () {
      enLabel.querySelector(".ref-composer-toggle-label").textContent =
        "enable = " + (enCb.checked ? "true" : "false");
      renderOpOutput();
    });
    btnMod.addEventListener("click", function () {
      target = "module";
      btnMod.setAttribute("aria-pressed", "true");
      btnHost.setAttribute("aria-pressed", "false");
      renderOpOutput();
    });
    btnHost.addEventListener("click", function () {
      target = "host";
      btnMod.setAttribute("aria-pressed", "false");
      btnHost.setAttribute("aria-pressed", "true");
      renderOpOutput();
    });
    copyNixBtn.addEventListener("click", function () {
      copyText(nixCode.textContent, copyNixBtn);
    });

    box.appendChild(statusEl);
    box.appendChild(nixPre);
    box.appendChild(actionsBar);
    slot.appendChild(box);
    renderOpOutput();
  }

  // --- Bootstrap ---------------------------------------------------------
  function init() {
    var island = document.getElementById("ref-page-data");
    if (!island) return;
    var pageData;
    try {
      pageData = JSON.parse(island.textContent);
    } catch (_) {
      return;
    }
    if (!pageData || typeof pageData !== "object") return;

    var typeTable = Array.isArray(pageData.typeTable) ? pageData.typeTable : [];
    var optionsById = Object.create(null);
    var optionsByPath = Object.create(null);
    (pageData.options || []).forEach(function (raw) {
      if (!raw) return;
      var dotted = raw.p || (Array.isArray(raw.path) ? raw.path.join(".") : "");
      var opt = {
        anchor: raw.id || raw.anchor || "",
        path: Array.isArray(raw.s)
          ? raw.s
          : Array.isArray(raw.path)
            ? raw.path
            : dotted
              ? dotted.split(".")
              : [],
        owner: raw.o || raw.owner || pageData.package || "",
        optionType:
          typeTable[typeof raw.t === "number" ? raw.t : 0] ||
          raw.optionType || { kind: "opaque", signature: "unknown" },
        readOnly: Boolean(raw.r || raw.ro || raw.readOnly),
        extensible: Boolean(raw.x || raw.ext || raw.extensible),
        hasDefault: Boolean(raw.d || raw.def || raw.hasDefault),
        visibility: raw.v || raw.vis || raw.visibility || "public",
      };
      if (opt.anchor) optionsById[opt.anchor] = opt;
      else if (dotted) optionsByPath[dotted] = opt;
    });

    var opsById = Object.create(null);
    (pageData.operations || []).forEach(function (raw) {
      if (!raw) return;
      var op = {
        domId: raw.id || raw.domId || "",
        ability: raw.ab || raw.ability || "",
        name: raw.op || raw.name || "",
        package: raw.pkg || raw.package || pageData.package || "",
        version: raw.ver || raw.version || pageData.version || "",
        handlerAvailable: Boolean(raw.ha || raw.handlerAvailable),
        multiProvider: Boolean(raw.mp || raw.multiProvider),
        declarers: raw.dec || raw.declarers || [],
        handlers: raw.h || raw.handlers || [],
        consumers: raw.con || raw.consumers || [],
        inputType:
          typeTable[typeof raw.t === "number" ? raw.t : 0] ||
          raw.inputType || { kind: "submodule", fields: {}, open: false },
        inputDefaults: raw.def || raw.inputDefaults || [],
        inputDescs: raw.desc || raw.inputDescs || Object.create(null),
      };
      if (op.domId) opsById[op.domId] = op;
    });

    function mountSlot(slot) {
      var details = slot.closest("details");
      var kind =
        slot.getAttribute("data-ref-composer-slot") ||
        (details && details.getAttribute("data-ref-kind")) ||
        "";
      var id =
        slot.getAttribute("data-ref-composer-id") || (details && details.id) || "";
      var path = (details && details.getAttribute("data-ref-path")) || "";
      slot.classList.add("ref-drawer-section", "ref-composer-slot");
      if (kind === "option") {
        var opt = (id && optionsById[id]) || (path && optionsByPath[path]);
        if (opt) {
          if (!opt.anchor && id) opt.anchor = id;
          mountOptionComposer(slot, opt, pageData);
        }
      } else if (kind === "operation") {
        var op = id && opsById[id];
        if (op) mountOperationComposer(slot, op, pageData);
      }
    }

    var slots = Array.prototype.slice.call(
      document.querySelectorAll("[data-ref-composer-slot]")
    );
    slots.forEach(function (slot) {
      var details = slot.closest("details");
      if (!details || details.open) {
        mountSlot(slot);
      } else {
        details.addEventListener("toggle", function () {
          if (details.open) mountSlot(slot);
        });
      }
    });

    // Expose read-only page-data access for sibling progressive scripts.
    window.AosRefPageData = pageData;
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
