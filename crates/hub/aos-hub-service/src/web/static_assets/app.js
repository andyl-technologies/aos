// First-party, same-origin progressive-enhancement bundle. Served at
// /_assets/app.js and allowed by the strict `default-src 'self'` CSP — no
// inline script, no nonce, no third-party origin. Every behavior here is an
// enhancement: with JS disabled the underlying forms and textareas work on
// their own (the no-JS tier is the floor).
//
// Two enhancements live here:
//   * live search   — `<form data-live>` filters a `[data-live-list]` table
//                      as you type, updating a `[data-live-count]` element.
//   * config editor  — `.code-editor` wraps a `<textarea>` in a syntax-
//                      highlighted overlay whose palette is the page's own
//                      ink-on-paper CSS variables.
(function () {
  "use strict";

  function escapeHtml(s) {
    return s
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  // --- Live search -------------------------------------------------------
  function initLiveSearch(form) {
    var input = form.querySelector('input[type="search"], input[name="q"]');
    var list = document.querySelector("[data-live-list]");
    if (!input || !list) return;

    // A pager means the list is server-paginated: filtering only the visible
    // page would hide matches on other pages, so leave the form as a plain
    // server `?q=` submit (the count and button stay) and don't enhance.
    if (document.querySelector(".pager")) return;

    // A non-empty initial value means the server already pre-filtered the DOM
    // rows to `?q=`: intercepting submits would trap the user in that subset
    // when they clear or broaden the query.
    if (input.value.trim() !== "") return;

    var rows = Array.prototype.slice.call(list.querySelectorAll("tbody tr"));
    var count = document.querySelector("[data-live-count]");
    var noun = list.getAttribute("data-live-noun") || "rows";
    var total = rows.length;

    var button = form.querySelector("button");
    if (button) button.style.display = "none"; // filtering is live now
    form.addEventListener("submit", function (e) {
      e.preventDefault(); // stay on the page; the filter already applied
    });

    function apply() {
      var q = input.value.trim().toLowerCase();
      var shown = 0;
      rows.forEach(function (row) {
        var match = q === "" || row.textContent.toLowerCase().indexOf(q) !== -1;
        row.style.display = match ? "" : "none";
        if (match) shown += 1;
      });
      if (count) {
        count.textContent =
          q === ""
            ? total + " " + noun
            : shown + " of " + total + " " + noun + ' matching "' + input.value + '"';
      }
    }

    input.addEventListener("input", apply);
    apply();
  }

  // --- TOML syntax highlighting -----------------------------------------
  // Line-oriented and deliberately approximate: it covers the registry.toml
  // schema (tables, dotted keys, strings, numbers, booleans, comments) and
  // lets anything it doesn't recognize fall through as plain ink. The palette
  // comes from CSS classes (t-c/t-h/t-k/t-s/t-n/t-b/t-a) bound to theme vars.
  function highlightTomlLine(line) {
    // Split off a trailing comment, skipping any `#` inside a string literal.
    var inStr = null;
    var cut = -1;
    for (var i = 0; i < line.length; i++) {
      var c = line.charAt(i);
      if (inStr) {
        if (c === inStr) inStr = null;
      } else if (c === '"' || c === "'") {
        inStr = c;
      } else if (c === "#") {
        cut = i;
        break;
      }
    }
    var comment = "";
    var code = line;
    if (cut >= 0) {
      comment = '<span class="t-c">' + escapeHtml(line.slice(cut)) + "</span>";
      code = line.slice(0, cut);
    }

    var trimmed = code.trim();
    var html;
    if (trimmed === "") {
      html = escapeHtml(code);
    } else if (trimmed.charAt(0) === "[") {
      html = '<span class="t-h">' + escapeHtml(code) + "</span>";
    } else {
      var eq = code.indexOf("=");
      if (eq >= 0) {
        html =
          '<span class="t-k">' +
          escapeHtml(code.slice(0, eq)) +
          "</span>=" +
          highlightTomlValue(code.slice(eq + 1));
      } else {
        html = escapeHtml(code);
      }
    }
    return html + comment;
  }

  function highlightTomlValue(v) {
    var core = v.trim();
    if (core === "") return escapeHtml(v);
    var lead = v.slice(0, v.length - v.replace(/^\s+/, "").length);
    var trail = v.slice(v.replace(/\s+$/, "").length);
    var cls = null;
    if (/^\x22.*\x22$|^\x27.*\x27$/.test(core)) cls = "t-s";
    else if (/^(true|false)$/.test(core)) cls = "t-b";
    else if (/^[-+]?[0-9][0-9_.:eE+-]*$/.test(core)) cls = "t-n";
    else if (core.charAt(0) === "[" || core.charAt(0) === "{") cls = "t-a";
    if (!cls) return escapeHtml(v);
    return (
      escapeHtml(lead) +
      '<span class="' + cls + '">' + escapeHtml(core) + "</span>" +
      escapeHtml(trail)
    );
  }

  function highlightToml(src) {
    return src.split("\n").map(highlightTomlLine).join("\n");
  }

  function initCodeEditor(editor) {
    var textarea = editor.querySelector("textarea");
    var codeEl = editor.querySelector("pre.code-highlight code");
    if (!textarea || !codeEl) return;

    function render() {
      // The trailing newline keeps the final line's height in the overlay.
      codeEl.innerHTML = highlightToml(textarea.value) + "\n";
    }
    function syncScroll() {
      var pre = codeEl.parentNode;
      pre.scrollTop = textarea.scrollTop;
      pre.scrollLeft = textarea.scrollLeft;
    }

    textarea.addEventListener("input", function () {
      render();
      syncScroll();
    });
    textarea.addEventListener("scroll", syncScroll);
    textarea.addEventListener("keydown", function (e) {
      if (e.key !== "Tab") return;
      e.preventDefault(); // insert two spaces, don't move focus
      var start = textarea.selectionStart;
      var end = textarea.selectionEnd;
      textarea.value =
        textarea.value.slice(0, start) + "  " + textarea.value.slice(end);
      textarea.selectionStart = textarea.selectionEnd = start + 2;
      render();
    });

    editor.classList.add("enhanced");
    render();
  }

  // --- Package filter box (Wireshark-style) ------------------------------
  // Enhances a `[data-filter-widget]` filter input with grey-shade syntax
  // highlighting and a custom, theme-styled autocomplete dropdown (field
  // names, operators, connectives, and the registry's distinct per-field
  // values from the `#filter-meta` JSON island). The plain <input> remains a
  // working server `?filter=` submit when this does not run.
  var FILTER_OPS_2 = ["&&", "||", "==", "!=", ">=", "<="];
  var FILTER_BOUNDARY = /[\s()\x22\x27&|!=<>~]/;

  function initFilterBox(widget) {
    var input = widget.querySelector("input.filter-box");
    var codeEl = widget.querySelector("pre.filter-highlight code");
    var suggest = widget.querySelector(".filter-suggest");
    if (!input || !codeEl || !suggest) return;

    var meta = { fields: [], operators: [], connectives: [], values: {} };
    var metaEl = document.getElementById("filter-meta");
    if (metaEl) {
      try {
        meta = JSON.parse(metaEl.textContent);
      } catch (e) {
        /* leave defaults */
      }
    }

    // Tokenize, mirroring the server grammar, for both highlighting and
    // autocomplete context. Each token carries its type and source span.
    function tokenize(text) {
      var tokens = [];
      var i = 0;
      while (i < text.length) {
        var ch = text.charAt(i);
        if (/\s/.test(ch)) {
          var ws = i;
          while (i < text.length && /\s/.test(text.charAt(i))) i += 1;
          tokens.push({ t: "ws", v: text.slice(ws, i), s: ws, e: i });
          continue;
        }
        if (ch === "(" || ch === ")") {
          tokens.push({ t: "paren", v: ch, s: i, e: i + 1 });
          i += 1;
          continue;
        }
        var two = text.substr(i, 2);
        if (FILTER_OPS_2.indexOf(two) !== -1) {
          tokens.push({ t: two === "&&" || two === "||" ? "bool" : "op", v: two, s: i, e: i + 2 });
          i += 2;
          continue;
        }
        if (ch === ">" || ch === "<" || ch === "~") {
          tokens.push({ t: "op", v: ch, s: i, e: i + 1 });
          i += 1;
          continue;
        }
        if (ch === "!") {
          tokens.push({ t: "bool", v: ch, s: i, e: i + 1 });
          i += 1;
          continue;
        }
        if (ch === '"' || ch === "'") {
          var q = ch;
          var sq = i;
          i += 1;
          while (i < text.length && text.charAt(i) !== q) i += 1;
          if (i < text.length) i += 1;
          tokens.push({ t: "string", v: text.slice(sq, i), s: sq, e: i });
          continue;
        }
        var sw = i;
        while (i < text.length && !FILTER_BOUNDARY.test(text.charAt(i))) i += 1;
        if (i === sw) {
          i += 1; // stray boundary char (e.g. a lone `=`); skip
          continue;
        }
        var word = text.slice(sw, i);
        var lower = word.toLowerCase();
        var type = "value";
        if (meta.fields.indexOf(lower) !== -1) type = "field";
        else if (meta.connectives.indexOf(lower) !== -1) type = "bool";
        else if (lower === "contains") type = "op";
        tokens.push({ t: type, v: word, s: sw, e: i });
      }
      return tokens;
    }

    function renderHighlight() {
      var toks = tokenize(input.value);
      var html = "";
      toks.forEach(function (tk) {
        if (tk.t === "ws") {
          html += escapeHtml(tk.v);
        } else {
          html += '<span class="ftok-' + tk.t + '">' + escapeHtml(tk.v) + "</span>";
        }
      });
      codeEl.innerHTML = html;
      codeEl.parentNode.scrollLeft = input.scrollLeft;
    }

    // Decide what to suggest given the caret: a field at the start of a clause,
    // an operator after a field, a value after an operator, or a connective
    // after a completed comparison.
    function contextAt(caret) {
      var left = input.value.slice(0, caret);
      var toks = tokenize(left).filter(function (t) {
        return t.t !== "ws";
      });
      var partial = "";
      var partialStart = caret;
      var endsOpen = left === "" || FILTER_BOUNDARY.test(left.charAt(left.length - 1));
      var prevIdx = toks.length - 1;
      if (!endsOpen && toks.length) {
        var last = toks[toks.length - 1];
        partial = last.v;
        partialStart = last.s;
        prevIdx = toks.length - 2;
      }
      var prev = prevIdx >= 0 ? toks[prevIdx] : null;

      var category;
      var field = null;
      if (!prev || prev.t === "bool" || prev.v === "(") category = "field";
      else if (prev.t === "field") category = "op";
      else if (prev.t === "op") {
        category = "value";
        field = prevIdx > 0 ? toks[prevIdx - 1].v.toLowerCase() : null;
      } else category = "conn";

      var pool;
      if (category === "field") pool = meta.fields.concat(["not", "("]);
      else if (category === "op") pool = meta.operators;
      else if (category === "value") pool = (field && meta.values[field]) || [];
      else pool = meta.connectives.filter(function (c) { return c !== "not"; });

      var p = partial.toLowerCase();
      var items = pool.filter(function (x) {
        return x.toLowerCase().indexOf(p) === 0 && x.toLowerCase() !== p;
      });
      return { items: items.slice(0, 12), start: partialStart, end: caret, category: category };
    }

    var current = null;
    var activeIndex = -1;

    function showSuggest() {
      current = contextAt(input.selectionStart);
      if (!current.items.length) {
        hideSuggest();
        return;
      }
      suggest.innerHTML = "";
      current.items.forEach(function (item, idx) {
        var el = document.createElement("div");
        el.className = "fs-item";
        el.textContent = item;
        el.addEventListener("mousedown", function (e) {
          e.preventDefault();
          accept(idx);
        });
        suggest.appendChild(el);
      });
      activeIndex = -1;
      suggest.hidden = false;
    }

    function hideSuggest() {
      suggest.hidden = true;
      activeIndex = -1;
    }

    function setActive(idx) {
      var items = suggest.children;
      for (var i = 0; i < items.length; i += 1) {
        items[i].classList.toggle("active", i === idx);
      }
      activeIndex = idx;
      if (items[idx] && items[idx].scrollIntoView) {
        items[idx].scrollIntoView({ block: "nearest" });
      }
    }

    function accept(idx) {
      if (!current || !current.items[idx]) return;
      var val = current.items[idx];
      if (current.category === "value" && /\s/.test(val)) val = '"' + val + '"';
      var before = input.value.slice(0, current.start);
      var after = input.value.slice(current.end);
      var insert = val === "(" ? val : val + " ";
      input.value = before + insert + after;
      var pos = (before + insert).length;
      input.setSelectionRange(pos, pos);
      renderHighlight();
      showSuggest();
    }

    input.addEventListener("keydown", function (e) {
      if (suggest.hidden) return;
      var n = suggest.children.length;
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setActive((activeIndex + 1) % n);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActive((activeIndex - 1 + n) % n);
      } else if (e.key === "Enter") {
        // Accept the highlighted suggestion; otherwise let the form submit.
        if (activeIndex >= 0) {
          e.preventDefault();
          accept(activeIndex);
        }
      } else if (e.key === "Tab") {
        if (n > 0) {
          e.preventDefault();
          accept(activeIndex >= 0 ? activeIndex : 0);
        }
      } else if (e.key === "Escape") {
        hideSuggest();
      }
    });
    input.addEventListener("input", function () {
      renderHighlight();
      showSuggest();
    });
    input.addEventListener("scroll", function () {
      codeEl.parentNode.scrollLeft = input.scrollLeft;
    });
    input.addEventListener("focus", showSuggest);
    input.addEventListener("blur", function () {
      // Delay so a mousedown on an item is handled before the box hides.
      setTimeout(hideSuggest, 120);
    });

    widget.classList.add("enhanced");
    renderHighlight();
  }

  // Attached help (web/help.rs): turn a `?` marker's hidden segmented card into
  // a positioned popover. Hover + focus open it; click pins it; Esc / click-away
  // close. Position is fixed coords measured from the marker, flipped/clamped to
  // stay on-screen, so a card never clips inside a table or off the edge. The
  // no-JS floor is the marker's native `title` tooltip.
  function initHelp() {
    var open = null; // currently-open .help-card
    var openMark = null;
    var pinned = false;

    function close() {
      if (open) {
        open.classList.remove("open");
        if (openMark) openMark.setAttribute("aria-expanded", "false");
        open = null;
        openMark = null;
        pinned = false;
      }
    }
    function place(mark, card) {
      if (open && open !== card) close();
      open = card;
      openMark = mark;
      mark.setAttribute("aria-expanded", "true");
      card.classList.add("open"); // make it measurable
      var r = mark.getBoundingClientRect();
      var cw = card.offsetWidth;
      var ch = card.offsetHeight;
      var pad = 8;
      var left = r.left;
      if (left + cw > window.innerWidth - pad) left = window.innerWidth - pad - cw;
      if (left < pad) left = pad;
      var top = r.bottom + 6;
      if (top + ch > window.innerHeight - pad) {
        var above = r.top - ch - 6; // flip above when it would overflow the bottom
        top = above >= pad ? above : pad;
      }
      card.style.left = Math.round(left) + "px";
      card.style.top = Math.round(top) + "px";
    }

    function parts(target) {
      var mark = target.closest && target.closest(".help-mark");
      var help = mark && mark.closest(".help");
      var card = help && help.querySelector(".help-card");
      return mark && card ? { mark: mark, help: help, card: card } : null;
    }

    document.addEventListener("pointerover", function (e) {
      var found = parts(e.target);
      if (found && !pinned) place(found.mark, found.card);
    });
    document.addEventListener("pointerout", function (e) {
      var help = e.target.closest && e.target.closest(".help");
      if (help && !help.contains(e.relatedTarget) && !pinned) close();
    });
    document.addEventListener("focusin", function (e) {
      var found = parts(e.target);
      if (found && !pinned) place(found.mark, found.card);
    });
    document.addEventListener("focusout", function (e) {
      var help = e.target.closest && e.target.closest(".help");
      if (help && !help.contains(e.relatedTarget) && !pinned) close();
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") close();
    });
    document.addEventListener("click", function (e) {
      var found = parts(e.target);
      if (!found) {
        if (open) close();
        return;
      }
      e.preventDefault();
      if (pinned && open === found.card) {
        close();
      } else {
        place(found.mark, found.card);
        pinned = true;
        found.mark.setAttribute("aria-expanded", "true");
      }
    });
  }

  // --- Copy-to-clipboard buttons ----------------------------------------
  // A `[data-copy-target="<id>"]` button (rendered `hidden`) copies the text
  // content of the element with that id — used for the `apr change merge`
  // command on the change-request page. With no JS (or no Clipboard API) the
  // button stays hidden and the command text is selectable as the floor.
  function initCopyButton(btn) {
    var target = document.getElementById(btn.getAttribute("data-copy-target"));
    if (!target || !navigator.clipboard) return;
    var originalText = btn.textContent;
    var timer = null;
    btn.hidden = false;
    btn.addEventListener("click", function () {
      navigator.clipboard
        .writeText(target.textContent.trim())
        .then(function () {
          if (timer) clearTimeout(timer);
          btn.textContent = "copied";
          timer = setTimeout(function () {
            btn.textContent = originalText;
            timer = null;
          }, 1200);
        })
        .catch(function () {});
    });
  }

  // --- Compact hash controls -------------------------------------------
  // Other scripts can add hash controls after this bundle runs,
  // so hover/focus/copy behavior is delegated from `document` instead of
  // initialized from a one-time element query.
  function initHashControls() {
    var open = null;

    function close() {
      if (!open) return;
      open.classList.remove("open");
      open = null;
    }

    function place(control) {
      var tooltip = control.querySelector(".hash-tooltip");
      if (!tooltip) return;
      if (open && open !== tooltip) close();
      open = tooltip;
      tooltip.classList.add("open");

      var rect = control.getBoundingClientRect();
      var pad = 8;
      var left = rect.left;
      if (left + tooltip.offsetWidth > window.innerWidth - pad) {
        left = window.innerWidth - pad - tooltip.offsetWidth;
      }
      left = Math.max(pad, left);
      var top = rect.bottom + 6;
      if (top + tooltip.offsetHeight > window.innerHeight - pad) {
        top = Math.max(pad, rect.top - tooltip.offsetHeight - 6);
      }
      tooltip.style.left = Math.round(left) + "px";
      tooltip.style.top = Math.round(top) + "px";
    }

    document.addEventListener("pointerover", function (event) {
      var control = event.target.closest && event.target.closest(".hash-value");
      if (control) place(control);
    });
    document.addEventListener("pointerout", function (event) {
      var control = event.target.closest && event.target.closest(".hash-value");
      if (control && !control.contains(event.relatedTarget)) close();
    });
    document.addEventListener("focusin", function (event) {
      var control = event.target.closest && event.target.closest(".hash-value");
      if (control) place(control);
    });
    document.addEventListener("focusout", function (event) {
      var control = event.target.closest && event.target.closest(".hash-value");
      if (control && !control.contains(event.relatedTarget)) close();
    });
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);

    if (!navigator.clipboard) return;
    document.documentElement.classList.add("hash-controls-ready");
    document.addEventListener("click", function (event) {
      var button = event.target.closest && event.target.closest("[data-copy-value]");
      if (!button) return;
      var value = button.getAttribute("data-copy-value");
      if (value == null) return;
      var hasTextLabel = button.classList.contains("copy-btn") && !button.querySelector("svg");
      if (!button.hasAttribute("data-orig-aria")) {
        button.setAttribute(
          "data-orig-aria",
          button.getAttribute("aria-label") || "Copy value"
        );
      }
      if (hasTextLabel && !button.hasAttribute("data-orig-text")) {
        button.setAttribute("data-orig-text", button.textContent);
      }
      var origAria = button.getAttribute("data-orig-aria");
      var origText = hasTextLabel ? button.getAttribute("data-orig-text") : null;
      navigator.clipboard
        .writeText(value)
        .then(function () {
          if (button._copyTimer) clearTimeout(button._copyTimer);
          button.classList.add("copied");
          button.setAttribute("aria-label", "Copied");
          if (hasTextLabel) button.textContent = "Copied";
          button._copyTimer = setTimeout(function () {
            button.classList.remove("copied");
            button.setAttribute("aria-label", origAria);
            if (hasTextLabel && origText != null) button.textContent = origText;
            button._copyTimer = null;
          }, 1200);
        })
        .catch(function () {});
    });
  }

  document.querySelectorAll("form[data-live]").forEach(initLiveSearch);
  document.querySelectorAll(".code-editor").forEach(initCodeEditor);
  document.querySelectorAll("[data-copy-target]").forEach(initCopyButton);
  document.querySelectorAll("[data-filter-widget]").forEach(initFilterBox);
  initHelp();
  initHashControls();
})();

// The release jump is a plain text submit; with scripts it gains a typeahead
// over the page's compact release index (versions and channel names only), so
// hundreds of releases stay reachable without a hundred-entry dropdown.
(function () {
  "use strict";
  document.querySelectorAll("[data-release-picker]").forEach(function (picker) {
    var input = picker.querySelector("[data-release-jump]");
    var suggest = picker.querySelector(".release-suggest");
    var indexEl = picker.querySelector("[data-release-index]");
    var form = input && input.form;
    if (!input || !suggest || !indexEl || !form) return;
    var index;
    try { index = JSON.parse(indexEl.textContent); } catch (_) { return; }
    // Replace native datalist suggestions only once the enhanced picker is ready.
    input.removeAttribute("list");
    form.querySelector("button[type=submit]").hidden = true;
    var entries = [];
    if (index.allow_all) entries.push({value: "all", label: "All releases", kind: "scope"});
    (index.channels || []).forEach(function (channel) {
      entries.push({value: channel.name, label: channel.name + " \u2192 " + channel.release, kind: "channel"});
    });
    (index.releases || []).forEach(function (release) {
      var notes = [];
      if (release.prerelease) notes.push("prerelease");
      if (!release.verified) notes.push("unverified");
      entries.push({value: release.version, label: release.version + (notes.length ? " \u00b7 " + notes.join(", ") : ""), kind: "release"});
    });
    var active = -1;
    var shown = [];
    function close() { suggest.hidden = true; suggest.innerHTML = ""; input.removeAttribute("aria-activedescendant"); active = -1; shown = []; }
    function choose(entry) { input.value = entry.value; close(); form.requestSubmit(); }
    function render() {
      var term = input.value.trim().toLowerCase();
      shown = entries.filter(function (entry) { return !term || entry.value.toLowerCase().indexOf(term) !== -1; }).slice(0, 12);
      suggest.innerHTML = "";
      active = -1;
      input.removeAttribute("aria-activedescendant");
      if (!shown.length) { suggest.hidden = true; return; }
      shown.forEach(function (entry, position) {
        var item = document.createElement("div");
        item.className = "fs-item release-suggest-" + entry.kind;
        item.id = "release-option-" + position;
        item.setAttribute("role", "option");
        item.setAttribute("aria-selected", "false");
        item.textContent = entry.label;
        item.addEventListener("mousedown", function (event) { event.preventDefault(); choose(entry); });
        item.addEventListener("mouseenter", function () { highlight(position); });
        suggest.appendChild(item);
      });
      suggest.hidden = false;
    }
    function highlight(position) {
      active = position;
      Array.from(suggest.children).forEach(function (item, at) {
        item.classList.toggle("active", at === active);
        item.setAttribute("aria-selected", at === active ? "true" : "false");
      });
      if (active >= 0) {
        input.setAttribute("aria-activedescendant", suggest.children[active].id);
        suggest.children[active].scrollIntoView({block: "nearest"});
      }
    }
    input.setAttribute("role", "combobox");
    input.setAttribute("aria-expanded", "false");
    input.setAttribute("aria-autocomplete", "list");
    input.setAttribute("aria-controls", suggest.id);
    suggest.setAttribute("aria-label", "Available releases");
    suggest.setAttribute("role", "listbox");
    input.addEventListener("input", render);
    // The list belongs to the open menu, so it stays while the menu does.
    picker.addEventListener("toggle", function () {
      if (picker.open) { render(); input.focus(); } else { input.value = ""; close(); }
    });
    document.addEventListener("click", function (event) {
      if (!picker.contains(event.target)) picker.open = false;
    });
    picker.addEventListener("keydown", function (event) {
      if (event.key !== "Escape") return;
      picker.open = false;
      picker.querySelector("summary").focus();
      event.preventDefault();
    });
    input.addEventListener("keydown", function (event) {
      if (suggest.hidden) { if (event.key === "ArrowDown") { render(); event.preventDefault(); } return; }
      if (event.key === "ArrowDown") { highlight(Math.min(active + 1, shown.length - 1)); event.preventDefault(); }
      else if (event.key === "ArrowUp") { highlight(Math.max(active - 1, 0)); event.preventDefault(); }
      else if (event.key === "Enter" && active >= 0) { event.preventDefault(); choose(shown[active]); }
    });
    new MutationObserver(function () { input.setAttribute("aria-expanded", suggest.hidden ? "false" : "true"); }).observe(suggest, {attributes: true, attributeFilter: ["hidden"]});
  });
})();

// Escape closes the header's account menu and returns focus to its button.
document.addEventListener("keydown", function (event) {
  if (event.key !== "Escape") return;
  var menu = event.target.closest && event.target.closest("details.masthead-menu[open]");
  if (!menu) return;
  menu.open = false;
  menu.querySelector("summary").focus();
});
