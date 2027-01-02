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

// --- Native reference UI progressive enhancement -------------------------
// Enhances `[data-ref-scope]` containers with instant client-side filtering,
// namespace prefix-tree filtering, TOC scroll-spy, expand/collapse-all, copy
// permalink, deep-link auto-open, and `/` shortcut focus. Zero inline styles,
// zero eval, zero untrusted innerHTML — strictly compatible with
// `default-src 'self'; frame-ancestors 'none'`.
(function () {
  "use strict";

  function toArray(list) {
    return Array.prototype.slice.call(list);
  }

  function matchesPrefix(item, prefix) {
    if (!prefix) return true;
    // OptionPrefixTree namespaces strictly filter option rows; ability
    // operation rows inside the same `section=all` workspace stay visible.
    if (item.getAttribute("data-ref-kind") !== "option") return true;
    var path = item.getAttribute("data-ref-path") || "";
    var itemPrefix = item.getAttribute("data-ref-prefix") || "";
    return (
      path === prefix ||
      path.indexOf(prefix + ".") === 0 ||
      itemPrefix === prefix ||
      itemPrefix.indexOf(prefix + ".") === 0
    );
  }

  function initReferenceScope(scope) {
    var filterInputs = toArray(scope.querySelectorAll("[data-ref-local-filter]"));
    var primaryFilter = filterInputs[0] || null;
    var countEl = scope.querySelector("[data-ref-count]");
    var toggleBtn = scope.querySelector("[data-ref-toggle-all]");
    var treeFilter = scope.querySelector("[data-ref-tree-filter]");
    var items = toArray(scope.querySelectorAll("[data-ref-item]"));
    var groups = toArray(scope.querySelectorAll("[data-ref-group]"));
    var prefixControls = toArray(
      scope.querySelectorAll(".ref-tree-btn[data-ref-select-prefix]")
    );
    var treeNodes = toArray(scope.querySelectorAll("[data-ref-tree-node]"));
    var total = items.length;
    var declaredTotalAttr = scope.getAttribute("data-ref-total");
    var parsedTotal = declaredTotalAttr ? parseInt(declaredTotalAttr, 10) : NaN;
    var declaredTotal = !isNaN(parsedTotal) && parsedTotal > total ? parsedTotal : total;
    var isCapped = declaredTotal > total;
    var noun = scope.getAttribute("data-ref-noun") || "items";
    var activePrefix = "";

    prefixControls.forEach(function (control) {
      if (control.getAttribute("aria-current") === "location") {
        activePrefix = control.getAttribute("data-ref-select-prefix") || "";
      }
    });

    if (window.matchMedia && window.matchMedia("(max-width: 60rem)").matches) {
      toArray(scope.querySelectorAll("[data-ref-tree-shell]")).forEach(function (shell) {
        shell.open = false;
      });
    }

    function applyFilter() {
      var raw = primaryFilter ? primaryFilter.value.trim() : "";
      var tokens = raw ? raw.toLowerCase().split(/\s+/).filter(Boolean) : [];
      var shown = 0;
      var shownOptions = 0;
      var totalOptions = 0;

      items.forEach(function (item) {
        var isOption = item.getAttribute("data-ref-kind") === "option";
        if (isOption) totalOptions += 1;
        var prefixOk = matchesPrefix(item, activePrefix);
        var textOk = true;
        if (prefixOk && tokens.length > 0) {
          var haystack = (
            (item.getAttribute("data-ref-path") || "") +
            " " +
            (item.getAttribute("data-ref-owner") || "") +
            " " +
            (item.textContent || "")
          ).toLowerCase();
          textOk = tokens.every(function (token) {
            return haystack.indexOf(token) !== -1;
          });
        }
        var visible = prefixOk && textOk;
        item.hidden = !visible;
        if (visible) {
          shown += 1;
          if (isOption) shownOptions += 1;
        }
      });

      groups.forEach(function (group) {
        var groupItems = toArray(group.querySelectorAll("[data-ref-item]"));
        if (!groupItems.length) return;
        group.hidden = groupItems.every(function (item) {
          return item.hidden;
        });
      });

      if (countEl && total > 0) {
        if (isCapped) {
          if (tokens.length === 0 && !activePrefix) {
            countEl.textContent =
              "Showing " + total + " of " + declaredTotal + " " + noun + " (preview).";
          } else if (activePrefix && tokens.length === 0) {
            countEl.textContent =
              "Showing " +
              shownOptions +
              " of " +
              totalOptions +
              " shown (" +
              declaredTotal +
              " total) options in " +
              activePrefix +
              ".";
          } else {
            countEl.textContent =
              "Showing " +
              shown +
              " of " +
              total +
              " shown (" +
              declaredTotal +
              " total) matching " +
              noun +
              ".";
          }
        } else if (tokens.length === 0 && !activePrefix) {
          countEl.textContent = "Showing " + total + " of " + total + " " + noun + ".";
        } else if (activePrefix && tokens.length === 0) {
          countEl.textContent =
            "Showing " +
            shownOptions +
            " of " +
            totalOptions +
            " options in " +
            activePrefix +
            ".";
        } else {
          countEl.textContent =
            "Showing " + shown + " of " + total + " matching " + noun + ".";
        }
      }
      syncToggleLabel();
    }

    function syncToggleLabel() {
      if (!toggleBtn) return;
      var visibleDetails = items.filter(function (item) {
        return item.tagName === "DETAILS" && !item.hidden;
      });
      var anyClosed = visibleDetails.some(function (item) {
        return !item.open;
      });
      if (anyClosed || visibleDetails.length === 0) {
        toggleBtn.setAttribute("data-ref-toggle-all", "expand");
        toggleBtn.setAttribute("aria-expanded", "false");
        toggleBtn.textContent = "Expand all";
      } else {
        toggleBtn.setAttribute("data-ref-toggle-all", "collapse");
        toggleBtn.setAttribute("aria-expanded", "true");
        toggleBtn.textContent = "Collapse all";
      }
    }

    var hasPager = Boolean(document.querySelector(".pager"));

    filterInputs.forEach(function (input) {
      var form = input.closest("form[data-ref-local-form]");
      var hasOtherFacets = Boolean(
        form &&
          form.querySelector(
            'select, input:not([type="hidden"]):not([data-ref-local-filter])'
          )
      );
      var hasInitialQuery = Boolean(input.value.trim() !== "");

      input.addEventListener("input", function () {
        filterInputs.forEach(function (other) {
          if (other !== input) other.value = input.value;
        });
        applyFilter();
      });
      if (
        form &&
        items.length > 0 &&
        !isCapped &&
        !hasOtherFacets &&
        !hasPager &&
        !hasInitialQuery
      ) {
        form.addEventListener("submit", function (event) {
          event.preventDefault();
          applyFilter();
        });
      }
    });

    prefixControls.forEach(function (control) {
      if (control.tagName !== "BUTTON") return;
      control.addEventListener("click", function () {
        activePrefix = control.getAttribute("data-ref-select-prefix") || "";
        prefixControls.forEach(function (other) {
          if (other === control) other.setAttribute("aria-current", "location");
          else other.removeAttribute("aria-current");
        });
        applyFilter();
      });
    });

    if (treeFilter && treeNodes.length > 0) {
      var treeSearchBox = treeFilter.closest(".ref-tree-search");
      if (treeSearchBox) treeSearchBox.hidden = false;

      treeFilter.addEventListener("input", function () {
        var term = treeFilter.value.trim().toLowerCase();
        // Walk bottom-up so parent visibility reflects matching descendants.
        for (var idx = treeNodes.length - 1; idx >= 0; idx -= 1) {
          var node = treeNodes[idx];
          var prefix = (node.getAttribute("data-ref-tree-node") || "").toLowerCase();
          var selfMatch = !term || prefix.indexOf(term) !== -1;
          var childNodes = toArray(node.querySelectorAll("[data-ref-tree-node]"));
          var childMatch = childNodes.some(function (child) {
            return !child.hidden;
          });
          node.hidden = !(selfMatch || childMatch);
          if (term && childMatch) {
            var branch = node.querySelector(":scope > details");
            if (branch) branch.open = true;
          }
        }
      });
    }

    if (toggleBtn && items.length > 0) {
      toggleBtn.hidden = false;
      syncToggleLabel();
      toggleBtn.addEventListener("click", function () {
        var expand = toggleBtn.getAttribute("data-ref-toggle-all") !== "collapse";
        items.forEach(function (item) {
          if (item.tagName === "DETAILS" && !item.hidden) {
            item.open = expand;
          }
        });
        syncToggleLabel();
      });
      // `toggle` on `<details>` does not bubble, so listen in capture phase to
      // keep the Expand/Collapse All label in sync with manual row toggles.
      scope.addEventListener(
        "toggle",
        function (event) {
          if (
            event.target &&
            event.target.hasAttribute &&
            event.target.hasAttribute("data-ref-item")
          ) {
            syncToggleLabel();
          }
        },
        true
      );
    }
  }

  function initScrollSpy(toc) {
    if (typeof IntersectionObserver === "undefined") return;
    var links = toArray(toc.querySelectorAll('a[href^="#"]'));
    var targets = [];
    links.forEach(function (link) {
      var id = link.getAttribute("href").slice(1);
      var section = id ? document.getElementById(id) : null;
      if (section) targets.push({ id: id, link: link, section: section });
    });
    if (targets.length < 2) return;

    function setActive(activeId) {
      targets.forEach(function (entry) {
        if (entry.id === activeId) entry.link.setAttribute("aria-current", "location");
        else entry.link.removeAttribute("aria-current");
      });
    }

    var observer = new IntersectionObserver(
      function (entries) {
        if (!toc.isConnected) {
          observer.disconnect();
          return;
        }
        for (var i = 0; i < entries.length; i += 1) {
          if (entries[i].isIntersecting) {
            setActive(entries[i].target.id);
            break;
          }
        }
      },
      { rootMargin: "-10% 0px -70% 0px", threshold: 0 }
    );
    targets.forEach(function (entry) {
      observer.observe(entry.section);
    });
  }

  function decodeOptionAnchorPath(id) {
    var prefix = "opt-doc:6f7074696f6e:";
    if (id.indexOf(prefix) !== 0) return null;
    var hex = id.slice(prefix.length);
    if (!hex || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) return null;
    var bytes = new Uint8Array(hex.length / 2);
    for (var i = 0; i < bytes.length; i += 1) {
      bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    var framed;
    try {
      framed = new TextDecoder().decode(bytes);
    } catch (_) {
      return null;
    }
    var segments = [];
    var pos = 0;
    while (pos < framed.length) {
      var colon = framed.indexOf(":", pos);
      if (colon <= pos) return null;
      var len = parseInt(framed.slice(pos, colon), 10);
      if (isNaN(len) || len < 0) return null;
      var start = colon + 1;
      if (start + len > framed.length) return null;
      segments.push(framed.slice(start, start + len));
      pos = start + len;
    }
    return segments.length ? segments.join(".") : null;
  }

  function openHashTarget() {
    var hash = window.location.hash;
    if (!hash || hash.length < 2) return;
    var id = hash.slice(1);
    try {
      id = decodeURIComponent(id);
    } catch (_) {
      /* fall back to raw fragment */
    }
    var target = document.getElementById(id);
    var matchedByFallback = false;
    if (!target) {
      var dotted = decodeOptionAnchorPath(id);
      if (dotted) {
        var candidates = toArray(
          document.querySelectorAll('details[data-ref-kind="option"][data-ref-path]')
        );
        target =
          candidates.find(function (el) {
            return el.getAttribute("data-ref-path") === dotted;
          }) || null;
        matchedByFallback = Boolean(target);
      }
    }
    if (!target) return;
    var current = target;
    while (current && current !== document.body) {
      if (current.tagName === "DETAILS") current.open = true;
      current = current.parentElement;
    }
    if (matchedByFallback && target.scrollIntoView) {
      target.scrollIntoView({ block: "start" });
    }
  }

  // Copy sibling Nix snippet for `[data-copy-snippet]` buttons without
  // duplicating snippet text inside data attributes.
  document.addEventListener("click", function (event) {
    var button =
      event.target instanceof Element && event.target.closest("[data-copy-snippet]");
    if (!button || !navigator.clipboard) return;
    var wrap = button.closest(".ref-snippet");
    var code = wrap && wrap.querySelector("code");
    if (!code) return;
    if (!button.hasAttribute("data-orig-label")) {
      button.setAttribute("data-orig-label", button.textContent);
    }
    var origLabel = button.getAttribute("data-orig-label");
    navigator.clipboard
      .writeText(code.textContent)
      .then(function () {
        if (button._refCopyTimer) clearTimeout(button._refCopyTimer);
        button.textContent = "Copied";
        button._refCopyTimer = setTimeout(function () {
          button.textContent = origLabel;
          button._refCopyTimer = null;
        }, 1400);
      })
      .catch(function () {});
  });

  // Copy permalink for `[data-copy-anchor]` buttons.
  document.addEventListener("click", function (event) {
    var button =
      event.target instanceof Element && event.target.closest("[data-copy-anchor]");
    if (!button || !navigator.clipboard) return;
    var anchor = button.getAttribute("data-copy-anchor");
    if (!anchor) return;
    var url =
      window.location.origin +
      window.location.pathname +
      window.location.search +
      "#" +
      anchor;
    if (!button.hasAttribute("data-orig-label")) {
      button.setAttribute("data-orig-label", button.textContent);
    }
    var origLabel = button.getAttribute("data-orig-label");
    navigator.clipboard
      .writeText(url)
      .then(function () {
        if (button._refCopyTimer) clearTimeout(button._refCopyTimer);
        button.textContent = "Copied";
        button._refCopyTimer = setTimeout(function () {
          button.textContent = origLabel;
          button._refCopyTimer = null;
        }, 1400);
      })
      .catch(function () {});
  });

  function pickLocalFilter() {
    var visible = toArray(document.querySelectorAll("[data-ref-local-filter]")).filter(
      function (el) {
        return !el.hidden && el.offsetParent !== null;
      }
    );
    if (!visible.length) return null;
    if (visible.length === 1) return visible[0];

    var viewportHeight =
      window.innerHeight || document.documentElement.clientHeight || 0;
    var bestInView = null;
    var bestInViewDist = Infinity;
    var bestFallback = visible[0];
    var bestFallbackDist = Infinity;

    visible.forEach(function (el) {
      var rect = el.getBoundingClientRect();
      var inView = rect.bottom > 0 && rect.top < viewportHeight;
      var dist = Math.abs(rect.top);
      if (inView && dist < bestInViewDist) {
        bestInView = el;
        bestInViewDist = dist;
      }
      if (dist < bestFallbackDist) {
        bestFallback = el;
        bestFallbackDist = dist;
      }
    });

    return bestInView || bestFallback;
  }

  // `/` focuses `[data-ref-local-filter]` when present and not typing in a field.
  // Prefers an input intersecting (or closest to the top of) the viewport so
  // multi-scope pages like `/-/packages/<pkg>` focus the active section's filter.
  // Registered in `app.js` (loaded before `hub.js`) so the page-local reference
  // filter takes precedence over the global command palette when present.
  var cursorItem = null;

  function visibleRefItems() {
    return toArray(document.querySelectorAll("[data-ref-scope] [data-ref-item]")).filter(
      function (item) {
        return !item.hidden && item.offsetParent !== null;
      }
    );
  }

  function setCursor(next) {
    if (cursorItem && cursorItem !== next) {
      cursorItem.classList.remove("ref-cursor");
    }
    cursorItem = next || null;
    if (cursorItem) {
      cursorItem.classList.add("ref-cursor");
      if (cursorItem.scrollIntoView) {
        cursorItem.scrollIntoView({ block: "nearest" });
      }
    }
  }

  function isTypingTarget(target) {
    return Boolean(
      target instanceof Element &&
        target.closest("input, textarea, select, [contenteditable]")
    );
  }

  document.addEventListener("keydown", function (event) {
    if (event.metaKey || event.ctrlKey || event.altKey) return;
    if (isTypingTarget(event.target)) return;

    if (event.key === "/") {
      var localFilter = pickLocalFilter();
      if (!localFilter) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      localFilter.focus();
      localFilter.select();
      return;
    }

    var items = visibleRefItems();
    if (cursorItem && items.indexOf(cursorItem) === -1) {
      setCursor(null);
    }
    if (!items.length) return;

    if (event.key === "j" || event.key === "k") {
      event.preventDefault();
      var idx = cursorItem ? items.indexOf(cursorItem) : -1;
      if (event.key === "j") {
        idx = idx < 0 ? 0 : Math.min(idx + 1, items.length - 1);
      } else {
        idx = idx <= 0 ? 0 : idx - 1;
      }
      setCursor(items[idx]);
      return;
    }

    if (event.key === "o" || event.key === "Enter") {
      if (!cursorItem || cursorItem.tagName !== "DETAILS") return;
      if (
        event.key === "Enter" &&
        event.target instanceof Element &&
        event.target.closest("a, button, summary")
      ) {
        return;
      }
      event.preventDefault();
      cursorItem.open = !cursorItem.open;
      return;
    }

    if (event.key === "e") {
      var scope =
        (cursorItem && cursorItem.closest("[data-ref-scope]")) ||
        document.querySelector("[data-ref-scope]");
      var toggleBtn = scope && scope.querySelector("[data-ref-toggle-all]");
      if (!toggleBtn || toggleBtn.hidden) return;
      event.preventDefault();
      toggleBtn.click();
      return;
    }

    if (event.key === "c") {
      var active =
        cursorItem ||
        items.find(function (it) {
          return it.tagName === "DETAILS" && it.open;
        });
      if (!active) return;
      var copyBtn =
        active.querySelector("[data-ref-composer-copy]") ||
        active.querySelector("[data-copy-snippet]") ||
        active.querySelector(".ref-snippet [data-copy]") ||
        active.querySelector("[data-copy]");
      if (!copyBtn) return;
      event.preventDefault();
      copyBtn.click();
      return;
    }

    if (event.key === "Escape") {
      if (cursorItem && cursorItem.tagName === "DETAILS" && cursorItem.open) {
        event.preventDefault();
        cursorItem.open = false;
      } else if (cursorItem) {
        event.preventDefault();
        setCursor(null);
      }
    }
  });

  toArray(document.querySelectorAll("[data-ref-scope]")).forEach(initReferenceScope);
  toArray(document.querySelectorAll("[data-ref-toc]")).forEach(initScrollSpy);
  openHashTarget();
  window.addEventListener("hashchange", openHashTarget);
})();
