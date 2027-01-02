// Progressive enhancement for the Hub's pages.
//
// Every page and change works without this file. It adds checking while people
// type, suggestions, one-step-at-a-time forms, live status, search, and copy
// buttons. It is first-party, dependency-free, and never builds HTML from
// strings: text from the server is always assigned with textContent.
(function () {
  "use strict";

  var CHECK_DELAY = 350;
  var SUGGEST_DELAY = 180;

  function all(root, selector) {
    return Array.prototype.slice.call(root.querySelectorAll(selector));
  }

  function debounce(run, delay) {
    var timer = 0;
    return function () {
      clearTimeout(timer);
      timer = setTimeout(run, delay);
    };
  }

  function element(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text) node.textContent = text;
    return node;
  }

  // Announces short outcomes to screen readers without moving focus.
  var announcer = element("div", "sr-only");
  announcer.setAttribute("aria-live", "polite");
  document.body.appendChild(announcer);

  function announce(text) {
    announcer.textContent = "";
    setTimeout(function () { announcer.textContent = text; }, 30);
  }

  // -- Forms ---------------------------------------------------------------

  // Secrets are left out of background checks: they are only ever sent when
  // the person deliberately submits the form.
  function draft(form) {
    var body = new URLSearchParams();
    new FormData(form).forEach(function (value, name) {
      var input = form.elements[name];
      var secret = input instanceof HTMLInputElement && input.hasAttribute("data-secret");
      if (typeof value === "string" && !(secret && value)) body.append(name, value);
    });
    return body;
  }

  function fieldValue(form, name) {
    return new FormData(form).get(name) || "";
  }

  function applyConditions(form) {
    all(form, "[data-when]").forEach(function (field) {
      var rule = field.getAttribute("data-when");
      var split = rule.indexOf("=");
      var value = fieldValue(form, rule.slice(0, split));
      field.hidden = rule.slice(split + 1).split("|").indexOf(value) === -1;
    });
  }

  function showError(form, name, message) {
    var slot = form.querySelector('[data-error-for="' + CSS.escape(name) + '"]');
    if (!slot) return;
    var field = slot.closest("[data-field]");
    slot.textContent = message || "";
    field.classList.toggle("invalid", Boolean(message));
    all(field, "input, select, textarea").forEach(function (input) {
      if (message) input.setAttribute("aria-invalid", "true");
      else input.removeAttribute("aria-invalid");
    });
  }

  function isSecretField(form, name) {
    var input = form.elements[name];
    return input instanceof HTMLInputElement && input.hasAttribute("data-secret");
  }

  // Replaces previews with the server's rendering of the current draft, so the
  // preview, the checks, and the review can't disagree.
  function initPreviews(form) {
    if (!form.querySelector("[data-preview]")) return;
    var latest = 0;

    var refresh = debounce(function () {
      var sequence = ++latest;
      var body = draft(form);
      body.set("_intent", "edit");
      fetch(form.action, { method: "POST", body: body, credentials: "same-origin" }).then(function (response) {
        if (!response.ok || response.redirected) throw new Error("preview failed");
        return response.text();
      }).then(function (text) {
        if (sequence !== latest) return;
        var page = new DOMParser().parseFromString(text, "text/html");
        all(form, "[data-preview]").forEach(function (preview) {
          var next = page.getElementById(preview.id);
          // Announce only real changes: previews are live regions.
          if (next && next.innerHTML !== preview.innerHTML) {
            preview.replaceChildren.apply(preview, Array.from(next.childNodes));
          }
        });
      }).catch(function () {
        // The review shows the same facts, so an old preview is harmless.
      });
    }, CHECK_DELAY);

    form.addEventListener("change", refresh);
  }

  function localCheckField(form, field) {
    if (field.hidden) return "";
    var name = field.getAttribute("data-field");
    var required = field.hasAttribute("data-required");
    var values = new FormData(form).getAll(name).map(function (v) { return typeof v === "string" ? v.trim() : ""; }).filter(Boolean);
    var first = values[0] || "";
    if (required && !values.length) {
      if (field.querySelector("select, input[type=radio]")) return "Choose an option.";
      if (field.querySelector("input[type=checkbox]")) return "Choose at least one.";
      return "Fill this in to continue.";
    }
    if (!first) return "";
    var rules = (field.getAttribute("data-rules") || "").split(",").filter(Boolean);
    for (var i = 0; i < rules.length; i += 1) {
      var rule = rules[i];
      if (rule === "slug") {
        if (first.length > 128 || first === "." || first === ".." || !/^[a-z0-9._-]+$/.test(first)) {
          return "Use lowercase letters, numbers, hyphens, underscores, or periods.";
        }
      } else if (rule === "email") {
        if (/\s/.test(first) || !/^[^@\s]+@[^@\s.]+\.[^@\s]+$/.test(first)) {
          return "Enter an email address (name@example.com).";
        }
      } else if (rule === "hostname") {
        if (first.indexOf("://") !== -1) return "Enter a hostname without https://.";
        var h = first.replace(/\.$/, "");
        if (h.length > 253 || h.indexOf(".") === -1 || !h.split(".").every(function (l) {
          return l.length > 0 && l.length <= 63 && !l.startsWith("-") && !l.endsWith("-") && /^[A-Za-z0-9-]+$/.test(l);
        })) {
          return "Enter a hostname (packages.example.com).";
        }
      } else if (rule === "https-url") {
        try {
          var parsed = new URL(first);
          if (parsed.protocol !== "https:" || !parsed.hostname) return "Enter an https:// URL.";
        } catch (_) {
          return "Enter an https:// URL.";
        }
      } else if (rule.startsWith("range:")) {
        var parts = rule.split(":");
        var lo = Number(parts[1]), hi = Number(parts[2]), num = Number(first);
        if (!Number.isInteger(num) || num < lo || num > hi) {
          return "Enter a whole number from " + lo + " to " + hi + ".";
        }
      } else if (rule.startsWith("max:")) {
        var lim = Number(rule.slice(4));
        if (Array.from(first).length > lim) {
          return "Max " + lim + " characters.";
        }
      }
    }
    return "";
  }

  function localErrors(form, names) {
    var errs = {};
    names.forEach(function (name) {
      var field = form.querySelector('[data-field="' + CSS.escape(name) + '"]');
      if (!field) return;
      var msg = localCheckField(form, field);
      if (msg) errs[name] = msg;
    });
    return errs;
  }

  function initForm(form) {
    var touched = new Set();
    var changed = false;
    var submitting = false;
    var latestCheck = 0;
    var steps = all(form, ".form-step");
    var guided = form.hasAttribute("data-steps") && steps.length > 1;
    var current = 0;

    all(form, "[data-field].invalid").forEach(function (field) {
      touched.add(field.getAttribute("data-field"));
    });

    function check() {
      var sequence = ++latestCheck;
      var body = draft(form);
      body.set("_intent", "check");
      return fetch(form.action, {
        method: "POST",
        body: body,
        credentials: "same-origin",
        headers: { Accept: "application/json" }
      }).then(function (response) {
        // An expired session redirects to the login page, which is not JSON.
        if (!response.ok || response.redirected) throw new Error("check failed");
        return response.json();
      }).then(function (errors) {
        // Only the newest answer describes what is on screen.
        return sequence === latestCheck ? errors : null;
      });
    }

    function present(errors, names) {
      names.forEach(function (name) {
        if (isSecretField(form, name) && fieldValue(form, name)) showError(form, name, "");
        else showError(form, name, errors[name]);
      });
    }

    var checkTouched = debounce(function () {
      var names = Array.from(touched);
      var local = localErrors(form, names);
      present(local, names);
      // Avoid a Worker/origin round-trip while basic syntax errors remain.
      if (Object.keys(local).length > 0) return;
      check().then(function (errors) {
        if (errors) present(errors, names);
      }).catch(function () {
        // Live checking is a convenience. Submitting checks again and reports
        // any real failure in full.
      });
    }, CHECK_DELAY);

    form.addEventListener("input", function (event) {
      changed = true;
      applyConditions(form);
      if (guided) updateActions();
      var field = event.target.closest("[data-field]");
      if (field && field.classList.contains("invalid")) checkTouched();
    });

    // Wait until someone leaves a field before calling it wrong.
    form.addEventListener("change", function (event) {
      var field = event.target.closest("[data-field]");
      if (field) touched.add(field.getAttribute("data-field"));
      applyConditions(form);
      if (guided) updateActions();
      checkTouched();
    });

    form.addEventListener("submit", function () { submitting = true; });
    window.addEventListener("pageshow", function () { submitting = false; });
    window.addEventListener("beforeunload", function (event) {
      if (changed && !submitting) event.preventDefault();
    });

    // Earlier answers can make every question of a step irrelevant. A step
    // without questions still counts, because it has something to read.
    function isRelevant(step) {
      return !step.querySelector("[data-field]") || namesIn(step).length > 0;
    }

    // Returns the closest relevant step in a direction, or -1.
    function neighbor(direction) {
      for (var index = current + direction; index >= 0 && index < steps.length; index += direction) {
        if (isRelevant(steps[index])) return index;
      }
      return -1;
    }

    function updateActions() {
      var last = neighbor(1) === -1;
      form.querySelector("[data-step-back]").hidden = neighbor(-1) === -1;
      form.querySelector("[data-step-next]").hidden = last;
      form.querySelector("[data-step-submit]").hidden = !last;
      all(form, "[data-step-marker]").forEach(function (marker, position) {
        marker.hidden = position < steps.length && !isRelevant(steps[position]);
      });
    }

    function show(index, focus) {
      current = index;
      steps.forEach(function (step, position) { step.hidden = position !== index; });
      all(form, "[data-step-marker]").forEach(function (marker, position) {
        marker.classList.toggle("done", position < index);
        if (position === index) marker.setAttribute("aria-current", "step");
        else marker.removeAttribute("aria-current");
      });
      updateActions();
      if (focus) {
        var heading = steps[index].querySelector("h2");
        if (heading) heading.focus();
        steps[index].scrollIntoView({ block: "nearest" });
      }
    }

    function namesIn(step) {
      return all(step, "[data-field]").filter(function (field) { return !field.hidden; })
        .map(function (field) { return field.getAttribute("data-field"); });
    }

    function advance() {
      var names = namesIn(steps[current]);
      names.forEach(function (name) { touched.add(name); });
      var local = localErrors(form, names);
      var localWrong = names.filter(function (name) { return Boolean(local[name]); });
      if (localWrong.length) {
        present(local, names);
        focusField(form, localWrong[0]);
        return;
      }
      check().then(function (errors) {
        if (!errors) return;
        present(errors, names);
        var wrong = names.filter(function (name) {
          return errors[name] && !(isSecretField(form, name) && fieldValue(form, name));
        });
        if (wrong.length) focusField(form, wrong[0]);
        else show(neighbor(1), true);
      }).catch(function () {
        // Without an answer, let the person continue; review checks it all.
        show(neighbor(1), true);
      });
    }

    applyConditions(form);
    if (guided) {
      form.classList.add("guided");
      form.querySelector("[data-step-back]").addEventListener("click", function () { show(neighbor(-1), true); });
      form.querySelector("[data-step-next]").addEventListener("click", advance);
      form.addEventListener("keydown", function (event) {
        // Enter continues instead of submitting a half-finished form.
        if (event.key === "Enter" && event.target instanceof HTMLInputElement &&
            !event.defaultPrevented && neighbor(1) !== -1) {
          event.preventDefault();
          advance();
        }
      });
      var firstWrong = steps.findIndex(function (step) { return step.querySelector(".invalid"); });
      show(Math.max(firstWrong, 0), false);

      // A summary link may point at a field on another step.
      document.addEventListener("click", function (event) {
        var link = event.target.closest('.notice a[href^="#f-"]');
        if (!link) return;
        event.preventDefault();
        focusField(form, link.getAttribute("href").slice(3));
      });
    }

    function focusField(root, name) {
      var field = root.querySelector('[data-field="' + CSS.escape(name) + '"]');
      if (!field) return;
      var step = field.closest(".form-step");
      if (guided && step) show(steps.indexOf(step), false);
      var input = field.querySelector("input, select, textarea");
      if (input) input.focus();
    }

    all(form, "[data-combobox]").forEach(function (input) { initCombobox(form, input); });
    initPreviews(form);
  }

  // -- Suggestion lists ----------------------------------------------------

  // Shared keyboard and ARIA behavior for comboboxes and the search dialog.
  function listbox(input, list, choose) {
    var active = -1;

    function options() { return all(list, '[role="option"]'); }

    function highlight(index) {
      var items = options();
      active = items.length ? (index + items.length) % items.length : -1;
      items.forEach(function (item, position) {
        item.setAttribute("aria-selected", String(position === active));
      });
      if (active >= 0) {
        input.setAttribute("aria-activedescendant", items[active].id);
        items[active].scrollIntoView({ block: "nearest" });
      } else {
        input.removeAttribute("aria-activedescendant");
      }
    }

    function close() {
      list.replaceChildren();
      list.hidden = true;
      active = -1;
      input.setAttribute("aria-expanded", "false");
      input.removeAttribute("aria-activedescendant");
    }

    function open(entries) {
      list.replaceChildren();
      entries.forEach(function (entry, position) {
        var item = element("li");
        item.id = list.id + "-" + position;
        item.setAttribute("role", "option");
        item.setAttribute("aria-selected", "false");
        item.appendChild(element("span", "", entry.label));
        if (entry.about) item.appendChild(element("small", "", entry.about));
        // Keep focus in the input so choosing does not count as leaving it.
        item.addEventListener("mousedown", function (event) { event.preventDefault(); });
        item.addEventListener("click", function () { choose(entry); });
        item.entry = entry;
        list.appendChild(item);
      });
      list.hidden = entries.length === 0;
      active = -1;
      input.setAttribute("aria-expanded", String(entries.length > 0));
    }

    input.addEventListener("keydown", function (event) {
      if (list.hidden) return;
      if (event.key === "ArrowDown") { event.preventDefault(); highlight(active + 1); }
      else if (event.key === "ArrowUp") { event.preventDefault(); highlight(active < 0 ? -1 : active - 1); }
      else if (event.key === "Enter" && active >= 0) { event.preventDefault(); choose(options()[active].entry); }
      else if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); close(); }
    });

    return { open: open, close: close, highlight: highlight };
  }

  function initCombobox(form, input) {
    var list = element("ul", "suggestions");
    list.id = input.id + "-list";
    list.setAttribute("role", "listbox");
    list.hidden = true;
    input.insertAdjacentElement("afterend", list);
    input.setAttribute("role", "combobox");
    input.setAttribute("aria-autocomplete", "list");
    input.setAttribute("aria-expanded", "false");
    input.setAttribute("aria-controls", list.id);

    var sequence = 0;
    var box = listbox(input, list, function (entry) {
      sequence += 1;
      input.value = entry.value;
      box.close();
      input.dispatchEvent(new Event("change", { bubbles: true }));
    });

    function load() {
      var request = ++sequence;
      var query = draft(form);
      query.delete("csrf");
      query.set("_suggest", input.name);
      query.set("_q", input.value);
      fetch(location.pathname + "?" + query, { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (response) { return response.ok && !response.redirected ? response.json() : []; })
        .then(function (entries) {
          if (request === sequence && document.activeElement === input) box.open(entries);
        })
        .catch(function () { box.close(); });
    }

    input.addEventListener("input", debounce(load, SUGGEST_DELAY));
    input.addEventListener("focus", load);
    input.addEventListener("blur", function () { sequence += 1; box.close(); });
  }

  // -- Search --------------------------------------------------------------

  function initPalette() {
    var dialog = document.getElementById("palette");
    if (!dialog || !dialog.showModal) return;
    var input = dialog.querySelector("[data-palette-input]");
    var hint = dialog.querySelector("[data-palette-hint]");
    var sequence = 0;

    // Pages in the current scope are already known, so they match instantly.
    var pages = all(document, ".hub-side nav a, .masthead-menu a[data-primary]").map(function (link) {
      return { label: link.textContent.trim(), about: "Go to page", href: link.href };
    });
    var box = listbox(input, dialog.querySelector("ul"), function (entry) { location.assign(entry.href); });

    function localMatches(query) {
      return pages.filter(function (page) { return page.label.toLowerCase().indexOf(query.toLowerCase()) !== -1; });
    }

    function activeSearchScope() {
      var scope = {};
      var params = new URLSearchParams(location.search);
      var release = (params.get("release") || "").trim();
      if (release && release !== "all") {
        scope.release = release;
        var nav = document.querySelector("[data-registry-slug]");
        var slug = nav ? (nav.getAttribute("data-registry-slug") || "").trim() : "";
        if (!slug) {
          var marker = location.pathname.indexOf("/-/");
          if (marker > 1) slug = location.pathname.slice(1, marker);
        }
        if (slug) scope.registry = slug;
      }
      return scope;
    }

    var paletteForm = dialog.querySelector("form");
    function syncPaletteFormScope(scope) {
      if (!paletteForm) return;
      ["release", "registry"].forEach(function (name) {
        var existing = paletteForm.querySelector('input[type="hidden"][name="' + name + '"]');
        if (scope[name]) {
          if (!existing) {
            existing = document.createElement("input");
            existing.type = "hidden";
            existing.name = name;
            paletteForm.appendChild(existing);
          }
          existing.value = scope[name];
        } else if (existing) {
          existing.remove();
        }
      });
    }

    function search() {
      var request = ++sequence;
      var query = input.value.trim();
      var local = localMatches(query).slice(0, 6);
      box.open(local);
      if (query.length < 2) return;
      var scope = activeSearchScope();
      syncPaletteFormScope(scope);
      var qs = new URLSearchParams({ q: query });
      if (scope.release) qs.set("release", scope.release);
      if (scope.registry) qs.set("registry", scope.registry);
      fetch("/-/search?" + qs, {
        credentials: "same-origin", headers: { Accept: "application/json" }
      }).then(function (response) {
        if (!response.ok) throw new Error("search failed");
        return response.json();
      }).then(function (results) {
        if (request !== sequence) return;
        box.open(local.concat(results));
        hint.textContent = local.length + results.length
          ? ""
          : "Nothing matches “" + query + "”.";
      }).catch(function () {
        if (request === sequence) hint.textContent = "Search failed. Press Enter to retry.";
      });
    }

    function open() {
      if (dialog.open) return;
      syncPaletteFormScope(activeSearchScope());
      dialog.showModal();
      input.select();
      search();
    }

    input.addEventListener("input", debounce(search, SUGGEST_DELAY));
    dialog.addEventListener("click", function (event) { if (event.target === dialog) dialog.close(); });
    all(document, "[data-palette-fallback]").forEach(function (link) { link.hidden = true; });
    all(document, "[data-palette-open]").forEach(function (button) {
      button.hidden = false;
      button.addEventListener("click", open);
    });
    document.addEventListener("keydown", function (event) {
      var typing = event.target instanceof Element && event.target.closest("input, textarea, select, [contenteditable]");
      var shortcut = (event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k";
      if (shortcut || (event.key === "/" && !typing && !event.metaKey && !event.ctrlKey && !event.altKey)) {
        event.preventDefault();
        open();
      }
    });
  }

  // -- Live regions --------------------------------------------------------

  // Refetches the page and swaps one element, so live status needs no second
  // rendering path. Polling backs off on failure and stops in the background.
  function initLive(region) {
    var BASE = 5000;
    var IDLE_LIMIT = 20000;
    var LIMIT = 60000;
    var delay = BASE;
    var id = region.id;

    function openDetails(root) {
      return all(root, "details[id][open]").map(function (item) { return item.id; });
    }

    function schedule() { setTimeout(refresh, delay); }

    function refresh() {
      var target = document.getElementById(id);
      if (!target) return;
      // Replacing content under someone's cursor or selection loses their place.
      var selection = document.getSelection();
      var busy = target.contains(document.activeElement) ||
        (selection && !selection.isCollapsed && target.contains(selection.anchorNode));
      if (document.hidden || busy) { schedule(); return; }

      fetch(location.href, { credentials: "same-origin" }).then(function (response) {
        if (!response.ok || response.redirected) throw new Error("refresh failed");
        return response.text();
      }).then(function (text) {
        var next = new DOMParser().parseFromString(text, "text/html").getElementById(id);
        if (!next) return;
        var changed = next.innerHTML !== target.innerHTML;
        var opened = openDetails(target);
        var finished = target.hasAttribute("data-live") && !next.hasAttribute("data-live");
        if (changed) {
          target.replaceWith(next);
          opened.forEach(function (key) {
            var item = document.getElementById(key);
            if (item) item.open = true;
          });
          enhance(next);
          delay = BASE;
        } else {
          delay = Math.min(Math.round(delay * 1.5), IDLE_LIMIT);
        }
        if (finished) announce("Finished updating.");
        else schedule();
      }).catch(function () {
        delay = Math.min(delay * 2, LIMIT);
        schedule();
      });
    }

    schedule();
  }

  // -- Small helpers -------------------------------------------------------

  function initFilter(widget) {
    var input = widget.querySelector("[data-filter-input]");
    if (!input) return;
    var status = widget.querySelector("[data-filter-status]");
    var rows = all(widget, "tbody tr, [data-filter-item]");
    input.addEventListener("input", function () {
      var words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
      var shown = 0;
      rows.forEach(function (row) {
        var text = row.textContent.toLowerCase();
        row.hidden = !words.every(function (word) { return text.indexOf(word) !== -1; });
        if (!row.hidden) shown += 1;
      });
      status.textContent = words.length ? shown + " of " + rows.length + " shown" : "";
    });
  }

  document.addEventListener("click", function (event) {
    var button = event.target instanceof Element && event.target.closest("[data-copy]");
    if (!button) return;
    navigator.clipboard.writeText(button.getAttribute("data-copy")).then(function () {
      var label = button.textContent;
      button.textContent = "Copied";
      announce("Copied to clipboard");
      setTimeout(function () { button.textContent = label; }, 1600);
    }).catch(function () {
      announce("Copying isn't allowed here. Select the text and copy it instead.");
    });
  });

  // A second click must not send the change twice. The clicked button's value
  // is captured by the browser before this runs, so disabling it is safe.
  document.addEventListener("submit", function (event) {
    if (event.defaultPrevented || !event.target.matches("[data-action-form], [data-swap-form]")) return;
    var button = event.submitter;
    setTimeout(function () {
      all(event.target, "button").forEach(function (item) { item.disabled = true; });
      if (button) button.classList.add("working");
    }, 0);
  });
  window.addEventListener("pageshow", function (event) {
    if (!event.persisted) return;
    all(document, "button.working").forEach(function (button) {
      button.classList.remove("working");
      all(button.form, "button").forEach(function (item) { item.disabled = false; });
    });
  });

  // A disabled confirm button until the name matches makes the gate obvious.
  function initTypedName(input) {
    var button = input.form.querySelector('button[value="apply"]');
    function update() { button.disabled = !input.validity.valid; }
    input.addEventListener("input", update);
    update();
  }

  function initExpiry(note) {
    var remaining = Number(note.getAttribute("data-expires"));
    setTimeout(function () {
      note.textContent = "This review has expired. Go back to editing and review it again.";
      note.classList.add("expired");
      announce(note.textContent);
    }, Math.min(remaining * 1000, 2147483647));
  }

  // Nothing to fill in, so show the review at once. Submitting before the page
  // has loaded replaces this history entry, which keeps Back working.
  function initAutoReview(region) {
    var form = region.querySelector("form");
    form.requestSubmit(form.querySelector('button[type="submit"]'));
  }

  function enhance(root) {
    all(root, "[data-filter]").forEach(initFilter);
  }

  function start() {
    // Mark the section of the main navigation that contains this page.
    all(document, "[data-primary]").forEach(function (link) {
      var path = link.getAttribute("href");
      if (path !== "/" && location.pathname.indexOf(path) === 0) link.setAttribute("aria-current", "true");
    });
    if (window.matchMedia("(max-width: 60rem)").matches) {
      all(document, "[data-side-nav]").forEach(function (nav) { nav.open = false; });
    }

    all(document, "[data-action-form]").forEach(initForm);
    all(document, "[data-live]").forEach(initLive);
    all(document, "#confirm-name").forEach(initTypedName);
    all(document, "[data-expires]").forEach(initExpiry);
    all(document, "[data-auto-review]").forEach(initAutoReview);
    enhance(document);
    initPalette();

    // Problems take precedence over the page heading.
    var focus = document.querySelector(".notice[data-focus]") || document.querySelector("[data-focus]");
    if (focus) focus.focus({ preventScroll: focus.tagName === "H1" });
  }

  start();
})();
