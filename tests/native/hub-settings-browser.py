"""Smoke-tests Hub settings workflows in a real, isolated Chrome process.

The driver speaks the Chrome DevTools Protocol over ``--remote-debugging-pipe``
using only the Python standard library. It creates a temporary browser profile,
signs in through the rendered password form, walks the settings hierarchy, and
writes screenshots plus a machine-readable report to ``--output-dir``.

This is an external native-test helper. It is deliberately not a Nix build or
runtime dependency of the Hub console.
"""


import argparse
import base64
import json
from pathlib import Path
import re
import time
import urllib.parse

from _chrome_devtools import ChromePipe, DevToolsError


class HubSettingsSmoke:
    """Exercises the rendered settings hierarchy and records its evidence."""

    def __init__(self, chrome, base_url, email, password, output_dir, timeout):
        self.chrome = chrome
        self.base_url = base_url.rstrip("/")
        self.email = email
        self.password = password
        self.output_dir = output_dir
        self.timeout = timeout
        self.checks = []
        self.skips = []
        self.visited = []
        self.screenshots = []
        self.screenshot_number = 0
        self.mobile_navigation_checked = False

    def check(self, condition, description):
        if not condition:
            raise AssertionError(description)
        self.checks.append(description)
        print(f"PASS {description}", flush=True)

    def skip(self, description):
        self.skips.append(description)
        print(f"SKIP {description}", flush=True)

    def wait_for(self, expression, description):
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                if self.chrome.evaluate(expression):
                    return
            except DevToolsError as error:
                if not any(fragment in str(error) for fragment in (
                    "Cannot find context",
                    "Execution context was destroyed",
                    "Inspected target navigated",
                )):
                    raise
            time.sleep(0.1)
        raise AssertionError(f"timed out waiting for {description}")

    def wait_for_request(self, path, previous_count, description):
        """Waits for one additional successful tracked request to finish."""
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            self.chrome.drain_events(0.05)
            matching = [
                request
                for request in self.chrome.request_timing_report()
                if request.get("path") == path and "durationMs" in request
            ]
            if len(matching) > previous_count:
                self.check(matching[-1].get("status") == 200, description)
                return
            time.sleep(0.05)
        raise AssertionError(f"timed out waiting for {description}")

    def wait_for_page_requests(self, destination):
        """Waits for ordinary page reads before leaving the current document."""
        # Finish the current page's reads before ordinary full navigation. The
        # explicit cancellation test uses a held response and an SPA link.
        deadline = time.monotonic() + self.timeout
        while True:
            self.chrome.drain_events(0.1)
            pending = [
                request for identifier, request in self.chrome.requests.items()
                if "finishedAtSeconds" not in request
                and identifier not in self.chrome.expected_cancellation_ids
            ]
            if not pending:
                break
            if time.monotonic() >= deadline:
                raise AssertionError(f"page requests did not finish before navigating to {destination}")

    def navigate(self, path):
        self.wait_for_page_requests(path)

        url = urllib.parse.urljoin(self.base_url + "/", path.lstrip("/"))
        self.chrome.call("Page.navigate", {"url": url})
        self.wait_for("document.readyState === 'complete'", f"{path} to load")
        self.wait_for(
            "document.querySelector('main#main-content.settings-body, form[action=\"/login/password\"]') !== null",
            f"{path} to render",
        )
        self.chrome.drain_events()
        self.visited.append(self.chrome.evaluate("location.href"))

    def login(self):
        next_path = urllib.parse.quote("/-/instance", safe="/")
        self.navigate(f"/login?next={next_path}")
        self.check(
            self.chrome.evaluate("document.querySelector('form[action=\"/login/password\"]') !== null"),
            "password login form rendered",
        )
        email = json.dumps(self.email)
        password = json.dumps(self.password)
        self.chrome.evaluate(f"""
            (() => {{
                const form = document.querySelector('form[action="/login/password"]');
                const assign = (input, value) => {{
                    const setter = Object.getOwnPropertyDescriptor(
                        HTMLInputElement.prototype, 'value').set;
                    setter.call(input, value);
                    input.dispatchEvent(new Event('input', {{bubbles: true}}));
                    input.dispatchEvent(new Event('change', {{bubbles: true}}));
                }};
                assign(form.elements.email, {email});
                assign(form.elements.password, {password});
                form.requestSubmit();
                return true;
            }})()
        """)
        self.wait_for(
            "location.pathname === '/-/instance' && document.querySelector('main.settings-body') !== null",
            "authenticated instance settings",
        )
        self.wait_for(
            "document.querySelector('.scope-header') !== null && document.querySelector('.workflow-stack') !== null",
            "instance settings application",
        )
        self.chrome.drain_events(0.2)
        self.check(self.chrome.evaluate("location.pathname") == "/-/instance", "browser login completed")

    def appearance(self):
        """Checks shared font loading and saved appearance across both shells."""
        self.chrome.evaluate("document.fonts.ready")
        typography = self.chrome.evaluate("""
            (() => ({
                body: getComputedStyle(document.body).fontFamily,
                identity: getComputedStyle(document.querySelector('.scope-identity strong')).fontFamily,
                loaded: Array.from(document.fonts).filter(font => font.status === 'loaded').map(font => font.family),
            }))()
        """)
        self.check("Geist Sans" in typography["body"], "interface text uses Geist Sans")
        self.check("Geist Mono" in typography["identity"], "machine identity uses Geist Mono")
        self.check(
            {"Geist Sans", "Geist Mono"}.issubset(typography["loaded"]),
            "both self-hosted font files loaded in the console",
        )

        self.chrome.call("Emulation.setEmulatedMedia", {
            "features": [{"name": "prefers-color-scheme", "value": "light"}],
        })
        self.check(
            self.chrome.evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(255, 255, 255)",
            "system light mode uses a white canvas",
        )
        self.chrome.evaluate("document.querySelector('[data-theme-toggle]').click()")
        self.chrome.call("Emulation.setEmulatedMedia", {
            "features": [{"name": "prefers-color-scheme", "value": "dark"}],
        })
        self.check(
            self.chrome.evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(255, 255, 255)",
            "explicit light preference overrides the OS",
        )

        self.chrome.evaluate("document.querySelector('[data-theme-toggle]').click()")
        self.check(
            self.chrome.evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(16, 17, 16)",
            "dark mode uses the Stone & ocean canvas",
        )
        self.screenshot_pair("instance-dark")

        self.chrome.call("Page.navigate", {"url": self.base_url + "/"})
        self.wait_for(
            "location.pathname === '/' && document.readyState === 'complete' && "
            "document.querySelector('[data-theme-toggle]') !== null",
            "browse appearance control",
        )
        self.check(
            self.chrome.evaluate("document.documentElement.dataset.theme") == "dark",
            "saved dark preference carries from the console to browse pages",
        )
        self.chrome.evaluate("document.querySelector('[data-theme-toggle]').click()")
        self.chrome.call("Emulation.setEmulatedMedia", {
            "features": [{"name": "prefers-color-scheme", "value": "light"}],
        })
        self.check(
            self.chrome.evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(255, 255, 255)",
            "returning to system appearance resumes following OS changes",
        )
        self.navigate("/-/instance")
        self.assert_settings_page("instance settings after appearance changes")
        self.check(
            self.chrome.evaluate("document.documentElement.dataset.themeMode") == "system",
            "system appearance remains selected on a fresh console mount",
        )

    def assert_settings_page(self, description):
        self.wait_for(
            "document.querySelector('.scope-header') !== null && "
            "document.querySelector('.workflow-stack, .panel, .editor-form') !== null",
            description,
        )
        self.wait_for(
            "document.querySelector('.loading-row') === null",
            f"{description} data",
        )
        self.chrome.drain_events(0.1)
        self.check(
            not self.chrome.evaluate("document.querySelector('.fatal-page, .inline-error') !== null"),
            f"{description} rendered without a fatal or inline error",
        )

    def links(self):
        return self.chrome.evaluate(
            "Array.from(document.querySelectorAll('a[href]'), a => a.href)"
        ) or []

    def screenshot_pair(self, label):
        self.screenshot_number += 1
        prefix = f"{self.screenshot_number:02d}-{label}"
        for suffix, width, height, scale in (
            ("desktop", 1440, 1000, 1),
            ("narrow", 390, 844, 1),
        ):
            self.chrome.call("Emulation.setDeviceMetricsOverride", {
                "width": width,
                "height": height,
                "deviceScaleFactor": scale,
                "mobile": suffix == "narrow",
            })
            if suffix == "narrow" and not self.mobile_navigation_checked:
                self.wait_for(
                    "!document.querySelector('.settings-nav-disclosure').open",
                    "narrow settings navigation to collapse",
                )
                self.check(True, "narrow settings navigation starts collapsed")
                self.check(
                    self.click_details(".settings-nav-disclosure", True),
                    "narrow settings navigation opens from its summary",
                )
                self.check(
                    self.click_details(".settings-nav-disclosure", False),
                    "narrow settings navigation closes from its summary",
                )
                self.mobile_navigation_checked = True
            if suffix == "narrow":
                self.check(
                    self.chrome.evaluate(
                        "Math.max(document.documentElement.scrollWidth, "
                        "document.body.scrollWidth) <= document.documentElement.clientWidth"
                    ),
                    f"{label} fits the narrow viewport without horizontal overflow",
                )
            time.sleep(0.1)
            capture = self.chrome.call("Page.captureScreenshot", {
                "format": "png",
                "fromSurface": True,
                "captureBeyondViewport": True,
            })
            destination = self.output_dir / f"{prefix}-{suffix}.png"
            destination.write_bytes(base64.b64decode(capture["data"]))
            self.screenshots.append(str(destination))
        self.chrome.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440,
            "height": 1000,
            "deviceScaleFactor": 1,
            "mobile": False,
        })
        self.wait_for(
            "document.querySelector('.settings-nav-disclosure').open",
            "desktop settings navigation to expand",
        )

    def click_details(self, selector, opened):
        """Clicks a details summary when needed and waits for native state."""
        selector_literal = json.dumps(selector)
        details = self.chrome.evaluate(f"document.querySelector({selector_literal}) !== null")
        if not details:
            return False
        current = self.chrome.evaluate(f"document.querySelector({selector_literal}).open")
        if current != opened:
            clicked = self.chrome.evaluate(f"""
                (() => {{
                    const summary = document.querySelector({selector_literal})
                        .querySelector(':scope > summary');
                    if (!summary) return false;
                    summary.click();
                    return true;
                }})()
            """)
            if not clicked:
                return False
            expected = str(opened).lower()
            self.wait_for(
                f"document.querySelector({selector_literal}).open === {expected}",
                f"{selector} state",
            )
        return self.chrome.evaluate(
            f"document.querySelector({selector_literal}).open === {str(opened).lower()}"
        )

    def toggle_details(self, selector, description):
        selector_literal = json.dumps(selector)
        exists = self.chrome.evaluate(f"document.querySelector({selector_literal}) !== null")
        if not exists:
            self.skip(f"{description}: no matching control in this fixture")
            return False
        self.check(
            self.click_details(selector, True),
            f"{description} opens",
        )
        self.check(
            self.click_details(selector, False),
            f"{description} closes",
        )
        return True

    def set_labeled_value(self, label, value, scope=".workflow-editor"):
        """Updates the form control whose visible label has the given text."""
        label_literal = json.dumps(label)
        value_literal = json.dumps(value)
        labels_literal = json.dumps(scope + " label")
        return self.chrome.evaluate(f"""
            (() => {{
                const label = Array.from(document.querySelectorAll({labels_literal}))
                    .find(item => {{
                        const caption = Array.from(item.children)
                            .find(child => child.tagName === 'SPAN');
                        return caption && caption.textContent.trim() === {label_literal};
                    }});
                if (!label) return false;
                const control = label.querySelector('input, select, textarea');
                if (!control) return false;
                const prototype = control instanceof HTMLSelectElement
                    ? HTMLSelectElement.prototype
                    : control instanceof HTMLTextAreaElement
                        ? HTMLTextAreaElement.prototype
                        : HTMLInputElement.prototype;
                Object.getOwnPropertyDescriptor(prototype, 'value').set.call(
                    control, {value_literal});
                control.dispatchEvent(new Event('input', {{bubbles: true}}));
                control.dispatchEvent(new Event('change', {{bubbles: true}}));
                return control.value === {value_literal};
            }})()
        """)

    def named_details(self, summary, marker):
        """Locates a disclosure by its visible summary without changing open state."""
        found = self.chrome.evaluate(f"""
            (() => {{
                const details = Array.from(document.querySelectorAll('main.settings-body details'))
                    .find(item => item.querySelector(':scope > summary')?.textContent.trim()
                        === {json.dumps(summary)});
                if (!details) return false;
                details.dataset.smokeDisclosure = {json.dumps(marker)};
                return true;
            }})()
        """)
        self.check(found, f"{summary} disclosure is available")
        return f'details[data-smoke-disclosure="{marker}"]'

    def review_cache_retention(self, registry_path):
        """Checks default disclosure state and real registry choices for retention."""
        selector = self.named_details("Add a retention subscription", "retention-create")
        self.check(
            not self.chrome.evaluate(f"document.querySelector({json.dumps(selector)}).open"),
            "retention subscription creation starts closed",
        )
        manual = self.named_details("Manual roots and leases", "retention-manual")
        self.check(
            not self.chrome.evaluate(f"document.querySelector({json.dumps(manual)}).open"),
            "manual retention tools start closed",
        )
        self.check(self.click_details(selector, True), "retention subscription editor opens")
        self.wait_for(
            f"document.querySelector({json.dumps(selector + ' select')}) !== null",
            "retention registry picker",
        )
        registry_slug = registry_path.removeprefix("/").removesuffix("/-/settings")
        value = self.chrome.evaluate(f"""
            Array.from(document.querySelectorAll({json.dumps(selector + ' select option')}))
                .find(option => option.textContent.trim() === {json.dumps(registry_slug)})?.value
        """)
        self.check(bool(value), "retention picker offers the actual fixture registry")
        self.check(
            self.set_labeled_value("Registry", value, selector),
            "retention picker selects the registry's stable identity",
        )
        self.check(
            not self.chrome.evaluate(f"""
                Array.from(document.querySelectorAll({json.dumps(selector + ' label')}))
                    .some(label => label.textContent.includes('Expected version'))
            """),
            "retention creation does not ask users to supply a resource version",
        )
        self.screenshot_pair("cache-retention-editor")
        self.check(self.click_details(selector, False), "retention subscription editor closes")

    def review_cache_gc_policy(self):
        """Reviews a real GC policy change and invalidates it without applying it."""
        selector = self.named_details("Edit garbage-collection policy", "gc-policy")
        self.check(
            not self.chrome.evaluate(f"document.querySelector({json.dumps(selector)}).open"),
            "GC policy editor starts closed",
        )
        self.check(
            not self.chrome.evaluate("document.body.textContent.includes('Inspected candidate plan')"),
            "first-sweep acknowledgement is absent before selecting a candidate",
        )
        self.check(self.click_details(selector, True), "GC policy editor opens")
        self.check(
            self.set_labeled_value("Unreferenced grace (seconds)", "604801", selector),
            "GC policy accepts a changed grace period",
        )
        submitted = self.chrome.evaluate(f"""
            (() => {{
                const button = document.querySelector({json.dumps(selector + ' button[type="submit"]')});
                if (!button || button.disabled) return false;
                button.click();
                return true;
            }})()
        """)
        self.check(submitted, "GC policy review submits through the rendered form")
        self.wait_for(
            f"document.querySelector({json.dumps(selector + ' .review-card, ' + selector + ' .inline-error')}) !== null",
            "GC policy review response",
        )
        self.check(
            self.chrome.evaluate(f"document.querySelector({json.dumps(selector + ' .inline-error')}) === null"),
            "GC policy planning succeeds against the native Hub",
        )
        self.check(
            self.chrome.evaluate(f"document.querySelector({json.dumps(selector + ' .review-card')}) !== null"),
            "GC policy exposes immutable review effects",
        )
        self.screenshot_pair("cache-gc-policy-review")
        self.check(
            self.set_labeled_value("Unreferenced grace (seconds)", "604802", selector),
            "GC policy draft remains editable after review",
        )
        self.wait_for(
            f"document.querySelector({json.dumps(selector + ' .review-card')}) === null",
            "stale GC policy review to clear after editing",
        )
        self.check(True, "editing GC policy invalidates its stale review")
        self.check(self.click_details(selector, False), "GC policy editor closes")

    def review_delivery_destination(self):
        """Plans a fixture CDN destination and verifies stale-review invalidation."""
        probe = json.dumps({
            "provider": "native_file",
            "signerSecretRef": "fixture-probe-key",
            "publicKey": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        }, separators=(",", ":"))
        values = (
            ("Endpoint", "new"),
            ("Public hostname", "cdn.browser.example.test"),
            ("Provider listener", "listener:local-e2e"),
            ("TLS provider", "external"),
            ("TLS certificate", "secret:fixture"),
            ("Provider probe", probe),
            ("CDN URL prefix", "/cdn"),
        )
        for label, value in values:
            self.check(
                self.set_labeled_value(label, value),
                f"guided delivery accepts {label.lower()}",
            )
        submitted = self.chrome.evaluate("""
            (() => {
                const button = Array.from(
                    document.querySelectorAll('.workflow-editor button'))
                    .find(item => item.textContent.trim() === 'Review destination');
                if (!button || button.disabled) return false;
                button.click();
                return true;
            })()
        """)
        self.check(submitted, "guided delivery prerequisites enable review")
        self.wait_for(
            "document.querySelector('.workflow-editor .review-card, "
            ".workflow-editor .inline-error') !== null",
            "delivery destination review",
        )
        self.check(
            self.chrome.evaluate("document.querySelector('.workflow-editor .inline-error') === null"),
            "delivery destination planning succeeds",
        )
        self.check(
            self.chrome.evaluate("document.querySelector('.workflow-editor .review-card') !== null"),
            "delivery destination renders immutable review effects",
        )
        self.screenshot_pair("registry-delivery-review")

        self.check(
            self.set_labeled_value("CDN URL prefix", "/edge"),
            "guided delivery draft remains editable after review",
        )
        self.wait_for(
            "document.querySelector('.workflow-editor .review-card') === null",
            "stale delivery review to clear after editing",
        )
        self.check(True, "editing the delivery draft invalidates its stale review")

    def exercise_saved_delivery_workflow(self):
        """Checks and resumes a persisted blocked workflow when one is present."""
        selector = ".delivery-workflows .workflow-card"
        if not self.chrome.evaluate(f"document.querySelector({json.dumps(selector)}) !== null"):
            self.skip("saved delivery progress: fixture contains no persisted workflow")
            return
        workflow_id = self.chrome.evaluate(
            "document.querySelector('.workflow-card-heading code').textContent.trim()"
        )
        self.check(bool(workflow_id), "saved delivery workflow exposes its stable identity")
        self.check(
            self.chrome.evaluate(
                "document.querySelector('.workflow-card .status-badge').textContent.trim() "
                "=== 'blocked'"
            ),
            "saved unconfigured delivery workflow remains blocked",
        )
        self.check(
            self.chrome.evaluate(
                "document.querySelectorAll('.workflow-card .workflow-steps li').length > 0 && "
                "document.querySelectorAll('.workflow-card .workflow-blockers li').length > 0"
            ),
            "saved delivery workflow renders steps and explicit blockers",
        )
        self.toggle_details(
            ".workflow-card details.advanced-controls",
            "saved workflow resource inspection",
        )
        self.screenshot_pair("registry-delivery-progress")

        resume_path = "/aos.hub.v1.DeliveryService/ResumeDeliveryDestination"
        for attempt in (1, 2):
            resume_count = sum(
                request.get("path") == resume_path and "durationMs" in request
                for request in self.chrome.request_timing_report()
            )
            resumed = self.chrome.evaluate("""
                (() => {
                    const button = Array.from(document.querySelectorAll('.workflow-card button'))
                        .find(item => item.textContent.trim() === 'Check and continue');
                    if (!button || button.disabled) return false;
                    window.__aosSmokeOldWorkflowCard = button.closest('.workflow-card');
                    button.click();
                    return true;
                })()
            """)
            self.check(resumed, f"saved delivery workflow exposes resume action {attempt}")
            self.wait_for_request(
                resume_path,
                resume_count,
                f"delivery workflow resume request {attempt} succeeds",
            )
            self.wait_for(
                "window.__aosSmokeOldWorkflowCard !== null && "
                "!window.__aosSmokeOldWorkflowCard.isConnected && "
                "document.querySelector('.loading-row') === null && "
                "Array.from(document.querySelectorAll('.workflow-card button')).some("
                "button => button.textContent.trim() === 'Check and continue' && !button.disabled)",
                f"delivery workflow SPA refresh {attempt}",
            )
            self.assert_settings_page(f"resumed delivery workflow {attempt}")
            current_id = self.chrome.evaluate(
                "document.querySelector('.workflow-card-heading code').textContent.trim()"
            )
            self.check(
                current_id == workflow_id,
                f"resume {attempt} preserves delivery workflow identity",
            )
        self.check(
            self.chrome.evaluate(
                "document.querySelectorAll('.workflow-card .workflow-blockers li').length > 0"
            ),
            "resumed workflow keeps unmet provider prerequisites explicit",
        )

    def branding(self):
        """Reviews, applies, and restores every branding field in the local fixture."""
        self.navigate("/-/instance/branding")
        self.wait_for("document.querySelector('.editor-form textarea') !== null", "branding editor")
        read_fields = """
            Object.fromEntries(Array.from(document.querySelectorAll('.editor-form label')).map(label => [
                label.querySelector('span').firstChild.textContent.trim(),
                label.querySelector('input, textarea').value
            ]))
        """
        original = self.chrome.evaluate(read_fields)
        trial = {
            "Site title": "Branding test <Hub>",
            "Tagline": "Packages & images",
            "Announcement": "Maintenance <notice>",
            "Terms URL": "https://example.test/terms",
            "Privacy URL": "https://example.test/privacy",
            "Support URL": "https://example.test/support",
        }

        def review(values):
            self.navigate("/-/instance/branding")
            self.wait_for("document.querySelector('.editor-form textarea') !== null", "branding editor")
            self.chrome.evaluate(f"""
                (() => {{
                    const values = {json.dumps(values)};
                    for (const label of document.querySelectorAll('.editor-form label')) {{
                        const name = label.querySelector('span').firstChild.textContent.trim();
                        const input = label.querySelector('input, textarea');
                        input.value = values[name];
                        input.dispatchEvent(new Event('input', {{bubbles: true}}));
                    }}
                }})()
            """)
            # Submit in the next browser task, after draft invalidation has run.
            self.chrome.evaluate("document.querySelector('.editor-form').requestSubmit()")
            self.wait_for("document.querySelector('.review-card') !== null", "branding review")
            return self.chrome.evaluate("Array.from(document.querySelectorAll('.review-card li')).map(item => item.textContent)")

        def apply(values):
            self.chrome.evaluate("document.querySelector('.review-actions .button').click()")
            brand = values["Site title"] or "AOS Hub"
            self.wait_for(
                "document.querySelector('.review-card') === null && "
                "document.querySelector('.editor-form textarea') !== null && "
                f"document.querySelector('.brand')?.textContent === {json.dumps(brand)}",
                "saved branding and refreshed shell",
            )
            self.check(self.chrome.evaluate(read_fields) == values, "all branding fields persist after apply")
            self.check(self.chrome.evaluate("document.title") == f"Branding — {brand}", "saved branding controls the tab title")

        try:
            effects = review(trial)
            self.check(len(effects) == len(trial), "branding review lists all six changed fields")
            for name, value in trial.items():
                self.check(any(item.startswith(name + ": ") and " → " in item and value in item for item in effects), f"branding diff shows the new {name}")
            self.check(
                self.chrome.evaluate("document.querySelector('.brand').textContent") == (original["Site title"] or "AOS Hub"),
                "review leaves the live branding unchanged",
            )
            self.screenshot_pair("branding-review")
            apply(trial)
            self.check(self.chrome.evaluate("document.querySelector('.tagline').textContent") == trial["Tagline"], "saved tagline is visible")
            self.check(self.chrome.evaluate("document.querySelector('.announce').textContent") == trial["Announcement"], "saved announcement is rendered as text")
            for field in ["Terms URL", "Privacy URL", "Support URL"]:
                self.check(self.chrome.evaluate(f"document.querySelector('footer a[href=\"{trial[field]}\"]') !== null"), f"saved {field} appears in the footer")
            self.screenshot_pair("branding-applied")

            origin = self.chrome.evaluate("performance.timeOrigin")
            self.chrome.evaluate("document.querySelector('.settings-nav a[href=\"/-/instance/resource-defaults\"]').click()")
            self.wait_for("location.pathname === '/-/instance/resource-defaults' && document.title.startsWith('Resource defaults — ')", "branded SPA navigation")
            self.check(self.chrome.evaluate("document.title") == f"Resource defaults — {trial['Site title']}", "SPA navigation preserves the configured title")
            self.chrome.evaluate("history.back()")
            self.wait_for("location.pathname === '/-/instance/branding' && document.title.startsWith('Branding — ')", "branded back navigation")
            self.check(self.chrome.evaluate("performance.timeOrigin") == origin, "branding titles update without reloading SPA navigation")
            self.check(self.chrome.evaluate("document.title") == f"Branding — {trial['Site title']}", "back navigation restores the branded page title")

            self.wait_for_page_requests("/")
            self.chrome.call("Page.navigate", {"url": self.base_url + "/"})
            self.wait_for("location.pathname === '/' && document.readyState === 'complete' && document.querySelector('.brand') !== null", "public browse page")
            self.check(self.chrome.evaluate("document.title").endswith(" — " + trial["Site title"]), "public browse uses the configured tab title")
            self.check(self.chrome.evaluate("document.querySelector('.brand').textContent") == trial["Site title"], "public browse uses the saved site title")
            self.check(self.chrome.evaluate("document.querySelector('.announce').textContent") == trial["Announcement"], "public browse uses the saved announcement")
        finally:
            review(original)
            apply(original)

        effects = review(original)
        self.check(effects == ["No instance settings changes"], "unchanged branding review omits artificial effects")
        self.chrome.evaluate("document.querySelector('.review-actions .secondary-button').click()")

    def review_identity_and_invalidate(self):
        self.navigate("/-/instance/identity-and-signup")
        self.assert_settings_page("instance identity settings")
        clicked = self.chrome.evaluate("""
            (() => {
                const button = Array.from(document.querySelectorAll('button'))
                    .find(item => item.textContent.trim() === 'Review identity settings');
                if (!button || button.disabled) return false;
                button.click();
                return true;
            })()
        """)
        if not clicked:
            self.skip("identity draft invalidation: review action is unavailable")
            return
        self.wait_for(
            "document.querySelector('.review-card, .inline-error') !== null",
            "identity review response",
        )
        if self.chrome.evaluate("document.querySelector('.review-card') === null"):
            self.skip("identity draft invalidation: fixture rejected planning")
            return
        self.check(True, "identity settings produce a reviewed plan")
        changed = self.chrome.evaluate("""
            (() => {
                const input = document.querySelector('.editor-form input[type="number"]');
                if (!input) return false;
                input.value = String(Number(input.value || '0') + 1);
                input.dispatchEvent(new Event('input', {bubbles: true}));
                return true;
            })()
        """)
        self.check(changed, "identity draft has an editable value")
        self.wait_for(
            "document.querySelector('.review-card') === null",
            "stale identity review to clear after editing",
        )
        self.check(True, "editing the identity draft invalidates its stale review")

    def exercise_inflight_plan_navigation(self):
        """Navigates away while a settings plan response remains in flight."""
        self.navigate("/-/instance/identity-and-signup")
        self.assert_settings_page("instance identity cancellation fixture")
        plan_path = "/aos.hub.v1.InstanceService/PlanSetInstanceSettings"
        errors_before = len(self.chrome.javascript_errors)
        held_response = None
        self.chrome.hold_response(plan_path)
        try:
            clicked = self.chrome.evaluate("""
                (() => {
                    const button = Array.from(document.querySelectorAll('button'))
                        .find(item => item.textContent.trim() === 'Review identity settings');
                    if (!button || button.disabled) return false;
                    button.click();
                    return true;
                })()
            """)
            self.check(clicked, "identity plan starts before SPA navigation")
            held_response = self.chrome.wait_for_held_response(plan_path)
            self.check(
                held_response.get("status") == 200,
                "identity plan response is held after backend completion",
            )
            self.chrome.expect_response_cancellation(held_response)
            navigated = self.chrome.evaluate("""
                (() => {
                    const link = document.querySelector(
                        '.scope-header a[href="/-/instance"]'
                    );
                    if (!link) return false;
                    link.click();
                    return true;
                })()
            """)
            self.check(navigated, "scope overview link works while plan response is held")
            self.wait_for(
                "location.pathname === '/-/instance' && "
                "document.querySelector('.workflow-stack') !== null && "
                "document.querySelector('.loading-row') === null",
                "instance overview after in-flight plan navigation",
            )
            self.chrome.release_response(held_response)
            held_response = None
        finally:
            if held_response is not None:
                self.chrome.release_response(held_response)
            self.chrome.stop_holding_responses()
        self.chrome.drain_events(0.25)
        self.check(
            len(self.chrome.javascript_errors) == errors_before,
            "completed plan does not update its disposed workflow",
        )
        self.assert_settings_page("instance overview after canceled plan continuation")

    def discover_path(self, pattern):
        compiled = re.compile(pattern)
        for link in self.links():
            parsed = urllib.parse.urlparse(link)
            if parsed.netloc == urllib.parse.urlparse(self.base_url).netloc and compiled.fullmatch(parsed.path):
                return parsed.path
        return None

    def exercise(self):
        self.login()
        self.check(
            self.chrome.evaluate("document.querySelector('.scope-header') !== null"),
            "persistent instance scope header rendered",
        )
        self.screenshot_pair("instance-overview")
        self.appearance()
        self.branding()
        self.exercise_inflight_plan_navigation()
        self.review_identity_and_invalidate()

        self.navigate("/-/orgs")
        self.assert_settings_page("organization inventory")
        organization_path = self.discover_path(r"/-/org/[^/]+")
        self.check(organization_path is not None, "organization fixture is discoverable")
        self.navigate(organization_path)
        self.assert_settings_page("organization overview")
        self.check(
            self.chrome.evaluate(
                "Array.from(document.querySelectorAll('a'))"
                ".some(link => link.textContent.includes('New Registry & Frontend Wizard'))"
            ),
            "organization overview exposes New Registry & Frontend Wizard CTA",
        )
        self.toggle_details("details.editor-panel", "organization advanced profile")
        self.screenshot_pair("organization-overview")

        setup_path = organization_path + "/setup"
        self.navigate(setup_path)
        self.assert_settings_page("organization setup wizard")
        self.check(
            self.chrome.evaluate("document.querySelectorAll('.wizard-stepper .wizard-step').length === 4"),
            "setup wizard renders all 4 guided steps",
        )
        self.screenshot_pair("organization-setup-wizard")

        registries_path = organization_path + "/registries"
        self.navigate(registries_path)
        self.assert_settings_page("organization registry inventory")
        registry_path = self.discover_path(r"/[^/]+/[^/]+/-/settings")
        self.check(registry_path is not None, "registry fixture is discoverable")
        self.navigate(registry_path)
        self.assert_settings_page("registry overview")
        self.check(
            self.chrome.evaluate(
                "document.body.textContent.includes("
                "\"Publish and index the first release to edit the registry's committed metadata.\")"
            ),
            "empty registry explains its first-publication prerequisite",
        )
        self.check(
            not any(
                request.get("path") == "/aos.hub.v1.RegistryService/GetRegistryMetadata"
                for request in self.chrome.request_timing_report()
            ),
            "empty registry avoids requesting unavailable committed metadata",
        )
        self.check(
            self.chrome.evaluate(
                "Array.from(document.querySelectorAll('.overview-actions a'))"
                ".some(link => link.textContent.trim() === 'View containers')"
            ),
            "registry overview exposes the containers workspace",
        )
        self.toggle_details("details.advanced-controls", "registry advanced settings")

        containers_path = registry_path + "/containers"
        clicked = self.chrome.evaluate(f"""
            (() => {{
                const link = Array.from(document.querySelectorAll('.overview-actions a'))
                    .find(item => new URL(item.href).pathname === {json.dumps(containers_path)});
                if (!link) return false;
                link.click();
                return true;
            }})()
        """)
        self.check(clicked, "registry containers overview action is interactive")
        self.wait_for(
            f"location.pathname === {json.dumps(containers_path)}",
            "registry containers SPA navigation",
        )
        self.visited.append(self.chrome.evaluate("location.href"))
        self.assert_settings_page("registry containers settings")
        self.check(
            self.chrome.evaluate("document.body.textContent.includes('Containers')"),
            "registry containers workspace renders",
        )
        self.chrome.evaluate("history.back()")
        self.wait_for(
            f"location.pathname === {json.dumps(registry_path)}",
            "registry overview browser history navigation",
        )
        self.assert_settings_page("registry overview after browser Back")
        self.check(True, "browser Back preserves SPA settings navigation")

        delivery_path = registry_path + "/delivery"
        self.navigate(delivery_path)
        self.assert_settings_page("registry delivery settings")
        self.wait_for(
            "document.querySelector('.delivery-workflows, details.guided-workflow') !== null",
            "guided delivery workflow",
        )
        self.check(
            self.chrome.evaluate("document.body.textContent.includes('Delivery destinations')"),
            "delivery destination workflow rendered",
        )
        self.exercise_saved_delivery_workflow()
        guided_selector = "details.guided-workflow"
        if self.chrome.evaluate(f"document.querySelector({json.dumps(guided_selector)}) !== null"):
            self.check(
                self.click_details(guided_selector, True),
                "guided delivery workflow opens",
            )
            self.wait_for(
                "document.querySelector('details.guided-workflow .workflow-editor, "
                "details.guided-workflow .inline-error, details.guided-workflow form') !== null",
                "guided delivery editor",
            )
            self.check(True, "guided delivery workflow mounts its editor on demand")
            self.review_delivery_destination()
            self.screenshot_pair("registry-delivery")
            self.check(
                self.click_details(guided_selector, False),
                "guided delivery workflow closes",
            )
        else:
            self.skip("guided delivery editor: current permissions do not expose creation")
            self.screenshot_pair("registry-delivery")

        caches_path = organization_path + "/caches"
        self.navigate(caches_path)
        self.assert_settings_page("organization cache inventory")
        cache_path = self.discover_path(re.escape(caches_path) + r"/(?!new$)[^/]+")
        if cache_path is None:
            self.skip("cache resource pages: native fixture contains no binary cache")
            self.screenshot_pair("cache-inventory")
        else:
            self.navigate(cache_path)
            self.assert_settings_page("cache overview")
            self.toggle_details("details.advanced-controls", "cache advanced settings")
            self.screenshot_pair("cache-overview")
            self.navigate(cache_path + "/integrations")
            self.assert_settings_page("cache integration settings")
            self.check(
                self.chrome.evaluate("document.body.textContent.includes('Connect this cache')"),
                "guided cache integration outcomes rendered",
            )
            self.navigate(cache_path + "/retention")
            self.assert_settings_page("cache retention settings")
            self.review_cache_retention(registry_path)
            self.navigate(cache_path + "/garbage-collection")
            self.assert_settings_page("cache garbage-collection settings")
            self.review_cache_gc_policy()

        self.chrome.drain_events(0.25)

    def report(self, failure=None):
        failure_page = None
        if failure is not None:
            try:
                # Capture headings and structural state, excluding form values,
                # cookies, session metadata, and response bodies.
                failure_page = self.chrome.evaluate("""
                    (() => ({
                        path: location.pathname,
                        title: document.title,
                        readyState: document.readyState,
                        headings: Array.from(document.querySelectorAll('h1, h2'))
                            .slice(0, 20).map(element => element.textContent.slice(0, 200)),
                        messages: Array.from(document.querySelectorAll('.workflow-message p'))
                            .slice(0, 10).map(element => element.textContent.slice(0, 500)),
                        mainClass: document.querySelector('main')?.className ?? null,
                        scopeHeaders: document.querySelectorAll('.scope-header').length,
                        workflowStacks: document.querySelectorAll('.workflow-stack').length,
                    }))()
                """)
            except Exception as error:
                failure_page = {"diagnosticFailure": str(error)[:300]}

        return {
            "baseUrl": self.base_url,
            "checks": self.checks,
            "skips": self.skips,
            "visited": self.visited,
            "screenshots": self.screenshots,
            "javascriptErrors": self.chrome.javascript_errors,
            "consoleErrors": self.chrome.console_errors,
            "networkFailures": self.chrome.network_failures,
            "expectedNetworkCancellations": self.chrome.expected_cancellations,
            "requestTimings": self.chrome.request_timing_report(),
            "requestTimingSummary": self.chrome.request_timing_summary(),
            "failurePage": failure_page,
            "failure": str(failure) if failure is not None else None,
        }


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", required=True, help="Path to Chrome or Chromium")
    parser.add_argument("--url", required=True, help="Root URL of the native Hub fixture")
    parser.add_argument("--email", required=True, help="Fixture user email")
    parser.add_argument("--password-file", required=True, help="Mode-0600 fixture password file")
    parser.add_argument("--output-dir", required=True, help="Directory for screenshots and report.json")
    parser.add_argument("--timeout", type=float, default=30, help="Per-operation timeout in seconds")
    return parser.parse_args()


def main():
    args = parse_args()
    parsed_url = urllib.parse.urlparse(args.url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
        raise SystemExit("--url must be an absolute HTTP or HTTPS URL")
    if args.timeout <= 0:
        raise SystemExit("--timeout must be positive")
    browser = Path(args.browser)
    if not browser.is_file():
        raise SystemExit(f"browser does not exist: {browser}")
    password_file = Path(args.password_file)
    password = password_file.read_text().rstrip("\r\n")
    if not password:
        raise SystemExit("password file is empty")

    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    chrome = ChromePipe(browser, output_dir, args.timeout)
    smoke = HubSettingsSmoke(chrome, args.url, args.email, password, output_dir, args.timeout)
    failure = None
    try:
        chrome.start()
        smoke.exercise()
        if chrome.javascript_errors:
            raise AssertionError(f"captured {len(chrome.javascript_errors)} JavaScript exception(s)")
        if chrome.console_errors:
            raise AssertionError(f"captured {len(chrome.console_errors)} browser console error(s)")
        if chrome.network_failures:
            raise AssertionError(f"captured {len(chrome.network_failures)} failed console request(s)")
    except BaseException as error:
        failure = error
    finally:
        chrome.drain_events()
        report = smoke.report(failure)
        (output_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        chrome.close()

    if failure is not None:
        print(f"FAIL {failure}; inspect {output_dir / 'report.json'}", flush=True)
        return 1
    print(f"PASS {len(smoke.checks)} browser checks; evidence in {output_dir}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
