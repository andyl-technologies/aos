"""Shared Chrome DevTools Protocol pipe transport for Hub native browser tests.

Speaks the Chrome DevTools Protocol over ``--remote-debugging-pipe`` using only
the Python standard library. Owns an isolated temporary browser profile, records
console/JavaScript/network telemetry, and supports Fetch response interception.

This is an external native-test helper. It is deliberately not a Nix build or
runtime dependency of the Hub console.
"""

import fcntl
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse


class DevToolsError(RuntimeError):
    """Reports a failed Chrome DevTools Protocol command."""


class ChromePipe:
    """Owns an isolated Chrome process and a synchronous CDP pipe session."""

    def __init__(self, browser, output_dir, timeout):
        self.browser = str(Path(browser).resolve())
        self.output_dir = output_dir
        self.timeout = timeout
        self.profile = tempfile.mkdtemp(prefix="aos-hub-browser-")
        Path(self.profile).chmod(0o700)
        self.process = None
        self.stderr = None
        self.command = None
        self.events = queue.Queue()
        self.next_id = 1
        self.session_id = None
        self.requests = {}
        self.request_order = []
        self.javascript_errors = []
        self.console_errors = []
        self.network_failures = []
        self.paused_responses = []
        self.expected_cancellation_ids = set()
        self.expected_cancellations = []

    def start(self):
        """Starts Chrome and attaches to its initial page target."""
        saved_descriptors = {}
        for descriptor in (3, 4):
            try:
                saved_descriptors[descriptor] = fcntl.fcntl(descriptor, fcntl.F_DUPFD, 20)
            except OSError:
                saved_descriptors[descriptor] = None

        command_read, command_write = os.pipe()
        event_read, event_write = os.pipe()
        parent_command = fcntl.fcntl(command_write, fcntl.F_DUPFD, 20)
        parent_events = fcntl.fcntl(event_read, fcntl.F_DUPFD, 20)
        child_command = fcntl.fcntl(command_read, fcntl.F_DUPFD, 20)
        child_event = fcntl.fcntl(event_write, fcntl.F_DUPFD, 20)
        for descriptor in (command_read, command_write, event_read, event_write):
            os.close(descriptor)

        # Chromium reserves descriptors 3 and 4 for the command and event
        # halves of its POSIX remote-debugging pipe. Map them before Popen so
        # close_fds preserves the final descriptors rather than intermediates
        # created by a pre-exec callback.
        os.dup2(child_command, 3)
        os.dup2(child_event, 4)

        self.stderr = (self.output_dir / "chrome.stderr.log").open("wb")
        arguments = [
            self.browser,
            "--headless=new",
            "--remote-debugging-pipe",
            f"--user-data-dir={self.profile}",
            "--no-first-run",
            "--no-default-browser-check",
            "--no-sandbox",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-default-apps",
            "--disable-extensions",
            "--disable-sync",
            "--metrics-recording-only",
            "--window-size=1440,1000",
            "about:blank",
        ]
        try:
            self.process = subprocess.Popen(
                arguments,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=self.stderr,
                close_fds=True,
                pass_fds=(3, 4),
            )
        finally:
            os.close(3)
            os.close(4)
            for descriptor, saved in saved_descriptors.items():
                if saved is not None:
                    os.dup2(saved, descriptor)
                    os.close(saved)
            os.close(child_command)
            os.close(child_event)
        self.command = os.fdopen(parent_command, "wb", buffering=0)
        reader = threading.Thread(
            target=self._read_events,
            args=(parent_events,),
            name="chrome-devtools-pipe",
            daemon=True,
        )
        reader.start()

        targets = self.call("Target.getTargets")["targetInfos"]
        pages = [target for target in targets if target["type"] == "page"]
        if not pages:
            raise DevToolsError("Chrome did not create a page target")
        attached = self.call(
            "Target.attachToTarget",
            {"targetId": pages[0]["targetId"], "flatten": True},
        )
        self.session_id = attached["sessionId"]
        for method in ("Page.enable", "Runtime.enable", "Network.enable", "Log.enable"):
            self.call(method)

    def _read_events(self, descriptor):
        """Copies NUL-delimited CDP messages from Chrome into the event queue."""
        pending = bytearray()
        try:
            while True:
                chunk = os.read(descriptor, 65_536)
                if not chunk:
                    break
                pending.extend(chunk)
                while b"\0" in pending:
                    raw, _, remainder = pending.partition(b"\0")
                    pending = bytearray(remainder)
                    if raw:
                        try:
                            self.events.put(json.loads(raw))
                        except json.JSONDecodeError as error:
                            self.events.put({"readerError": str(error)})
        except OSError as error:
            self.events.put({"readerError": str(error)})
        finally:
            os.close(descriptor)
            self.events.put(None)

    def call(self, method, params=None):
        """Runs one CDP command and returns its result."""
        identifier = self.next_id
        self.next_id += 1
        message = {"id": identifier, "method": method}
        if params is not None:
            message["params"] = params
        if self.session_id is not None:
            message["sessionId"] = self.session_id
        encoded = json.dumps(message, separators=(",", ":")).encode() + b"\0"
        try:
            self.command.write(encoded)
        except (BrokenPipeError, OSError) as error:
            raise DevToolsError(f"could not send {method}: {error}") from error

        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise DevToolsError(
                    f"Chrome exited with status {self.process.returncode}; "
                    f"inspect {self.output_dir / 'chrome.stderr.log'}"
                )
            try:
                event = self.events.get(timeout=min(0.25, deadline - time.monotonic()))
            except queue.Empty:
                continue
            if event is None:
                raise DevToolsError("Chrome closed the DevTools pipe")
            if "readerError" in event:
                raise DevToolsError(f"invalid DevTools response: {event['readerError']}")
            if event.get("id") == identifier:
                if "error" in event:
                    raise DevToolsError(f"{method}: {event['error']}")
                return event.get("result", {})
            self._record_event(event)
        raise TimeoutError(f"Chrome did not answer {method} within {self.timeout:g}s")

    def drain_events(self, duration=0.05):
        """Records pending browser events without issuing another command."""
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            try:
                event = self.events.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                return
            if event is None:
                return
            self._record_event(event)

    def _record_event(self, event):
        method = event.get("method", "")
        params = event.get("params", {})
        if method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails", {})
            self.javascript_errors.append({
                "text": details.get("text", "JavaScript exception"),
                "url": details.get("url", ""),
                "line": details.get("lineNumber"),
                "column": details.get("columnNumber"),
                "exception": self._remote_text(details.get("exception", {})),
            })
        elif method == "Runtime.consoleAPICalled" and params.get("type") in {"error", "assert"}:
            self.console_errors.append({
                "type": params.get("type"),
                "text": " ".join(self._remote_text(item) for item in params.get("args", [])),
            })
        elif (
            method == "Log.entryAdded"
            and params.get("entry", {}).get("level") == "error"
            and params.get("entry", {}).get("source") in {"javascript", "console-api"}
        ):
            entry = params["entry"]
            self.console_errors.append({
                "type": entry.get("source", "log"),
                "text": entry.get("text", ""),
                "url": entry.get("url", ""),
            })
        elif method == "Network.requestWillBeSent":
            request = params.get("request", {})
            url = request.get("url", "")
            if not self._tracks_request(url):
                return
            request_id = params.get("requestId", "")
            self.requests[request_id] = {
                "path": urllib.parse.urlsplit(url).path,
                "method": request.get("method", ""),
                "type": params.get("type", ""),
                "startedAtSeconds": params.get("timestamp"),
                "wallStartedAtSeconds": params.get("wallTime"),
            }
            self.request_order.append(request_id)
        elif method == "Network.responseReceived":
            response = params.get("response", {})
            status = int(response.get("status", 0))
            request = self.requests.get(params.get("requestId", ""))
            if request is None:
                return
            request["status"] = status
            request["responseAtSeconds"] = params.get("timestamp")
            request["headersDurationMs"] = self._duration_ms(
                request.get("startedAtSeconds"), params.get("timestamp"))
            if status >= 400:
                self.network_failures.append(dict(request, status=status))
        elif method == "Network.loadingFinished":
            request = self.requests.get(params.get("requestId", ""))
            if request is None:
                return
            request["finishedAtSeconds"] = params.get("timestamp")
            request["durationMs"] = self._duration_ms(
                request.get("startedAtSeconds"), params.get("timestamp"))
            request["encodedBytes"] = int(params.get("encodedDataLength", 0))
        elif method == "Network.loadingFailed":
            request_id = params.get("requestId", "")
            request = self.requests.get(request_id)
            if request is None:
                return
            request["finishedAtSeconds"] = params.get("timestamp")
            request["durationMs"] = self._duration_ms(
                request.get("startedAtSeconds"), params.get("timestamp"))
            request["error"] = params.get("errorText", "request failed")
            request["canceled"] = params.get("canceled", False)
            failure = dict(request, error=params.get("errorText", "request failed"))
            if params.get("canceled", False) and request_id in self.expected_cancellation_ids:
                self.expected_cancellations.append(failure)
            else:
                self.network_failures.append(failure)
        elif method == "Fetch.requestPaused" and "responseStatusCode" in params:
            self.paused_responses.append({
                "requestId": params.get("requestId", ""),
                "networkId": params.get("networkId", ""),
                "path": urllib.parse.urlsplit(
                    params.get("request", {}).get("url", "")
                ).path,
                "status": params.get("responseStatusCode"),
            })

    @staticmethod
    def _remote_text(value):
        if "value" in value:
            encoded = value["value"]
            return encoded if isinstance(encoded, str) else json.dumps(encoded, sort_keys=True)
        return value.get("description") or value.get("unserializableValue") or value.get("type", "")

    @staticmethod
    def _tracks_request(url):
        # Navigation failures can happen before any console asset or RPC runs.
        # Record only the path and timing, never login bodies or query values.
        path = urllib.parse.urlsplit(url).path
        if path in {"/", "/login", "/login/password", "/logout"} or path.startswith("/-/"):
            return True

        return any(marker in url for marker in (
            "/_assets/hub-console",
            "/aos.hub.v1.",
            "/-/auth/session-token",
        ))

    @staticmethod
    def _duration_ms(start, end):
        if not isinstance(start, (int, float)) or not isinstance(end, (int, float)):
            return None
        return round((end - start) * 1000, 3)

    def request_timing_report(self):
        """Returns nonsecret navigation, asset and RPC timings in request order."""
        fields = (
            "path",
            "method",
            "type",
            "status",
            "startedAtSeconds",
            "wallStartedAtSeconds",
            "responseAtSeconds",
            "finishedAtSeconds",
            "headersDurationMs",
            "durationMs",
            "encodedBytes",
            "error",
            "canceled",
        )
        return [
            {field: request[field] for field in fields if field in request}
            for request_id in self.request_order
            if (request := self.requests.get(request_id)) is not None
        ]

    def request_timing_summary(self):
        """Aggregates request counts, transfer sizes, and durations by path."""
        groups = {}
        for request in self.request_timing_report():
            key = (request.get("method", ""), request.get("path", ""))
            group = groups.setdefault(key, {
                "method": key[0],
                "path": key[1],
                "count": 0,
                "completed": 0,
                "encodedBytes": 0,
                "durations": [],
            })
            group["count"] += 1
            group["encodedBytes"] += request.get("encodedBytes", 0)
            duration = request.get("durationMs")
            if duration is not None and not request.get("canceled", False):
                group["completed"] += 1
                group["durations"].append(duration)
        result = []
        for group in groups.values():
            durations = group.pop("durations")
            if durations:
                group["totalDurationMs"] = round(sum(durations), 3)
                group["meanDurationMs"] = round(sum(durations) / len(durations), 3)
                group["maxDurationMs"] = round(max(durations), 3)
            result.append(group)
        return result

    def hold_response(self, path):
        """Pauses matching responses so a test can control async completion."""
        self.paused_responses.clear()
        self.call("Fetch.enable", {
            "patterns": [{
                "urlPattern": f"*{path}",
                "requestStage": "Response",
            }],
        })

    def wait_for_held_response(self, path):
        """Waits for and returns one paused response for ``path``."""
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            self.drain_events(0.05)
            for response in self.paused_responses:
                if response["path"] == path:
                    return response
            time.sleep(0.05)
        raise AssertionError(f"timed out waiting to hold response for {path}")

    def release_response(self, response):
        """Continues a response previously paused by :meth:`hold_response`."""
        try:
            self.call("Fetch.continueResponse", {"requestId": response["requestId"]})
        except DevToolsError:
            self.drain_events()
            network = self.requests.get(response.get("networkId", ""), {})
            if not network.get("canceled", False):
                raise

    def expect_response_cancellation(self, response):
        """Allows cancellation only for one deliberately intercepted response."""
        network_id = response.get("networkId")
        if network_id:
            self.expected_cancellation_ids.add(network_id)

    def stop_holding_responses(self):
        """Disables response interception and clears its transient state."""
        self.call("Fetch.disable")
        self.paused_responses.clear()

    def evaluate(self, expression):
        """Evaluates JavaScript in the page and returns a JSON-compatible value."""
        result = self.call("Runtime.evaluate", {
            "expression": expression,
            "awaitPromise": True,
            "returnByValue": True,
            "userGesture": True,
        })
        if "exceptionDetails" in result:
            details = result["exceptionDetails"]
            raise DevToolsError(
                f"evaluation failed: {details.get('text', '')} "
                f"{self._remote_text(details.get('exception', {}))}"
            )
        return result.get("result", {}).get("value")

    def close(self):
        """Stops Chrome and removes the disposable browser profile."""
        if self.command is not None:
            try:
                self.command.close()
            except OSError:
                pass
            self.command = None
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
            self.process = None
        if self.stderr is not None:
            self.stderr.close()
            self.stderr = None
        shutil.rmtree(self.profile, ignore_errors=True)
