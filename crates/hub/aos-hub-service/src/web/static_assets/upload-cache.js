// Adds files to a binary cache: the queue behind the panel on its files page.
//
// upload.js loads this module and passes in what both workflows share.

const PARALLEL_FILES = 2;
const LARGEST_DESCRIPTION = 1024 * 1024;

const PHASES = {
  checking: "Checking the file",
  admitting: "Asking the Hub",
  sending: "Sending",
  confirming: "Confirming what arrived",
  finishing: "Verifying the stored file",
};

// Returns the descriptions of the packages that a description refers to.
export function references(text) {
  const line = text.split("\n").find((candidate) => candidate.startsWith("References:")) || "";
  return line.slice("References:".length).trim().split(/\s+/).filter(Boolean).map((name) => `${name.slice(0, 32)}.narinfo`);
}

export default function define(shared) {
  const { Panel, VISIBLE_ROWS, button, bytes, duration, element, plural } = shared;

  return class CacheUploads extends Panel {
    constructor(root, engineModule, engine) {
      super(root, engineModule, engine);
      this.items = new Map();
      this.saved = new Map();
      this.running = false;
      this.paused = false;
      this.startedAt = 0;

      this.on("start", () => this.start());
      this.on("pause", () => this.pause());
      this.on("retry", () => this.retryFailed());
      this.on("clear", () => this.clear());
      this.describeResume();
    }

    busy() {
      // Without saved progress, closing the page also loses paused uploads.
      return this.running || (!this.keeps && this.list("paused").length > 0);
    }

    list(...states) {
      return Array.from(this.items.values()).filter((item) => states.includes(item.state));
    }

    async describeResume() {
      try {
        this.keeps = await this.engine.keepsCacheProgress(this.target);
        this.part("keeps").textContent = this.keeps
          ? "Files are checked before anything is sent. If this page closes, choose the same files again and they continue where they stopped."
          : "Files are checked before anything is sent. Uploads continue after a lost connection, but keep this page open until they finish.";
        await this.showSaved();
      } catch (error) {
        // Only the explanation and the list of saved uploads depend on this;
        // uploading reports its own problems.
        if (error.name === "SignedOut") this.askToSignIn(() => this.describeResume());
      }
    }

    // -- Uploads remembered from earlier visits

    async showSaved() {
      const saved = this.keeps ? JSON.parse(await this.engine.savedCacheUploads(this.target)) : [];
      this.saved = new Map(saved.map((upload) => [upload.path, upload]));
      const rows = saved.filter((upload) => !this.items.has(upload.path)).map((upload) => this.savedRow(upload));
      this.part("saved-list").replaceChildren(...rows);
      this.part("saved").hidden = rows.length === 0;
    }

    savedRow(upload) {
      const row = element("li", "upload-item");
      const name = element("div", "upload-item-name");
      const about = element("span", "dim", `${bytes(Number(upload.bytes))}, SHA-256 ${upload.sha256.slice(0, 12)}…`);
      about.title = upload.sha256;
      name.append(element("strong", "", upload.path), about);

      const status = element("span", "dim");
      const actions = element("div", "upload-item-actions");
      const check = button("Check status", "secondary", async () => {
        check.disabled = true;
        try {
          const seen = JSON.parse(await this.engine.inspectCacheUpload(this.target, upload.path));
          status.textContent = seen.message;
          if (seen.finished) {
            check.replaceWith(button("Remove from this list", "secondary", () => this.forget(upload.path)));
          }
        } catch (error) {
          this.failed(error, () => this.showSaved());
        }
        check.disabled = false;
      });
      const stop = button("Discard", "quiet", () => this.discardSaved(upload.path));
      for (const [node, label] of [[check, "Check"], [stop, "Discard"]]) {
        node.setAttribute("aria-label", `${label} ${upload.path}`);
      }
      actions.append(check, stop);
      row.append(name, status, actions);
      return row;
    }

    async forget(path) {
      try {
        await this.engine.forgetCacheUpload(this.target, path);
        await this.showSaved();
      } catch (error) {
        this.failed(error, () => this.showSaved());
      }
    }

    async discardSaved(path) {
      const agreed = await this.confirm(
        "Discard this unfinished upload?",
        `What was already sent for ${path} is thrown away. The cache itself doesn't change.`,
        "Discard upload",
        "Keep it",
      );
      if (!agreed) return;
      try {
        const seen = JSON.parse(await this.engine.cancelCacheUpload(this.target, path, true));
        if (!seen.finished) this.notice("The upload isn't discarded yet", seen.message, [], "warn");
        await this.showSaved();
      } catch (error) {
        this.failed(error, () => this.showSaved());
      }
    }

    failed(error, again) {
      if (error.name === "SignedOut") this.askToSignIn(again);
      else this.notice("That didn't work", error.message);
    }

    // -- Choosing files

    async choose(found) {
      const reasons = [];
      for (const { path: name, file } of found) {
        try {
          const item = await this.check(name, file);
          const known = this.items.get(item.path);
          if (known && !["ready", "failed", "paused"].includes(known.state)) {
            throw new Error(known.state === "done" ? "It was already uploaded." : "It is already being uploaded.");
          }
          this.items.set(item.path, item);
        } catch (error) {
          reasons.push(`${name}: ${error.message}`);
        }
      }
      this.part("summary").hidden = true;
      this.rejected(`${plural(reasons.length, "file")} can't be added`, reasons);
      this.announce(`${plural(this.list("ready").length, "file")} ready to upload.`);
      await this.showSaved().catch(() => {});
      this.render();
      if (this.running) this.continue();
    }

    async check(name, file) {
      const path = this.module.cachePath(name);
      if (file.size === 0) throw new Error("The file is empty.");
      const item = { path, file, state: "ready", done: 0, total: file.size, phase: "", problem: "" };
      if (path.endsWith(".narinfo")) {
        if (file.size > LARGEST_DESCRIPTION) throw new Error("The file is too large to be a package description.");
        const text = await file.text();
        item.archive = this.module.describedArchive(path, text);
        item.references = references(text).filter((needed) => needed !== path);
      }
      return item;
    }

    hints() {
      const missing = new Set();
      for (const item of this.list("ready")) {
        if (!item.archive) continue;
        for (const needed of [item.archive, ...item.references]) {
          if (!this.items.has(needed)) missing.add(needed);
        }
      }
      const slot = this.part("hints");
      slot.replaceChildren();
      if (missing.size === 0) return;
      const names = Array.from(missing).slice(0, 3).map((path) => path.replace("nar/", "")).join(", ");
      const box = element("div", "notice");
      box.append(
        element("strong", "notice-title", `These packages need ${plural(missing.size, "more file")}`),
        element("p", "", `They name ${names}${missing.size > 3 ? " and others" : ""}, which this list doesn't contain. That is fine if the cache already has them. Otherwise add them too, because the Hub refuses a package until everything it needs is stored.`),
      );
      slot.append(box);
    }

    // -- The queue

    start() {
      for (const item of this.list("paused")) item.state = "ready";
      this.run();
    }

    run() {
      this.paused = false;
      this.notice("");
      this.rejected("", []);
      this.part("summary").hidden = true;
      if (this.running) return;
      this.running = true;
      this.startedAt = Date.now();
      this.meter.reset();
      this.announce("Upload started.");
      this.continue();
    }

    // Archives go first, then descriptions after the packages they need. The
    // Hub refuses a description until everything it names is stored.
    next() {
      const ready = this.list("ready");
      const stored = (path) => {
        const needed = this.items.get(path);
        return !needed || needed.state === "done";
      };
      const described = ready.filter((item) => item.archive && stored(item.archive));
      return ready.find((item) => !item.archive)
        || described.find((item) => item.references.every(stored))
        // Packages that need each other can't be ordered, so the Hub decides.
        || (this.list("working").length === 0 ? described[0] : undefined);
    }

    continue() {
      this.workers = this.workers || 0;
      while (this.workers < PARALLEL_FILES && !this.paused) {
        const item = this.next();
        if (!item) break;
        this.workers += 1;
        this.upload(item).finally(() => {
          this.workers -= 1;
          this.continue();
        });
      }
      if (this.workers === 0 && this.running) this.finish();
      this.render();
    }

    async upload(item) {
      item.state = "working";
      item.problem = "";
      // A quick pause and resume starts a second run; the first must then stop.
      const run = Symbol("run");
      item.run = run;
      const stopped = () => item.state !== "working" || item.run !== run;
      await item.stopping;
      if (stopped()) return;
      try {
        await this.persist(
          () => {
            item.waiting = false;
            item.transfer = new this.module.Transfer();
            return this.engine.uploadCacheObject(item.transfer, this.target, item.path, item.file, (seen) => {
              this.observe(item, seen);
            });
          },
          stopped,
          (delay) => {
            item.waiting = true;
            item.phase = `No connection. Trying again within ${duration(delay)}`;
            this.renderSoon();
          },
        );
        item.state = "done";
        item.done = item.file.size;
      } catch (error) {
        // Pausing and cancelling already set the state they lead to.
        if (stopped() || error.name === "Paused") return;
        if (error.name === "SignedOut") {
          item.state = "paused";
          this.pause();
          this.askToSignIn(() => this.start());
          return;
        }
        item.state = "failed";
        item.problem = error.message;
        this.announce(`${item.path} failed.`);
      }
    }

    observe(item, seen) {
      item.phase = PHASES[seen.phase] || "Working";
      item.checking = seen.phase === "checking";
      const share = seen.bytesTotal > 0 ? seen.bytesDone / seen.bytesTotal : 0;
      item.share = share;
      if (["sending", "confirming", "finishing"].includes(seen.phase)) {
        item.done = share * item.file.size;
        this.meter.add(this.sent());
      }
      this.renderSoon();
    }

    sent() {
      let total = 0;
      for (const item of this.items.values()) total += item.done;
      return total;
    }

    async pause() {
      this.paused = true;
      const working = this.list("working");
      for (const item of this.list("working", "ready")) item.state = "paused";
      for (const item of working) this.halt(item);
      this.wake();
      this.render();
      await Promise.all(working.map((item) => item.stopping));
      this.announce("Uploads paused.");
    }

    pauseOne(item) {
      item.state = "paused";
      this.halt(item);
      this.wake();
      this.render();
    }

    // Remembers when nothing of the file is in flight any more.
    halt(item) {
      if (item.transfer) item.stopping = item.transfer.pause();
    }

    resumeOne(item) {
      item.state = "ready";
      if (this.running && !this.paused) this.continue();
      else this.run();
    }

    retryFailed() {
      for (const item of this.list("failed")) item.state = "ready";
      this.run();
    }

    async cancelOne(item) {
      if (item.state !== "working" && !item.transfer) {
        this.items.delete(item.path);
        this.render();
        return;
      }
      const agreed = await this.confirm(
        "Cancel this upload?",
        `What was already sent for ${item.path} is thrown away. Other files aren't affected. To keep the progress, pause instead.`,
        "Cancel upload",
        "Keep uploading",
      );
      if (!agreed || item.state === "done") return;
      item.state = "cancelling";
      this.wake();
      this.render();
      try {
        this.halt(item);
        await item.stopping;
        // Direct uploads leave a record in this browser that must be closed too.
        const saved = this.keeps ? JSON.parse(await this.engine.savedCacheUploads(this.target)) : [];
        const remembered = saved.some((upload) => upload.path === item.path);
        const seen = JSON.parse(await this.engine.cancelCacheUpload(this.target, item.path, remembered));
        if (!seen.finished) this.notice("The upload isn't cancelled yet", seen.message, [], "warn");
        this.items.delete(item.path);
        if (item.share >= 1) {
          this.notice("The upload was almost finished", `${item.path} had already been sent when you cancelled, so the cache may contain it. Reload the page to check.`, [], "warn");
        }
        this.announce(`${item.path} cancelled.`);
      } catch (error) {
        item.state = "failed";
        item.problem = `It stopped, but the Hub couldn't discard what was sent: ${error.message}`;
      }
      await this.showSaved().catch(() => {});
      this.render();
      if (this.running) this.continue();
    }

    clear() {
      for (const item of this.list("ready", "done", "failed")) this.items.delete(item.path);
      this.rejected("", []);
      this.part("summary").hidden = true;
      this.render();
    }

    finish() {
      if (this.list("paused", "cancelling").length > 0 || this.paused) {
        this.running = this.list("cancelling").length > 0;
        return;
      }
      this.running = false;

      // A description is held back when its archive failed.
      for (const item of this.list("ready")) {
        item.state = "failed";
        item.problem = "Not sent, because the archive it describes isn't stored yet. Retry the archive first.";
      }

      const done = this.list("done");
      const failed = this.list("failed");
      if (done.length + failed.length === 0) return;
      const size = done.reduce((sum, item) => sum + item.file.size, 0);
      const took = duration((Date.now() - this.startedAt) / 1000);
      if (failed.length === 0) {
        this.summary(`${plural(done.length, "file")} added`, `${bytes(size)} in ${took}.`, true);
      } else {
        const some = done.length > 0;
        this.summary(
          some ? `${plural(done.length, "file")} added, ${failed.length} failed` : `${plural(failed.length, "file")} failed`,
          `The reasons are shown next to each file.${some ? " Files that were added stay in the cache." : ""}`,
          false,
        );
      }
    }

    // -- Showing the queue

    render() {
      const items = Array.from(this.items.values());
      const shown = new Set(items.slice(0, VISIBLE_ROWS));
      for (const item of items) if (["failed", "working"].includes(item.state)) shown.add(item);
      const list = this.part("list");
      const rows = Array.from(shown, (item) => this.row(item));
      // Rows are kept, so a button does not lose focus while numbers change.
      if (rows.length !== list.children.length || rows.some((row, index) => list.children[index] !== row)) {
        list.replaceChildren(...rows);
      }
      const hidden = items.length - shown.size;
      this.part("more").hidden = hidden === 0;
      this.part("more").textContent = `And ${plural(hidden, "more file")}.`;

      const working = this.list("working").length;
      const active = this.running && !this.paused;
      const ready = this.list("ready");
      const paused = this.list("paused");
      this.part("controls").hidden = items.length === 0;
      this.show("pause", active && working > 0);
      this.show("retry", !active && this.list("failed").length > 0);
      this.show("clear", !active && paused.length === 0);
      this.show("start", !active && ready.length + paused.length > 0);
      const size = ready.concat(paused).reduce((sum, item) => sum + item.file.size - item.done, 0);
      this.root.querySelector('[data-do="start"]').textContent = paused.length > 0
        ? "Resume"
        : `Upload ${plural(ready.length, "file")} (${bytes(size)})`;

      this.hints();
      if (this.running || paused.length > 0) {
        const total = items.reduce((sum, item) => sum + item.file.size, 0);
        const done = this.list("done").length;
        const title = active ? `Uploading, ${done} of ${items.length} files done` : "Paused";
        this.overall(title, this.sent(), total, active);
      } else {
        this.part("overall").hidden = true;
      }
    }

    row(item) {
      if (!item.row) {
        const node = element("li", "upload-item");
        const name = element("div", "upload-item-name");
        item.about = element("span", "dim");
        name.append(element("strong", "", item.path), item.about);
        item.badge = element("span", "badge");
        item.actions = element("div", "upload-item-actions");
        item.bar = element("progress");
        item.bar.max = 1;
        item.bar.setAttribute("aria-label", `Progress of ${item.path}`);
        item.reason = element("p", "upload-problem");
        node.append(name, item.badge, item.actions, item.bar, item.reason);
        item.row = node;
      }

      const words = {
        ready: ["quiet", this.readyLabel(item)],
        working: ["busy", item.waiting ? "Waiting for the connection" : "Uploading"],
        paused: ["warn", "Paused"],
        done: ["good", "Added"],
        failed: ["bad", "Failed"],
        cancelling: ["quiet", "Cancelling"],
      };
      const [tone, label] = words[item.state];
      item.badge.className = `badge tone-${tone}`;
      item.badge.textContent = label;
      item.about.textContent = item.state === "working" && item.phase
        ? `${bytes(item.file.size)}. ${item.phase}.`
        : bytes(item.file.size);
      item.reason.textContent = item.problem;
      item.reason.hidden = item.state !== "failed";
      item.bar.hidden = !["working", "paused"].includes(item.state);
      item.bar.value = item.state === "working" ? item.share || 0 : item.done / item.file.size;
      this.rowActions(item);
      return item.row;
    }

    readyLabel(item) {
      if (this.saved.has(item.path)) return "Continues where it stopped";
      const needed = this.items.get(item.archive);
      return needed && needed.state !== "done" ? "Waits for its archive" : "Ready";
    }

    rowActions(item) {
      if (item.actionsFor === item.state) return;
      item.actionsFor = item.state;
      const act = {
        Pause: () => this.pauseOne(item),
        Resume: () => this.resumeOne(item),
        Retry: () => this.resumeOne(item),
        Cancel: () => this.cancelOne(item),
        Remove: () => this.cancelOne(item),
      };
      const offered = {
        ready: ["Remove"],
        working: ["Pause", "Cancel"],
        paused: ["Resume", "Cancel"],
        failed: ["Retry", "Cancel"],
        done: [],
        cancelling: [],
      };
      const nodes = offered[item.state].map((label) => {
        const quiet = label === "Cancel" || label === "Remove";
        const node = button(label, quiet ? "quiet" : "secondary", act[label]);
        node.setAttribute("aria-label", `${label} ${item.path}`);
        return node;
      });
      item.actions.replaceChildren(...nodes);
    }
  };
}
