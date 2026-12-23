// Publishes a prepared registry folder: choose, review, upload, publish.
//
// upload.js loads this module and passes in what both workflows share.

const PARALLEL_FILES = 4;

export default function define(shared) {
  const { Panel, VISIBLE_ROWS, button, bytes, duration, element, paused, plural, pool } = shared;

  return class RegistryPublication extends Panel {
    constructor(root, engineModule, engine) {
      super(root, engineModule, engine);
      this.reset();

      this.on("start", () => this.guard(() => this.start()));
      this.on("publish", () => this.guard(() => this.publish()));
      this.on("pause", () => this.pause());
      this.on("cancel", () => this.cancel());
      this.on("open", (node) => this.guard(() => this.open(node.dataset.id)));
      this.on("discard", (node) => this.discard(node));
      this.part("description").addEventListener("change", (event) => this.readDescription(event.target.files[0]));
    }

    reset() {
      this.files = new Map();
      this.description = "";
      this.publication = null;
      this.step = "choose";
      this.working = false;
      this.paused = false;
      this.transfers = new Set();
      this.progress = new Map();
      this.failures = new Map();
      this.meter.reset();
    }

    busy() {
      return this.working;
    }

    info() {
      return JSON.parse(this.publication.describe());
    }

    // Runs one step at a time and explains whatever stops it.
    async guard(run, title = "The publication stopped") {
      if (this.working) return;
      this.working = true;
      this.paused = false;
      this.notice("");
      this.part("summary").hidden = true;
      this.render();
      try {
        await run();
      } catch (error) {
        if (error.name === "SignedOut") {
          this.askToSignIn(() => this.guard(async () => {
            if (this.publication) this.publication = await this.engine.openPublication(this.info().id);
          }));
        } else if (error.name !== "Paused") {
          this.notice(title, error.message);
        }
      }
      this.working = false;
      this.render();
    }

    steady(run) {
      return this.persist(run, () => this.paused, (delay) => {
        this.part("overall").hidden = false;
        this.part("overall-title").textContent = "Waiting for the connection";
        this.part("overall-detail").textContent = `Trying again within ${duration(delay)}`;
      });
    }

    transfer() {
      if (this.paused) throw paused();
      const transfer = new this.module.Transfer();
      this.transfers.add(transfer);
      return transfer;
    }

    // -- Choosing and checking the folder

    async readDescription(file) {
      const status = this.part("description-status");
      this.provided = "";
      status.textContent = "";
      if (!file) return;
      try {
        const text = await file.text();
        if (!Array.isArray(JSON.parse(text).objects)) throw new Error("no list of files");
        this.provided = text;
        status.textContent = "Now choose the folder that contains these files.";
      } catch {
        status.textContent = "This isn't a publication description. Choose the JSON file your tool wrote, or leave this empty.";
      }
    }

    async choose(found) {
      await this.guard(async () => {
        this.rejected("", []);
        const root = this.module.registryRoot(found.map((item) => item.path));
        if (root === undefined || root === null) {
          this.notice(
            "This isn't a prepared registry",
            "The folder has no HEAD and info/refs files. Prepare it with the apr tool first, then choose the folder it wrote.",
          );
          return;
        }

        const files = new Map();
        const reasons = [];
        for (const { path, file } of found) {
          if (!path.startsWith(root)) continue;
          const relative = path.slice(root.length);
          try {
            if (this.module.registryPathIncluded(relative)) files.set(relative, file);
          } catch (error) {
            reasons.push(error.message);
          }
        }
        if (reasons.length > 0) {
          this.rejected("Remove these files from the folder, then choose it again", reasons);
          return;
        }
        this.files = files;
        this.description = this.provided ? this.checkProvided(files) : await this.describe(files);
        if (!this.description) return;
        this.step = "review";
        this.announce("The folder is ready. Review it, then start the upload.");
      }, "This folder can't be published");
    }

    describe(files) {
      return this.engine.describeRegistry(
        this.transfer(),
        this.target,
        Array.from(files.keys()),
        Array.from(files.values()),
        (seen) => this.overall("Checking files", seen.bytesDone, seen.bytesTotal, false),
      );
    }

    checkProvided(files) {
      const reasons = [];
      for (const object of JSON.parse(this.provided).objects) {
        const file = files.get(object.path);
        if (!file) reasons.push(`${object.path} is missing from the folder.`);
        else if (file.size !== Number(object.byteSize ?? object.byte_size)) {
          reasons.push(`${object.path} has a different size than described.`);
        }
      }
      this.rejected("The folder doesn't match the description", reasons);
      return reasons.length === 0 ? this.provided : "";
    }

    // -- Continuing or discarding an unfinished publication

    async open(id) {
      this.publication = await this.steady(() => this.engine.openPublication(id));
      const info = this.info();
      this.step = info.canPublish ? "publish" : "choose";
      if (!info.canPublish) {
        this.notice(
          "Choose the same folder again",
          `${info.stored.toLocaleString("en")} of ${plural(info.files, "file")} are already stored. The browser needs the folder to send the rest.`,
          [],
          "warn",
        );
      }
    }

    async discard(node) {
      if (this.working || !(await this.agreeToCancel(node.dataset.state))) return;
      await this.guard(async () => {
        const publication = await this.engine.openPublication(node.dataset.id);
        await publication.cancel();
        node.closest("li").remove();
        if (this.publication && this.info().id === node.dataset.id) this.reset();
        this.announce("The publication was cancelled.");
      });
    }

    agreeToCancel(state) {
      const text = state === "writing_pointers"
        ? "Publishing had already begun, so visitors may briefly see a mix of both versions while the Hub puts the previous version back. If you can, finish publishing instead."
        : "Visitors don't notice anything: the current version stays. You can publish this folder again later.";
      return this.confirm("Cancel this publication?", text, "Cancel publication", "Keep it");
    }

    // -- Uploading

    async start() {
      if (!this.publication || this.info().generation !== JSON.parse(this.description).generation) {
        this.overall("Registering the list of files", 0, 0, false);
        this.publication = await this.steady(() => this.engine.beginPublication(this.target, this.description));
      }
      this.step = "upload";
      if (await this.send(false)) {
        this.step = "publish";
        this.announce("Every file is stored. You can publish now.");
      }
    }

    async publish() {
      // Index files make the new version visible, so they are sent only now.
      if (!(await this.send(true))) return;
      this.overall("Publishing", 0, 0, false);
      await this.steady(() => this.publication.publish());
      const { id, files } = this.info();
      this.root.querySelector(`[data-do="open"][data-id="${CSS.escape(id)}"]`)?.closest("li").remove();
      this.reset();
      this.summary("The new version is published", `${plural(files, "file")} in ${this.root.dataset.name}.`, true);
    }

    // Sends every file of one class. A second pass repeats refused files,
    // because the Hub issues new upload addresses when it confirms the first.
    async send(pointers) {
      this.meter.reset();
      this.failures.clear();
      // An earlier, paused run may have stored files it never confirmed.
      await this.steady(() => this.publication.confirm([]));
      const pending = () => this.info().pending.filter((object) => object.pointer === pointers);
      for (let pass = 0; pass < 2; pass += 1) {
        const objects = pending();
        if (objects.length === 0) return true;
        await this.sendAll(objects);
      }
      return pending().length === 0;
    }

    async sendAll(objects) {
      this.total = objects.reduce((sum, object) => sum + object.bytes, 0);
      this.count = objects.length;
      this.finished = 0;
      this.progress.clear();
      const stored = [];
      let interruption = null;
      await pool(objects, PARALLEL_FILES, async (object) => {
        if (interruption) return;
        try {
          await this.sendOne(object);
          stored.push(object.id);
          this.failures.delete(object.path);
          this.finished += 1;
          this.progress.set(object.id, object.bytes);
        } catch (error) {
          if (error.name === "Refused" || error.name === "Missing") this.failures.set(object.path, error.message);
          else interruption = error;
        }
        this.renderSoon();
      });
      if (interruption) throw interruption;
      await this.steady(() => this.publication.confirm(stored));
    }

    async sendOne(object) {
      const file = this.files.get(object.path);
      if (!file) {
        const error = new Error("It isn't in the chosen folder. Choose the complete folder again.");
        error.name = "Missing";
        throw error;
      }
      await this.steady(async () => {
        const transfer = this.transfer();
        try {
          await this.publication.upload(transfer, object.id, file, (seen) => {
            const share = seen.bytesTotal > 0 ? seen.bytesDone / seen.bytesTotal : 0;
            this.progress.set(object.id, seen.phase === "checking" ? 0 : share * object.bytes);
            this.meter.add(this.sent());
            this.renderSoon();
          });
        } finally {
          this.transfers.delete(transfer);
        }
      });
    }

    sent() {
      let total = 0;
      for (const done of this.progress.values()) total += done;
      return total;
    }

    pause() {
      this.paused = true;
      for (const transfer of this.transfers) transfer.pause();
      this.transfers.clear();
      this.wake();
      this.announce("Upload paused.");
    }

    async cancel() {
      if (!this.publication) {
        this.pause();
        this.reset();
        this.notice("");
        this.rejected("", []);
        this.announce("Nothing was sent. Choose a folder to start again.");
        this.render();
        return;
      }
      if (!(await this.agreeToCancel(this.info().state))) return;
      this.pause();
      try {
        await this.publication.cancel();
        this.reset();
        this.summary("Publication cancelled", "The current version stays as it was.", false);
      } catch (error) {
        this.notice("The publication wasn't cancelled", error.message);
      }
      this.render();
    }

    // -- Showing the current step

    render() {
      for (const node of this.root.querySelectorAll("[data-step]")) {
        if (node.dataset.step === this.step) node.setAttribute("aria-current", "step");
        else node.removeAttribute("aria-current");
      }

      const sending = this.working && this.count > 0 && ["upload", "publish"].includes(this.step);
      if (sending) {
        this.overall(`${this.finished.toLocaleString("en")} of ${plural(this.count, "file")} sent`, this.sent(), this.total, true);
      } else if (!this.working) {
        this.part("overall").hidden = true;
        this.count = 0;
      }

      const saved = this.part("saved");
      // The list came with the page, so it is stale once one is being handled.
      if (saved) saved.hidden = Boolean(this.publication) || !saved.querySelector("li");
      this.part("choose").hidden = this.step !== "choose" || this.working;
      this.part("controls").hidden = this.step === "choose" && !this.working && !this.publication;
      this.show("start", !this.working && ["review", "upload"].includes(this.step));
      this.show("publish", !this.working && this.step === "publish");
      this.show("pause", sending);
      const start = this.root.querySelector('[data-do="start"]');
      start.textContent = this.step === "review" ? "Start upload" : this.failures.size > 0 ? "Try again" : "Resume";
      this.facts();
      this.problems();
    }

    facts() {
      const described = this.description ? JSON.parse(this.description) : null;
      const info = this.publication ? this.info() : null;
      this.part("review").hidden = this.step === "choose" || !(described || info);
      if (this.part("review").hidden) return;

      const rows = [];
      if (described) {
        const size = described.objects.reduce((sum, object) => sum + Number(object.byteSize ?? object.byte_size), 0);
        rows.push(["Files", `${described.objects.length.toLocaleString("en")} (${bytes(size)})`]);
      }
      if (info) rows.push(["Already stored", `${info.stored.toLocaleString("en")} of ${info.files.toLocaleString("en")}`]);
      if (this.step === "publish") {
        rows.push(["Next", "Everything visitors download is stored. Publish makes this the registry's current version."]);
      } else {
        rows.push(["What happens", "Files are stored without being visible. Visitors see them only after you choose Publish in the last step."]);
      }
      this.fill("facts", rows);

      const technical = [["Commit", info?.defaultCommit || described?.defaultCommit || described?.default_commit || ""]];
      if (info) {
        technical.push(
          ["Publication", info.id],
          ["File list checksum", info.manifestDigest],
          ["References checksum", info.refsDigest],
          ["Generation", info.generation],
          ["Replaces publication", info.replaces || "None, this is the first"],
          ["State", info.state.replaceAll("_", " ")],
        );
        for (const place of info.placements) {
          technical.push([`Stored in ${place.name}`, `${place.state.replaceAll("_", " ")}${place.required ? "" : " (optional copy)"}`]);
        }
      }
      this.fill("technical", technical);
    }

    fill(name, rows) {
      this.part(name).replaceChildren(...rows.map(([label, value]) => {
        const row = element("div");
        row.append(element("dt", "", label), element("dd", "", value));
        return row;
      }));
    }

    problems() {
      const failures = this.working ? [] : Array.from(this.failures);
      this.part("list").replaceChildren(...failures.slice(0, VISIBLE_ROWS).map(([path, reason]) => {
        const row = element("li", "upload-item");
        const name = element("div", "upload-item-name");
        name.append(element("strong", "", path));
        const actions = element("div", "upload-item-actions");
        const retry = button("Retry", "secondary", () => this.guard(() => this.retryOne(path)));
        retry.setAttribute("aria-label", `Retry ${path}`);
        actions.append(retry);
        row.append(name, element("span", "badge tone-bad", "Failed"), actions, element("p", "upload-problem", reason));
        return row;
      }));
      const hidden = failures.length - VISIBLE_ROWS;
      this.part("more").hidden = hidden <= 0;
      this.part("more").textContent = `And ${plural(Math.max(hidden, 0), "more file")}.`;
    }

    async retryOne(path) {
      const object = this.info().pending.find((pending) => pending.path === path);
      this.failures.delete(path);
      if (object) await this.sendAll([object]);
      const left = this.info().pending.some((pending) => !pending.pointer);
      if (this.step === "upload" && !left) this.step = "publish";
    }
  };
}
