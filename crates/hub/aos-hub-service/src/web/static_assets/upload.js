// Upload panels: adds files to binary caches and publishes registries.
//
// The WebAssembly engine talks to the Hub and storage. This module owns what
// people see and decide in both workflows: choosing files, notices, progress,
// waiting for the connection, and signing in again. upload-cache.js and
// upload-registry.js build on it. Text is always assigned with textContent.

const VISIBLE_ROWS = 100;
const RETRY_DELAYS = [2, 4, 8, 15, 30];
const MOST_RETRIES = 8;

// -- Words and numbers -------------------------------------------------------

export function plural(count, noun) {
  return `${count.toLocaleString("en")} ${noun}${count === 1 ? "" : "s"}`;
}

export function bytes(value) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  const digits = unit === 0 || value >= 100 ? 0 : 1;
  return `${value.toFixed(digits)} ${units[unit]}`;
}

export function duration(seconds) {
  if (seconds < 60) return `${Math.max(1, Math.round(seconds))} s`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

// Measures speed over the last few seconds, so the estimate follows the
// connection instead of the whole upload's average.
export class Meter {
  constructor(now = () => performance.now()) {
    this.now = now;
    this.samples = [];
  }

  add(done) {
    const time = this.now();
    this.samples.push({ time, done });
    while (this.samples.length > 2 && time - this.samples[0].time > 10000) this.samples.shift();
  }

  reset() {
    this.samples = [];
  }

  describe(done, total) {
    const amount = `${bytes(done)} of ${bytes(total)}`;
    const first = this.samples[0];
    const last = this.samples[this.samples.length - 1];
    if (!first || last.time - first.time < 1500) return amount;
    const rate = ((last.done - first.done) * 1000) / (last.time - first.time);
    if (rate <= 0) return amount;
    return `${amount}, ${bytes(rate)}/s, about ${duration((total - done) / rate)} left`;
  }
}

// -- Files -------------------------------------------------------------------

function readEntries(reader) {
  return new Promise((resolve, reject) => reader.readEntries(resolve, reject));
}

function entryFile(entry) {
  return new Promise((resolve, reject) => entry.file(resolve, reject));
}

async function walk(entry, prefix, found) {
  if (entry.isFile) {
    found.push({ path: prefix + entry.name, file: await entryFile(entry) });
    return;
  }
  const reader = entry.createReader();
  // A directory reader returns its entries in batches until one is empty.
  for (;;) {
    const batch = await readEntries(reader);
    if (batch.length === 0) return;
    for (const child of batch) await walk(child, `${prefix}${entry.name}/`, found);
  }
}

async function droppedFiles(transfer) {
  // Entries must be taken before the first await; the list is emptied then.
  const entries = Array.from(transfer.items || [])
    .map((item) => item.webkitGetAsEntry && item.webkitGetAsEntry())
    .filter(Boolean);
  if (entries.length === 0) {
    return Array.from(transfer.files).map((file) => ({ path: file.name, file }));
  }
  const found = [];
  for (const entry of entries) await walk(entry, "", found);
  return found;
}

function pickedFiles(input) {
  const found = Array.from(input.files).map((file) => ({
    path: file.webkitRelativePath || file.name,
    file,
  }));
  // Choosing the same files again must raise another change event.
  input.value = "";
  return found;
}

// -- Running work ------------------------------------------------------------

export async function pool(items, limit, run) {
  const waiting = items.slice();
  const worker = async () => {
    while (waiting.length > 0) await run(waiting.shift());
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
}

// The engine rejects with the same name when a transfer is paused.
export function paused() {
  const error = new Error("The upload is paused.");
  error.name = "Paused";
  return error;
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

function button(label, className, act) {
  const node = element("button", `button ${className}`, label);
  node.type = "button";
  node.addEventListener("click", act);
  return node;
}

// What both workflows need: the panel's parts, the engine, notices, overall
// progress, waiting for the connection, and signing in again.
class Panel {
  constructor(root, engineModule, engine) {
    this.root = root;
    this.module = engineModule;
    this.engine = engine;
    this.target = root.dataset.target;
    this.meter = new Meter();
    this.waiting = new Set();
    this.renderTimer = 0;

    window.addEventListener("beforeunload", (event) => {
      if (this.busy()) event.preventDefault();
    });
    window.addEventListener("online", () => this.wake());
    this.receiveFiles();
  }

  part(name) {
    return this.root.querySelector(`[data-part="${name}"]`);
  }

  on(name, act) {
    for (const node of this.root.querySelectorAll(`[data-do="${name}"]`)) {
      node.addEventListener("click", () => act(node));
    }
  }

  show(name, visible) {
    this.root.querySelector(`[data-do="${name}"]`).hidden = !visible;
  }

  announce(text) {
    this.part("announce").textContent = text;
  }

  receiveFiles() {
    const drop = this.part("drop");
    const accept = async (read) => {
      try {
        await this.choose(await read());
      } catch (error) {
        this.notice("The files couldn't be read", error.message || "Choose them again.");
      }
    };
    for (const name of ["files", "folder"]) {
      const input = this.part(name);
      if (input) input.addEventListener("change", () => accept(() => pickedFiles(input)));
    }
    drop.addEventListener("dragover", (event) => {
      event.preventDefault();
      drop.classList.add("over");
    });
    drop.addEventListener("dragleave", () => drop.classList.remove("over"));
    drop.addEventListener("drop", (event) => {
      event.preventDefault();
      drop.classList.remove("over");
      accept(() => droppedFiles(event.dataTransfer));
    });
    // A file dropped beside the target would otherwise replace the page.
    for (const type of ["dragover", "drop"]) {
      window.addEventListener(type, (event) => {
        if (event.dataTransfer && Array.from(event.dataTransfer.types).includes("Files")) event.preventDefault();
      });
    }
  }

  notice(title, text, actions = [], tone = "bad") {
    const slot = this.part("notice");
    slot.replaceChildren();
    if (!title) return;
    const box = element("div", `notice notice-${tone}`);
    box.append(element("strong", "notice-title", title), element("p", "", text));
    if (actions.length > 0) {
      const row = element("div", "form-actions");
      row.append(...actions);
      box.append(row);
    }
    slot.append(box);
  }

  rejected(title, reasons) {
    const slot = this.part("rejected");
    slot.replaceChildren();
    if (reasons.length === 0) return;
    const box = element("div", "notice notice-warn");
    const list = element("ul");
    for (const reason of reasons.slice(0, 20)) list.append(element("li", "", reason));
    if (reasons.length > 20) list.append(element("li", "", `And ${reasons.length - 20} more.`));
    box.append(element("strong", "notice-title", title), list);
    slot.append(box);
  }

  confirm(title, text, yes, no) {
    const dialog = this.part("confirm");
    this.part("confirm-title").textContent = title;
    this.part("confirm-text").textContent = text;
    const accept = this.root.querySelector('[data-do="confirm-yes"]');
    const refuse = this.root.querySelector('[data-do="confirm-no"]');
    accept.textContent = yes;
    refuse.textContent = no;
    return new Promise((resolve) => {
      accept.onclick = () => dialog.close("yes");
      refuse.onclick = () => dialog.close("no");
      dialog.onclose = () => resolve(dialog.returnValue === "yes");
      dialog.returnValue = "no";
      dialog.showModal();
    });
  }

  overall(title, done, total, measured) {
    this.part("overall").hidden = false;
    this.part("overall-title").textContent = title;
    const bar = this.part("overall-bar");
    if (total === 0) {
      // Without a known amount, the bar only shows that something happens.
      this.part("overall-detail").textContent = "";
      bar.removeAttribute("value");
      return;
    }
    this.part("overall-detail").textContent = measured
      ? this.meter.describe(done, total)
      : `${bytes(done)} of ${bytes(total)}`;
    bar.value = done / total;
  }

  // Progress arrives far more often than anyone can read it.
  renderSoon() {
    if (this.renderTimer) return;
    this.renderTimer = setTimeout(() => {
      this.renderTimer = 0;
      this.render();
    }, 200);
  }

  summary(title, text, showNext) {
    this.part("summary-title").textContent = title;
    this.part("summary-text").textContent = text;
    this.part("next").hidden = !showNext;
    const box = this.part("summary");
    box.hidden = false;
    box.focus();
  }

  // Resolves after `seconds`, or as soon as the browser is online again.
  waitForConnection(seconds) {
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        this.waiting.delete(done);
        resolve();
      };
      const timer = setTimeout(done, seconds * 1000);
      this.waiting.add(done);
    });
  }

  wake() {
    for (const done of Array.from(this.waiting)) done();
  }

  // Repeats `run` while the Hub or storage cannot be reached. `stopped` ends
  // the wait when the person pauses or cancels meanwhile.
  async persist(run, stopped, onWait) {
    let attempt = 0;
    for (;;) {
      try {
        return await run();
      } catch (error) {
        if (error.name !== "Unreachable") throw error;
        if (stopped()) throw paused();
        // Storage that refuses browsers looks like a lost connection. While
        // the browser is online, that is the likely cause after a few tries.
        if (navigator.onLine !== false && attempt >= MOST_RETRIES) {
          throw new Error("There was no answer after several tries. Check your connection and retry. If other sites work, the storage may not accept uploads from browsers; ask an administrator, or use the command line.");
        }
        const delay = RETRY_DELAYS[Math.min(attempt, RETRY_DELAYS.length - 1)];
        onWait(delay);
        await this.waitForConnection(delay);
        if (stopped()) throw paused();
        attempt += 1;
      }
    }
  }

  // Signing in happens in another tab, so the chosen files stay here.
  askToSignIn(then) {
    const link = element("a", "button", "Sign in in a new tab");
    link.href = "/login";
    link.target = "_blank";
    link.rel = "noopener";
    const again = button("Continue", "secondary", async () => {
      again.disabled = true;
      try {
        await this.signInAgain();
        this.notice("");
        then();
      } catch (error) {
        again.disabled = false;
        this.announce(error.name === "SignedOut" ? "You are still signed out." : error.message);
      }
    });
    this.notice(
      "You were signed out",
      "Nothing is lost. Sign in in a new tab, come back here, and choose Continue.",
      [link, again],
      "warn",
    );
  }

  async signInAgain() {
    // The new session has its own form proof, which only its pages contain.
    const response = await fetch(location.href, { credentials: "same-origin", cache: "no-store" });
    const page = new DOMParser().parseFromString(await response.text(), "text/html");
    const panel = page.querySelector("[data-upload]");
    if (!panel || panel.dataset.target !== this.target) {
      const error = new Error("You are still signed out, or this account can't upload here.");
      error.name = "SignedOut";
      throw error;
    }
    await this.engine.reconnect(panel.dataset.csrf);
  }
}

// -- Starting ----------------------------------------------------------------

// Says why the panel can't be used and opens the command that does the same.
function unavailable(root, title, text) {
  const slot = root.querySelector("[data-upload-message]");
  const box = element("div", "notice notice-warn");
  box.append(element("strong", "notice-title", title), element("p", "", text));
  slot.replaceChildren(box);
  slot.hidden = false;
  root.querySelector("[data-upload-cli]").open = true;
}

export async function start(root) {
  const command = "Use the command below instead. It does the same.";
  if (typeof WebAssembly === "undefined") {
    unavailable(root, "This browser can't upload files here", `It doesn't support WebAssembly, or a setting turned it off. ${command}`);
    return null;
  }
  try {
    const engineModule = await import(new URL(root.dataset.engine, location.href).href);
    await engineModule.default({ module_or_path: root.dataset.module });
    const engine = await engineModule.Engine.connect(root.dataset.csrf);
    // The version in this module's own address keeps all parts in step.
    const { search } = new URL(import.meta.url);
    const workflow = await import(`./upload-${root.dataset.upload}.js${search}`);
    const Workflow = workflow.default({ Panel, VISIBLE_ROWS, button, bytes, duration, element, paused, plural, pool });
    const panel = new Workflow(root, engineModule, engine);
    root.querySelector("[data-upload-app]").hidden = false;
    panel.render();
    return panel;
  } catch (error) {
    if (error.name === "SignedOut") {
      unavailable(root, "You were signed out", "Sign in again, then reload this page.");
    } else if (error.name === "Unreachable") {
      unavailable(root, "The Hub can't be reached", "Check your connection, then reload this page.");
    } else {
      console.error("upload panel", error);
      unavailable(root, "The upload tool couldn't start", `Reload the page to try again. ${command}`);
    }
    return null;
  }
}

if (typeof document !== "undefined") {
  for (const root of document.querySelectorAll("[data-upload]")) start(root);
}
