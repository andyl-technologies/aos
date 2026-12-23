// Minimal Miniflare launcher for the lean hybrid Worker artifact (`pkgs.aos-hub-worker-dist`).
// Boots real `workerd` over HTTPS with static assets, R2, SQLite Durable Objects,
// KV, and Queues, without any test-only Worker routes or acceptance sockets.
const { readFileSync } = require("node:fs");
const { createRequire } = require("node:module");
const path = require("node:path");

async function main() {
  const [miniflareRoot, configPath] = process.argv.slice(2);
  if (!miniflareRoot || !configPath) {
    throw new Error("usage: aos-hub-hybrid-e2e-worker.cjs <miniflare-root> <config.json>");
  }

  const load = createRequire(
    path.join(miniflareRoot, "lib/node_modules/wrangler/node_modules/hybrid-e2e.cjs"),
  );
  const { Miniflare } = load("miniflare");
  const { certificatePath, privateKeyPath, ...options } = JSON.parse(
    readFileSync(configPath, "utf8"),
  );

  const runtime = new Miniflare({
    ...options,
    modules: true,
    modulesRoot: path.dirname(options.scriptPath),
    modulesRules: [{ type: "CompiledWasm", include: ["**/*.wasm"] }],
    cf: false,
    https: true,
    httpsCert: readFileSync(certificatePath, "utf8"),
    httpsKey: readFileSync(privateKeyPath, "utf8"),
  });

  let closing;
  const stop = () => {
    closing ??= runtime.dispose().catch((error) => {
      console.error(error);
      process.exitCode = 1;
    });
  };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);

  try {
    const url = await runtime.ready;
    console.info("Hybrid Worker ready:", url.href);
  } catch (error) {
    await runtime.dispose().catch(() => {});
    throw error;
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
