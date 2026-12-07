// Controlled provider plus the actual signed Direct producer and queue consumer.
// This development test grants no provider or deployment qualification.
import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { readFile, writeFile, access, rename } from "node:fs/promises";
import { createServer } from "node:net";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";

const [root, dist, tls] = process.argv.slice(2).map(value => resolve(value));
const { Miniflare, Response } = createRequire(import.meta.url)(process.env.AOS_DIRECT_MINIFLARE);
const setup = JSON.parse(await readFile(join(root, "setup.json"), "utf8"));
const b = setup.bootstrap;
// Protected bootstrap JSON is transported as a map. Reconstruct the signed
// Core DTO's declared field order rather than relying on input map order.
const ordered = (value, fields) => Object.fromEntries(fields.map(field => [field, value[field]]));
const credential = value => ordered(value, ["purpose", "credentialId", "generation", "secretVersionRef", "credentialFingerprint"]);
const selector = {
  physicalAuthorityId: b.selector.physicalAuthorityId,
  association: ordered(b.selector.association, ["association_id", "alias_id", "binding_id",
    "binding_stable_id", "binding_resource_version", "binding_write_revision", "binding_prefix"]),
  writeCredential: credential(b.selector.writeCredential), readCredential: credential(b.selector.readCredential),
  presignCredential: credential(b.selector.presignCredential),
};
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const hmac = (key, bytes) => createHmac("sha256", key).update(bytes).digest();
const canonical = value => JSON.stringify(Array.isArray(value) ? value.map(sort)
  : sort(value));
function sort(value) {
  return Array.isArray(value) ? value.map(sort) : value && typeof value === "object"
    ? Object.fromEntries(Object.keys(value).sort().map(key => [key, sort(value[key])])) : value;
}
const digest = value => sha(canonical(value));
const nonce = () => randomBytes(32).toString("hex");
const encode = value => encodeURIComponent(value).replace(/[!'()*]/g,
  byte => `%${byte.charCodeAt(0).toString(16).toUpperCase()}`);
const pause = millis => new Promise(done => setTimeout(done, millis));
const xml = body => new Response(body, { headers: { "content-type": "application/xml" } });
const uploads = new Map(), objects = new Map();
const counters = { signatures: 0, creates: 0, parts: 0, completes: 0, reads: 0, finalWrites: 0 };

// The overload profile replaces the drain checks with a timed two-publisher
// load, so it also accepts a slower provider than the drain profile does.
// The pointers profile is timed in the same way and shares that tolerance.
const queueProfile = process.env.AOS_DIRECT_QUEUE_PROFILE ?? "drain";
assert(["drain", "overload", "pointers"].includes(queueProfile), "unknown AOS_DIRECT_QUEUE_PROFILE");
const overloadProfile = queueProfile !== "drain";

function integerEnvironment(name, fallback, minimum, maximum) {
  const value = Number(process.env[name] ?? fallback);
  assert(Number.isInteger(value) && value >= minimum && value <= maximum, `${name} out of range`);
  return value;
}

// Object bodies share one emulated provider link. Each transfer is charged its
// bytes at the link rate divided among the transfers active when it starts,
// which approximates a slower shared S3 endpoint than the in-memory fixture.
const linkBytesPerSecond = integerEnvironment("AOS_DIRECT_OVERLOAD_LINK_BYTES_PER_SECOND", 0, 0, 2 ** 40);
let linkTransfers = 0;

async function chargeLink(bytes) {
  if (!linkBytesPerSecond || bytes === 0) return;
  linkTransfers++;
  try {
    await pause(Math.ceil(bytes * linkTransfers / linkBytesPerSecond * 1000));
  } finally {
    linkTransfers--;
  }
}

function authenticate(request, url, body) {
  const signature = url.searchParams.get("X-Amz-Signature");
  const credential = url.searchParams.get("X-Amz-Credential")?.split("/");
  const names = url.searchParams.get("X-Amz-SignedHeaders")?.split(";");
  assert(signature && credential?.length === 5 && names?.length);
  assert.equal(credential[0], "fixture-access");
  assert.equal(credential[2], "fixture-region");
  const headers = names.map(name => {
    const value = name === "host" ? url.host : request.headers.get(name);
    assert(value, "required signed provider header absent");
    return `${name}:${value.trim().replace(/\s+/g, " ")}\n`;
  }).join("");
  const query = [...url.searchParams].filter(([key]) => key !== "X-Amz-Signature")
    .map(([key, value]) => [encode(key), encode(value)])
    .sort(([ak, av], [bk, bv]) => ak < bk ? -1 : ak > bk ? 1 : av < bv ? -1 : av > bv ? 1 : 0)
    .map(([key, value]) => `${key}=${value}`).join("&");
  const payload = request.headers.get("x-amz-content-sha256");
  if (payload && payload !== "UNSIGNED-PAYLOAD") assert.equal(payload, sha(body));
  const canonicalRequest = [request.method, url.pathname, query, headers, names.join(";"), "UNSIGNED-PAYLOAD"].join("\n");
  const signed = ["AWS4-HMAC-SHA256", url.searchParams.get("X-Amz-Date"),
    credential.slice(1).join("/"), sha(canonicalRequest)].join("\n");
  const key = hmac(hmac(hmac(hmac("AWS4fixture-secret", credential[1]), credential[2]), "s3"), "aws4_request");
  assert.equal(hmac(key, signed).toString("hex"), signature, "actual provider SigV4 differs");
  counters.signatures++;
}

async function provider(request) {
  const url = new URL(request.url);
  assert.equal(url.origin, "https://s3.fleet.test");
  const body = Buffer.from(await request.arrayBuffer());
  assert(body.length <= 16 * 1024 * 1024);
  authenticate(request, url, body);
  const latency = Number(process.env.AOS_DIRECT_QUEUE_PROVIDER_MILLIS ?? 0);
  assert(Number.isInteger(latency) && latency >= 0 && latency <= (overloadProfile ? 5000 : 250));
  if (latency) await pause(latency);
  await chargeLink(body.length);
  const key = decodeURIComponent(url.pathname.replace(/^\/fixture-bucket\//, ""));
  if (!key.startsWith(b.staging_prefix + "/")) return finalKey(request, url, key, body);
  if (request.method === "POST" && url.searchParams.has("uploads")) {
    const id = nonce();
    uploads.set(id, { key, parts: new Map(), closed: false });
    counters.creates++;
    return xml(`<InitiateMultipartUploadResult><Bucket>fixture-bucket</Bucket><Key>${key}</Key><UploadId>${id}</UploadId></InitiateMultipartUploadResult>`);
  }
  const id = url.searchParams.get("uploadId"), upload = uploads.get(id);
  if (upload) {
    assert.equal(upload.key, key);
    assert(!upload.closed, "closed UploadId used again");
    if (request.method === "PUT") {
      const number = Number(url.searchParams.get("partNumber"));
      assert(number > 0 && number <= 10000);
      assert.equal(request.headers.get("content-md5"), createHash("md5").update(body).digest("base64"));
      const etag = `"${sha(body)}"`;
      upload.parts.set(number, { body, etag });
      counters.parts++;
      return new Response(null, { headers: { etag } });
    }
    if (request.method === "POST") {
      const selected = [...body.toString().matchAll(/<Part><PartNumber>(\d+)<\/PartNumber><ETag>(.*?)<\/ETag><\/Part>/g)];
      assert(selected.length > 0 && selected.length === upload.parts.size);
      const bytes = Buffer.concat(selected.map(([, number, etag]) => {
        const part = upload.parts.get(Number(number));
        assert(part && etag.replaceAll("&quot;", '"') === part.etag);
        return part.body;
      }));
      const etag = `"${sha(bytes)}"`;
      objects.set(key, { bytes, etag });
      upload.closed = true;
      counters.completes++;
      return xml(`<CompleteMultipartUploadResult><Location>https://s3.fleet.test/fixture-bucket/${key}</Location><Bucket>fixture-bucket</Bucket><Key>${key}</Key><ETag>${etag}</ETag></CompleteMultipartUploadResult>`);
    }
  }
  if (request.method === "GET" || request.method === "HEAD") {
    const object = objects.get(key);
    if (!object) return new Response(null, { status: 404 });
    assert.equal(request.headers.get("if-match"), object.etag);
    counters.reads++;
    if (request.method === "GET") await chargeLink(object.bytes.length);
    return new Response(request.method === "HEAD" ? null : object.bytes,
      { headers: { etag: object.etag, "content-length": String(object.bytes.length) } });
  }
  throw new Error("unexpected provider operation");
}

// Final keys of the fixture placement accept only the inline pointer protocol:
// a whole-object PUT conditional on the destination identity and bound to its
// SHA-256 checksum, and a HEAD that reports the retained checksum. Latency and
// link emulation have already been charged by the caller.
function finalKey(request, url, key, body) {
  const prefix = b.selector.association.binding_prefix;
  assert(!prefix || key.startsWith(prefix + "/"), "provider escaped fixture placement");
  assert(!url.searchParams.has("uploadId") && !url.searchParams.has("uploads"),
    "final keys accept no multipart operation");
  const object = objects.get(key);
  if (request.method === "PUT") {
    const absent = request.headers.get("if-none-match");
    const match = request.headers.get("if-match");
    assert((absent === "*") !== (match !== null), "final-key PUT must carry one destination condition");
    if (absent === "*" ? object : object?.etag !== match) {
      return new Response(null, { status: 412 });
    }
    const checksum = request.headers.get("x-amz-checksum-sha256");
    assert(checksum, "final-key PUT must carry its SHA-256 checksum");
    if (createHash("sha256").update(body).digest("base64") !== checksum) {
      return new Response("<Error><Code>BadDigest</Code></Error>",
        { status: 400, headers: { "content-type": "application/xml" } });
    }
    const etag = `"${createHash("md5").update(body).digest("hex")}"`;
    objects.set(key, { bytes: body, etag, checksum });
    counters.finalWrites++;
    return new Response(null, { headers: { etag, "x-amz-checksum-sha256": checksum } });
  }
  if (request.method === "HEAD" && request.headers.get("x-amz-checksum-mode") === "ENABLED") {
    if (!object) return new Response(null, { status: 404 });
    counters.reads++;
    return new Response(null, { headers: {
      etag: object.etag, "content-length": String(object.bytes.length),
      ...(object.checksum ? { "x-amz-checksum-sha256": object.checksum } : {}),
    } });
  }
  throw new Error("unexpected final-key provider operation");
}

// The fleet issuer is Native with PostgreSQL, whose replies slow under load;
// the in-process fixture issuer answers in about a millisecond.
const issuerMillis = integerEnvironment("AOS_DIRECT_OVERLOAD_ISSUER_MILLIS", 0, 0, 5000);

async function forwardIssuer(request) {
  if (issuerMillis) await pause(issuerMillis);
  try {
    // Node computes transport framing for the exact forwarded bytes.
    const headers = Object.fromEntries([...request.headers].filter(([name]) =>
      !["content-length", "transfer-encoding", "host"].includes(name)));
    const reply = await fetch(new URL(new URL(request.url).pathname, setup.issuer), {
      method: request.method,
      headers,
      body: Buffer.from(await request.arrayBuffer()),
    });
    const bytes = Buffer.from(await reply.arrayBuffer());
    if (reply.status !== 200) {
      await writeFile(join(root, "issuer-refusal.private.json"), JSON.stringify({
        status: reply.status, body: bytes.toString(),
      }), { mode: 0o600 });
    }
    return new Response(bytes, {
      status: reply.status, headers: Object.fromEntries(reply.headers),
    });
  } catch (error) {
    await writeFile(join(root, "issuer-handler-error.private.txt"),
      String(error.stack) + "\nCAUSE: " + String(error.cause?.stack), { mode: 0o600 });
    throw error;
  }
}

const reserve = createServer();
await new Promise(done => reserve.listen(0, "127.0.0.1", done));
const port = reserve.address().port;
await new Promise(done => reserve.close(done));
const origin = `https://localhost:${port}`;
const source = process.env.AOS_COPY_PROVIDER_SOURCE_DIGEST;
assert(/^[a-f0-9]{64}$/.test(source));
const version = `emulated-${source}`;
// One isolate's object and provider pools share this size. Bulk verification
// may hold at most half of it, rounded up (direct_bulk_class_limit).
const capacity = Number(process.env.AOS_DIRECT_QUEUE_CAPACITY ?? 3);
assert(Number.isInteger(capacity) && capacity >= 2 && capacity <= 32);
const bulkCapacity = capacity - Math.max(1, Math.floor(capacity / 2));
const journalKey = "queue-journal-private-key-at-least-thirty-two-bytes";
const controlKey = "queue-control-private-key-at-least-thirty-two-bytes";
const policy = { policyId: "controlled-provider-policy", policyDigest: "6".repeat(64), namespace: b.staging_prefix };
const objectConfig = {
  version: 1, guard_namespace_id: b.publication.authority.guard_namespace_id,
  executor_identity: b.issuer_installation.executor_identity,
  issuer_key_id: b.issuer_key_id, issuer_public_key: b.issuer_public_key,
  timing_profile: b.timing_profile, clock_uncertainty: b.clock_uncertainty,
  aliases: b.publication.aliases, cohorts: [b.write_cohort, b.read_cohort], publications: [b.publication],
};
const domain = {
  issuer_installation: b.issuer_installation, publication: b.publication,
  write_cohort: b.write_cohort, read_cohort: b.read_cohort,
  write_credential: b.selector.writeCredential, read_credential: b.selector.readCredential,
  presign_credential: b.selector.presignCredential, private_stage_policy: policy,
  staging_prefix: b.staging_prefix, checksum_algorithm: "md5", maximum_grant_lifetime: "30",
  provider_contract: { contract_id: "emulated-controlled-provider-development-only", evidence_digest: "7".repeat(64),
    private_completed_stage: true, completed_upload_id_rejects_late_parts: true,
    multipart_abort_closes_upload_id: true, multipart_copy_from_immutable_source: true,
    upload_part_checksum_enforced: true, conditional_put_enforced: true },
};
// The accepted runtime requires one clock: an accepted external profile must
// carry the Direct clock uncertainty. Pointer runs (both modes, so they stay
// comparable) take the bootstrap's; the other profiles keep their one second.
const directClock = queueProfile === "pointers" ? Number(b.clock_uncertainty) : 1;
// DirectClockPolicy::commitment over its canonical encoding.
const clockCommitment = seconds => sha(JSON.stringify(["aos.direct-upload.clock-policy.v1",
  { version: 1, mode: "bounded_utc", uncertaintySeconds: String(seconds) }]));
assert.equal(clockCommitment(1), "39b56754e1529d7090138c9798df5b4c045338cce500548f095a08220f7bfe40");
const bindings = {
  HUB_TOPOLOGY: "hybrid", HUB_DEPLOYMENT_ID: b.deployment_id,
  HUB_STORAGE_WORK_KEY: setup.application, HUB_AUTHORITY_RENEWAL_KEY: setup.renewal,
  HUB_EXTERNAL_OBJECT_GUARD_KEY: "queue-object-guard-private-key-at-least-thirty-two-bytes",
  HUB_EXTERNAL_STAGE_KEY: "queue-stage-private-key-at-least-thirty-two-bytes",
  HUB_EXTERNAL_OBJECT_CONSUMER: JSON.stringify(objectConfig),
  HUB_EXTERNAL_STAGING_CONSUMER: JSON.stringify({ version: 1, domains: [domain] }),
  HUB_DIRECT_UPLOAD_PUBLIC_ORIGIN: origin, HUB_DIRECT_UPLOAD_MANAGED_R2: "false",
  HUB_DIRECT_UPLOAD_QUALIFICATION_ENABLED: "true",
  HUB_DIRECT_UPLOAD_CONFORMANCE_KEY: controlKey, HUB_DIRECT_UPLOAD_JOURNAL_KEY: journalKey,
  // Inline guard turns sign and verify with an independent guard key, and
  // trust only the test-generated acceptance key that the Rust test holds.
  HUB_DIRECT_UPLOAD_GUARD_KEY: "queue-direct-guard-private-key-at-least-thirty-two-bytes",
  HUB_DIRECT_UPLOAD_QUALIFICATION_PUBLIC_KEY: setup.acceptancePublicKey,
  HUB_DIRECT_UPLOAD_CLOCK_MODE: "bounded_utc", HUB_DIRECT_UPLOAD_CLOCK_UNCERTAINTY_SECONDS: String(directClock),
  HUB_DIRECT_UPLOAD_CLOCK_QUALIFICATION: clockCommitment(directClock),
  HUB_DIRECT_VERIFY_BULK_NAME: "queue-bulk", HUB_DIRECT_VERIFY_METADATA_NAME: "queue-metadata",
  HUB_DIRECT_VERIFY_BULK_MAX_BATCH_SIZE: String(bulkCapacity),
  HUB_DIRECT_VERIFY_METADATA_MAX_BATCH_SIZE: String(capacity),
  HUB_DIRECT_VERIFY_BULK_MAX_CONCURRENT_INVOCATIONS: "unsupported",
  HUB_DIRECT_VERIFY_METADATA_MAX_CONCURRENT_INVOCATIONS: "unsupported",
  HUB_DIRECT_VERIFY_MAX_PARALLEL_OBJECTS: String(capacity),
  HUB_DIRECT_QUALIFY_MAX_PROVIDER_REQUESTS: String(capacity),
  HUB_DIRECT_QUALIFY_MAX_OBJECT_BYTES: "16777216",
  HUB_PROVIDER_CAPACITY_POLICY: JSON.stringify({ version: 1, deployment_id: b.deployment_id,
    source_digest: source, script_version: version, maximum_provider_requests: capacity }),
};
const durableObjects = Object.fromEntries([
  ["HYBRID_OBJECT_GUARD", "HybridObjectGuard"], ["HYBRID_BINDING_STATE", "HybridBindingState"],
  ["HYBRID_AUTHORITY_STATE", "HybridAuthorityState"], ["EXTERNAL_OBJECT_GUARD", "ExternalObjectGuard"],
  ["HYBRID_DIRECT_UPLOAD", "HybridDirectUpload"],
].map(([name, className]) => [name, { className, useSQLite: true }]));
const runtime = new Miniflare({
  rootPath: root,
  scriptPath: join(dist, "shim.mjs"), modulesRoot: dist, modules: true,
  modulesRules: [{ type: "CompiledWasm", include: ["**/*.wasm"], fallthrough: true }],
  compatibilityDate: "2024-09-23", compatibilityFlags: ["nodejs_compat", "enable_request_signal"],
  host: "127.0.0.1", port, cf: false, https: true,
  httpsCert: await readFile(join(tls, "hub-hybrid-fleet-server.crt"), "utf8"),
  httpsKey: await readFile(join(tls, "hub-hybrid-fleet-server.key"), "utf8"),
  durableObjects, durableObjectsPersist: join(root, "state"), bindings,
  kvNamespaces: ["HUB_DIRECT_UPLOAD_ACCEPTANCE"],
  queueProducers: { HUB_DIRECT_VERIFY_BULK: "queue-bulk", HUB_DIRECT_VERIFY_METADATA: "queue-metadata" },
  queueConsumers: { "queue-bulk": { maxBatchSize: bulkCapacity, maxBatchTimeout: 0 },
    "queue-metadata": { maxBatchSize: capacity, maxBatchTimeout: 0 } },
  serviceBindings: { HUB_AUTHORITY_ISSUER: forwardIssuer },
  outboundService: provider,
});

let runId;
const mac = (domain, body) => createHmac("sha256", controlKey).update("aos-storage-work-v1\0").update(domain).update(body).digest("hex");
// Each control normally opens its own 30-second foreground window. A caller
// may instead pass one shared window end, as a multi-phase Complete does.
async function control(action, selectedRun = runId, expiresAt = Math.floor(Date.now() / 1000) + 30) {
  const request = { version: 1, runId: selectedRun, nonce: nonce(), sourceDigest: source, scriptVersion: version,
    expiresAt: String(expiresAt), action };
  const body = JSON.stringify(request);
  const response = await runtime.dispatchFetch(origin + "/_internal/storage/direct-upload-qualification", {
    method: "POST", body, headers: { "x-aos-direct-qualification-signature": mac("aos.direct-upload.qualification-request.v1\0", body) },
  });
  const bytes = await response.text();
  if (response.status !== 200) {
    await writeFile(join(root, "control-refusal.private.json"), JSON.stringify({
      action: action.kind, status: response.status,
      authenticated: response.headers.has("x-aos-direct-qualification-signature"), body: bytes,
    }), { mode: 0o600 });
  }
  assert.equal(response.status, 200, `control ${action.kind} refused`);
  assert.equal(response.headers.get("x-aos-direct-qualification-signature"), mac("aos.direct-upload.qualification-reply.v1\0", bytes), "control reply signature differs");
  const reply = JSON.parse(bytes);
  assert.equal(reply.nonce, request.nonce);
  assert.equal(reply.requestSha256, sha(body));
  return reply.result;
}

async function run() {
  runId = nonce();
  const count = Number(process.env.AOS_DIRECT_QUEUE_OBJECTS ?? 24);
  assert(Number.isInteger(count) && count >= 3 && count <= 32);
  const bulkCount = Number(process.env.AOS_DIRECT_QUEUE_BULK_OBJECTS ?? 0);
  assert(Number.isInteger(bulkCount) && bulkCount >= 0 && bulkCount < count);
  const sources = Array.from({ length: count }, (_, index) => {
    const body = Buffer.from(`StorePath: /nix/store/${"0".repeat(32)}-queue-${index}\nURL: nar/queue-${index}.nar\nCompression: none\nFileHash: sha256:${"0".repeat(52)}\nFileSize: 1\nNarHash: sha256:${"0".repeat(52)}\nNarSize: 1\nReferences: \n`);
    return { body, objectId: nonce(), byteSize: String(body.length), expectedSha256: sha(body), partSize: "8388608", metadata: index >= bulkCount };
  });
  const started = Date.now();
  await control({ kind: "start", provider: { kind: "external", selector }, objects: sources.map(({ body, ...plan }) => plan) });
  async function stage(object, selectedRun = runId) {
    const objectId = object.objectId;
    await control({ kind: "begin", objectId }, selectedRun);
    const part = { partNumber: 1, offset: "0", byteSize: object.byteSize, sha256: object.expectedSha256,
      checksum: { algorithm: "md5", value: createHash("md5").update(object.body).digest("base64") } };
    const { grants } = await control({ kind: "grant", objectId, parts: [part] }, selectedRun);
    assert.equal(grants.length, 1);
    const grant = grants[0];
    const uploaded = await provider(new Request(grant.url, { method: "PUT", body: object.body,
      headers: Object.fromEntries(grant.requiredHeaders.map(({ name, value }) => [name, value])) }));
    assert.equal(uploaded.status, 200);
    const fields = ["placementId", "placementFingerprint", "placementResourceVersion", "writeSpecVersion", "bindingId",
      "bindingResourceVersion", "bindingWriteRevision", "profileFingerprint", "privatePolicyDigest", "checksumAlgorithm"];
    await control({ kind: "report", objectId, reports: [{
      session: { sessionId: grant.sessionId, logicalFingerprint: grant.logicalFingerprint },
      placement: Object.fromEntries(fields.map(field => [field, grant.placement[field]])),
      operationId: digest([objectId, "report", 1]), grantId: grant.grantId, grantRevision: grant.grantRevision,
      observed: { part, etag: uploaded.headers.get("etag") },
    }] }, selectedRun);
    await control({ kind: "close", objectId, deferEnqueue: true }, selectedRun);
  }
  for (const object of sources) await stage(object);
  const queued = Date.now();
  await control({ kind: "enqueue", objectIds: sources.map(item => item.objectId) });
  const foregroundRounds = Number(process.env.AOS_DIRECT_QUEUE_FOREGROUND_ROUNDS ?? 0);
  assert(Number.isInteger(foregroundRounds) && foregroundRounds >= 0 && foregroundRounds <= 16);
  const foregroundCount = Number(process.env.AOS_DIRECT_QUEUE_FOREGROUND_OBJECTS ?? count);
  assert(Number.isInteger(foregroundCount) && foregroundCount >= 1 && foregroundCount <= 64);
  const foregroundStarted = Date.now();
  const foreground = (async () => {
    for (let round = 0; round < foregroundRounds; round++) {
      await Promise.all(Array.from({length: foregroundCount}, (_, index) => sources[index % sources.length]).map(async object => {
        const selectedRun = nonce();
        const plan = {...object, objectId: nonce()};
        const {body, ...wirePlan} = plan;
        await control({kind: "start", provider: {kind: "external", selector}, objects: [wirePlan]}, selectedRun);
        await stage(plan, selectedRun);
      }));
    }
  })();
  const deadline = queued + 60000;
  let status;
  do {
    status = await control({ kind: "status" });
    if (status.objects.every(item => item.verified)) break;
    await pause(100);
  } while (Date.now() < deadline);
  const drained = Date.now();
  await foreground;
  const rows = [];
  for (const { objectId, expectedSha256, byteSize, metadata } of sources) {
    const page = await control({ kind: "inspect", objectId, afterAttempt: 0 });
    const receipt = page.attempts[0]?.receipt;
    if (receipt) {
      assert.equal(receipt.verificationReplayed, false);
      assert.equal(receipt.proof.sha256, expectedSha256);
      assert.equal(receipt.proof.byte_size, byteSize);
      assert.equal(receipt.providerAfter.maximum, capacity);
      assert(receipt.providerAfter.peakActive <= capacity, "verification exceeded the provider request bound");
      assert.equal(receipt.queueName, metadata ? "queue-metadata" : "queue-bulk");
      assert(receipt.objects.aggregateActive <= capacity && receipt.objects.bulkActive <= bulkCapacity);
      rows.push({ peakProviderRequests: receipt.providerAfter.peakActive, waitMillis: Number(receipt.attempt.startedAtMillis) - Number(receipt.queuedAtMillis),
        activeMillis: Number(receipt.finishedAtMillis) - Number(receipt.attempt.startedAtMillis),
        metadata, bulkActive: receipt.objects.bulkActive });
    }
  }
  const verified = status.objects.filter(item => item.verified).length;
  await writeFile(join(root, "queue-summary.json"), JSON.stringify({
    capacity, bulkCapacity, objects: count, bulkObjects: bulkCount, metadataObjects: count - bulkCount,
    verified, uploadMillis: queued - started, drainMillis: drained - queued,
    foregroundRounds, foregroundCount, foregroundMillis: Date.now() - foregroundStarted, rows, counters,
    scope: "controlled-provider-production-verification-path-no-runtime-acceptance",
  }, null, 2), { mode: 0o600 });
  assert.equal(verified, count, "verification queue did not drain within sixty seconds");
  assert.equal(rows.length, count, "fresh positively verified queue receipts absent");
  if (foregroundRounds && foregroundCount === 64) {
    assert(Math.max(...rows.map(row => row.waitMillis)) < 8000,
      "foreground fanout delayed the verification queue beyond eight seconds");
    assert(Math.max(...rows.map(row => row.waitMillis + row.activeMillis)) < 10000,
      "cross-queue object contention delayed verification beyond ten seconds");
  }
  if (bulkCount) assert(rows.some(row => row.metadata && row.bulkActive > 0),
    "metadata did not enter verification during bulk work");
  assert.equal(counters.completes, count + foregroundRounds * foregroundCount);
  assert(counters.reads >= bulkCount + (count - bulkCount) * 2,
    "original integrity or metadata semantic source reads absent");
}

const narinfoBody = name => Buffer.from(`StorePath: /nix/store/${"0".repeat(32)}-${name}\nURL: nar/${name}.nar\nCompression: none\nFileHash: sha256:${"0".repeat(52)}\nFileSize: 1\nNarHash: sha256:${"0".repeat(52)}\nNarSize: 1\nReferences: \n`);

// Splits each shared body into its provider parts. `role` is content,
// metadata (a narinfo) or pointer (a Visibility pointer with a non-narinfo key).
function objectKinds(partBytes, entries) {
  return Object.fromEntries(entries.map(([name, body, role]) => {
    const parts = [];
    for (let offset = 0; offset < body.length; offset += partBytes) {
      const bytes = body.subarray(offset, Math.min(body.length, offset + partBytes));
      parts.push({ bytes, wire: { partNumber: parts.length + 1, offset: String(offset), byteSize: String(bytes.length),
        sha256: sha(bytes), checksum: { algorithm: "md5", value: createHash("md5").update(bytes).digest("base64") } } });
    }
    return [name, { body, role, parts, expectedSha256: sha(body) }];
  }));
}

// Timed one-object runs shared by the overload and pointer profiles. Every
// control is recorded as a row; failures are recorded and rethrown.
function stager(rows, elapsed, kinds, partBytes) {
  async function timedControl(publisher, kind, action, selectedRun, expiresAt) {
    const at = elapsed();
    try {
      const result = await control(action, selectedRun, expiresAt);
      rows.push({ at, publisher, kind, action: action.kind, millis: elapsed() - at, ok: true });
      return result;
    } catch (error) {
      rows.push({ at, publisher, kind, action: action.kind, millis: elapsed() - at, ok: false });
      throw error;
    }
  }

  // A missing window end gives every control its own fresh window.
  async function stageObject(publisher, kind, expiresAt) {
    const { body, role, parts, expectedSha256 } = kinds[kind];
    const selectedRun = nonce();
    const objectId = nonce();
    // Field order and the omitted false pointer flag match the canonical control.
    const plan = { objectId, byteSize: String(body.length), expectedSha256, partSize: String(partBytes),
      metadata: role === "metadata", ...(role === "pointer" ? { pointer: true } : {}) };
    await timedControl(publisher, kind, { kind: "start", provider: { kind: "external", selector }, objects: [plan] }, selectedRun, expiresAt);
    await timedControl(publisher, kind, { kind: "begin", objectId }, selectedRun, expiresAt);
    const { grants } = await timedControl(publisher, kind,
      { kind: "grant", objectId, parts: parts.map(part => part.wire) }, selectedRun, expiresAt);
    assert.equal(grants.length, parts.length);

    // The client uploads every part of one object concurrently, as B does.
    const uploaded = await Promise.all(grants.map(async (grant, index) => {
      const response = await provider(new Request(grant.url, { method: "PUT", body: parts[index].bytes,
        headers: Object.fromEntries(grant.requiredHeaders.map(({ name, value }) => [name, value])) }));
      assert.equal(response.status, 200);
      return response.headers.get("etag");
    }));
    const fields = ["placementId", "placementFingerprint", "placementResourceVersion", "writeSpecVersion", "bindingId",
      "bindingResourceVersion", "bindingWriteRevision", "profileFingerprint", "privatePolicyDigest", "checksumAlgorithm"];
    await timedControl(publisher, kind, { kind: "report", objectId, reports: grants.map((grant, index) => ({
      session: { sessionId: grant.sessionId, logicalFingerprint: grant.logicalFingerprint },
      placement: Object.fromEntries(fields.map(field => [field, grant.placement[field]])),
      operationId: digest([objectId, "report", index + 1]), grantId: grant.grantId, grantRevision: grant.grantRevision,
      observed: { part: parts[index].wire, etag: uploaded[index] },
    })) }, selectedRun, expiresAt);
    // Canonical controls spell every field, including the default.
    await timedControl(publisher, kind, { kind: "close", objectId, deferEnqueue: false }, selectedRun, expiresAt);
    return { runId: selectedRun, objectId };
  }

  return { stageObject, timedControl };
}

// Two concurrent publishers against one isolate, shaped like the hybrid fleet.
//
// Publisher A runs many pipelines of small metadata objects with occasional
// single-part Content; publisher B joins later with multipart Content whose
// parts upload in parallel. Every object is its own run, so each control is a
// separate request with its own fixed foreground window, as public batches
// are. Each pipeline stages begin -> grant -> provider PUTs -> report -> close
// (Complete of the private stage) and enqueues verification. Failures are
// recorded rather than thrown so the report can show where waits expire.
async function overload() {
  const seconds = integerEnvironment("AOS_DIRECT_OVERLOAD_SECONDS", 240, 10, 1800);
  const secondStart = integerEnvironment("AOS_DIRECT_OVERLOAD_B_START_SECONDS", 60, 0, 1800);
  const aPipelines = integerEnvironment("AOS_DIRECT_OVERLOAD_A_PIPELINES", 64, 0, 256);
  const aContentPercent = integerEnvironment("AOS_DIRECT_OVERLOAD_A_CONTENT_PERCENT", 5, 0, 100);
  const aContentBytes = integerEnvironment("AOS_DIRECT_OVERLOAD_A_CONTENT_BYTES", 4 * 1024 * 1024, 1, 5 * 1024 * 1024);
  const aChains = integerEnvironment("AOS_DIRECT_OVERLOAD_A_CHAINS", 2, 0, 64);
  const bChains = integerEnvironment("AOS_DIRECT_OVERLOAD_B_CHAINS", 2, 0, 64);
  const chainObjects = integerEnvironment("AOS_DIRECT_OVERLOAD_CHAIN_OBJECTS", 2, 1, 16);
  const bPipelines = integerEnvironment("AOS_DIRECT_OVERLOAD_B_PIPELINES", 8, 0, 64);
  const bContentBytes = integerEnvironment("AOS_DIRECT_OVERLOAD_B_CONTENT_BYTES", 16 * 1024 * 1024, 1, 16 * 1024 * 1024);
  const partBytes = 5 * 1024 * 1024;
  const started = Date.now();
  const elapsed = () => Date.now() - started;

  // Bodies are shared per kind; every object still has its own identity and key.
  const kinds = objectKinds(partBytes, [
    ["metadata", narinfoBody("overload"), "metadata"], ["smallContent", randomBytes(aContentBytes), "content"],
    ["largeContent", randomBytes(bContentBytes), "content"],
  ]);

  const rows = [];
  const { stageObject } = stager(rows, elapsed, kinds, partBytes);

  // A completion chain passes several foreground provider acquisitions and
  // journal turns inside one fixed window, like Complete's reserve, promote
  // copies and commit. Its expiry is the analogue of a refused Complete.
  async function chain(publisher) {
    const at = elapsed();
    const expiresAt = Math.floor(Date.now() / 1000) + 30;
    try {
      for (let index = 0; index < chainObjects; index++) await stageObject(publisher, "metadata", expiresAt);
      rows.push({ at, publisher, kind: "metadata", action: "chain", millis: elapsed() - at, ok: true });
    } catch {
      rows.push({ at, publisher, kind: "metadata", action: "chain", millis: elapsed() - at, ok: false });
      throw new Error("completion chain window expired");
    }
  }

  async function pipeline(publisher, choose) {
    while (elapsed() < seconds * 1000) {
      try {
        const kind = choose();
        await (kind === "chain" ? chain(publisher) : stageObject(publisher, kind));
      } catch {
        // The failed control is already recorded; back off as a client retry would.
        await pause(1000);
      }
    }
  }

  // Worker log lines carry no clock. These anchors let the report bucket them.
  const ticker = setInterval(() => console.log(`direct_overload_tick elapsed_millis=${elapsed()}`), 1000);
  try {
    // Chains stand for the background completion page and final barrier.
    const a = [
      ...Array.from({ length: aPipelines }, () => pipeline("A",
        () => Math.random() * 100 < aContentPercent ? "smallContent" : "metadata")),
      ...Array.from({ length: aChains }, () => pipeline("A", () => "chain")),
    ];
    const b = (async () => {
      await pause(secondStart * 1000);
      await Promise.all([
        ...Array.from({ length: bPipelines }, () => pipeline("B", () => "largeContent")),
        ...Array.from({ length: bChains }, () => pipeline("B", () => "chain")),
      ]);
    })();
    await Promise.all([...a, b]);
  } finally {
    clearInterval(ticker);
  }
  console.log(`direct_overload_tick elapsed_millis=${elapsed()}`);
  await writeFile(join(root, "overload-summary.json"), JSON.stringify({
    capacity, bulkCapacity, seconds, secondStart, aPipelines, aContentPercent, aContentBytes, aChains,
    bPipelines, bContentBytes, bChains, chainObjects,
    providerMillis: Number(process.env.AOS_DIRECT_QUEUE_PROVIDER_MILLIS ?? 0), linkBytesPerSecond, issuerMillis,
    counters, rows,
    scope: "controlled-provider-overload-development-only",
  }), { mode: 0o600 });
}

// Installs a test-signed acceptance of this emulated Worker for inline turns.
//
// Inline guard turns load the accepted runtime exactly as hosted ones do. The
// Worker's own resolution of the external fixture profile is read from one
// isolated start; the Rust test signs those facts with a key whose public half
// is already a binding, and the artifact is installed where the Worker reads it.
async function acceptRuntime(pointerPlan) {
  const { original } = await control({ kind: "start", provider: { kind: "external", selector },
    objects: [pointerPlan] }, nonce());
  assert.equal(original.material.kind, "external");
  const request = {
    deploymentId: b.deployment_id, publicOrigin: origin, sourceDigest: source, scriptVersion: version,
    capacity, clockUncertainty: directClock, maximumObjectBytes: Number(bindings.HUB_DIRECT_QUALIFY_MAX_OBJECT_BYTES),
    bulkQueueName: bindings.HUB_DIRECT_VERIFY_BULK_NAME, metadataQueueName: bindings.HUB_DIRECT_VERIFY_METADATA_NAME,
    profile: original.material.profile,
  };
  await writeFile(join(root, "acceptance-request.pending"), JSON.stringify(request), { mode: 0o600 });
  await rename(join(root, "acceptance-request.pending"), join(root, "acceptance-request.json"));

  const deadline = Date.now() + 30000;
  let artifact;
  while (!artifact) {
    try {
      artifact = await readFile(join(root, "acceptance.json"), "utf8");
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      assert(Date.now() < deadline, "test-signed acceptance absent");
      await pause(25);
    }
  }
  const key = `aos.direct-upload.acceptance.v1/${b.deployment_id}/${source}/${version}`;
  await (await runtime.getKVNamespace("HUB_DIRECT_UPLOAD_ACCEPTANCE")).put(key, artifact);
}

// Timed Visibility pointer publication, optionally beside B-style Content.
//
// Staged: every pointer is its own run through the isolated qualification
// route: start -> begin -> grant -> provider PUT -> report -> close, which
// freezes the private stage and enqueues verification on the metadata queue.
// It ends there, without the guard Baseline, Promote and Commit turns.
//
// Inline: each control publishes a batch of fresh pointers through the
// broker's own selection and bounded guard turns, each one conditional PUT
// with its SHA-256 checksum, under a test-signed acceptance. The fixture
// mints the admissions and permissions Native's InlineAuthorize would return
// and receives the receipts InlineCommit would record; Native SQL is absent.
async function pointers() {
  const mode = process.env.AOS_DIRECT_POINTER_MODE ?? "staged";
  assert(["staged", "inline"].includes(mode), "unknown AOS_DIRECT_POINTER_MODE");
  const seconds = integerEnvironment("AOS_DIRECT_POINTER_SECONDS", 180, 10, 1800);
  const pipelines = integerEnvironment("AOS_DIRECT_POINTER_PIPELINES", 16, 1, 256);
  const pointerBytes = integerEnvironment("AOS_DIRECT_POINTER_BYTES", 120, 60, 200);
  const batchSize = integerEnvironment("AOS_DIRECT_POINTER_BATCH", 16, 1, 64);
  const contentPipelines = integerEnvironment("AOS_DIRECT_POINTER_CONTENT_PIPELINES", 0, 0, 64);
  const contentBytes = integerEnvironment("AOS_DIRECT_POINTER_CONTENT_BYTES", 16 * 1024 * 1024, 1, 16 * 1024 * 1024);
  const evidenceSamples = integerEnvironment("AOS_DIRECT_POINTER_EVIDENCE_SAMPLES", 32, 1, 128);
  const partBytes = 5 * 1024 * 1024;

  // A channel-style JSON pointer padded to the requested size.
  const pointer = Buffer.from(JSON.stringify({ channel: "stable", release: "0".repeat(64) }));
  const body = Buffer.concat([pointer, Buffer.alloc(Math.max(0, pointerBytes - pointer.length), 0x20)]);
  const kinds = objectKinds(partBytes, [["pointer", body, "pointer"],
    ...(contentPipelines ? [["largeContent", randomBytes(contentBytes), "content"]] : [])]);
  // Field order matches the canonical inline pointer control.
  const wirePointer = () => ({ objectId: nonce(), byteSize: String(body.length),
    expectedSha256: sha(body), body: body.toString("base64") });
  if (mode === "inline") {
    const { objectId, byteSize, expectedSha256 } = wirePointer();
    await acceptRuntime({ objectId, byteSize, expectedSha256, partSize: "8388608", metadata: false, pointer: true });
  }

  const started = Date.now();
  const elapsed = () => Date.now() - started;
  const rows = [];
  const committed = [];
  const evidence = [];
  const { stageObject, timedControl } = stager(rows, elapsed, kinds, partBytes);

  // One inline control per batch; every pointer of it gets its own row.
  async function inlineBatch() {
    const batch = Array.from({ length: batchSize }, wirePointer);
    const at = elapsed();
    let result;
    try {
      result = await timedControl("P", "pointer", { kind: "inline",
        provider: { kind: "external", selector }, pointers: batch }, nonce());
    } catch (error) {
      // A refused control publishes none of its pointers.
      for (const _ of batch) {
        rows.push({ at, publisher: "P", kind: "pointer", action: "pointer", millis: elapsed() - at, ok: false });
      }
      throw error;
    }
    const millis = elapsed() - at;
    const applied = new Set(result.applied.map(item => item.objectId));
    const codes = new Map(result.refused.map(item => [item.objectId, item.code]));
    for (const { objectId } of batch) {
      rows.push({ at, publisher: "P", kind: "pointer", action: "pointer", millis, ok: applied.has(objectId),
        ...(codes.has(objectId) ? { code: codes.get(objectId) } : {}) });
    }

    // The interval brackets this batch's guard turns in the same isolate, so
    // its dispatches include at least this batch's own provider writes.
    const { providerBefore: before, providerAfter: after } = result;
    assert.equal(after.maximum, capacity);
    assert.equal(after.isolateId, before.isolateId, "provider observations span isolates");
    assert(after.peakActive <= capacity, "inline publication exceeded the provider request bound");
    assert(Number(after.dispatches) - Number(before.dispatches) >= applied.size,
      "inline provider writes were not observed in the capacity pool");
    evidence.push({ peakProviderRequests: after.peakActive, publishMillis: Number(result.publishMillis),
      applied: applied.size });
    if (applied.size !== batch.length) throw new Error("inline pointers refused");
  }

  // One row per whole object; its controls are recorded separately.
  async function pipeline(publisher, kind) {
    const inline = kind === "pointer" && mode === "inline";
    const action = kind === "pointer" ? "pointer" : "object";
    while (elapsed() < seconds * 1000) {
      const at = elapsed();
      try {
        if (inline) {
          await inlineBatch();
          continue;
        }
        const run = await stageObject(publisher, kind);
        rows.push({ at, publisher, kind, action, millis: elapsed() - at, ok: true });
        if (kind === "pointer") committed.push(run);
      } catch {
        // Inline pointer rows are already recorded with their batch.
        if (!inline) rows.push({ at, publisher, kind, action, millis: elapsed() - at, ok: false });
        await pause(1000);
      }
    }
  }

  const ticker = setInterval(() => console.log(`direct_overload_tick elapsed_millis=${elapsed()}`), 1000);
  try {
    await Promise.all([
      ...Array.from({ length: pipelines }, () => pipeline("P", "pointer")),
      ...Array.from({ length: contentPipelines }, () => pipeline("B", "largeContent")),
    ]);
  } finally {
    clearInterval(ticker);
  }
  console.log(`direct_overload_tick elapsed_millis=${elapsed()}`);

  // Staged provider-bound evidence comes from the newest pointers' signed
  // verification receipts, as in the drain profile; each pointer is its own run.
  const sampled = committed.slice(-evidenceSamples);
  const deadline = Date.now() + 120000;
  for (const { runId: sampledRun, objectId } of sampled) {
    let receipt;
    while (!receipt && Date.now() < deadline) {
      receipt = (await control({ kind: "inspect", objectId, afterAttempt: 0 }, sampledRun)).attempts[0]?.receipt;
      if (!receipt) await pause(250);
    }
    if (!receipt) continue;
    assert.equal(receipt.queueName, "queue-metadata");
    assert.equal(receipt.providerAfter.maximum, capacity);
    assert(receipt.providerAfter.peakActive <= capacity, "verification exceeded the provider request bound");
    evidence.push({ peakProviderRequests: receipt.providerAfter.peakActive,
      waitMillis: Number(receipt.attempt.startedAtMillis) - Number(receipt.queuedAtMillis),
      activeMillis: Number(receipt.finishedAtMillis) - Number(receipt.attempt.startedAtMillis) });
  }

  const scopes = {
    staged: {
      scope: "controlled-external-provider-staged-pointer-development-only",
      includes: "isolated start/begin/grant/PUT/report/close, verification enqueue and metadata-queue verification",
      excludes: "public batch controls, Native SQL, guard Baseline/Promote/Commit, managed R2, inline guard turn",
    },
    inline: {
      scope: "controlled-external-provider-inline-pointer-development-only",
      includes: "test-signed acceptance load, broker body checks, permission selection, bounded inline guard turns "
        + "(lease, provider slot, journal, conditional checksum PUT, signed receipt) and receipt verification",
      excludes: "public request authentication, Native InlineAuthorize/InlineCommit SQL, managed R2, staged lifecycle",
    },
  };
  await writeFile(join(root, "pointer-summary.json"), JSON.stringify({
    mode, seconds, pipelines, pointerBytes: body.length, batchSize: mode === "inline" ? batchSize : 1,
    contentPipelines, contentBytes, capacity, bulkCapacity,
    providerMillis: Number(process.env.AOS_DIRECT_QUEUE_PROVIDER_MILLIS ?? 0), linkBytesPerSecond, issuerMillis,
    counters, rows, sampled: sampled.length, evidence, ...scopes[mode],
  }), { mode: 0o600 });
  if (mode === "staged") assert.equal(evidence.length, sampled.length, "sampled pointer verification receipts absent");
  else assert(evidence.length > 0, "no inline batch was published");
}

try {
  await runtime.ready;
  // The test polls for this file's existence, so it must appear complete.
  await writeFile(join(root, "ready.pending"), JSON.stringify({ origin }), { mode: 0o600 });
  await rename(join(root, "ready.pending"), join(root, "ready.json"));
  for (;;) {
    try { await access(join(root, "hydrated")); break; } catch (error) { if (error.code !== "ENOENT") throw error; }
    await pause(25);
  }
  await ({ drain: run, overload, pointers }[queueProfile])();
} finally {
  await runtime.dispose();
}
