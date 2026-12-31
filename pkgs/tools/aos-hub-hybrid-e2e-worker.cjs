// Minimal Miniflare launcher for the lean hybrid Worker artifact (`pkgs.aos-hub-worker-dist`).
// Boots real `workerd` over HTTPS with static assets, R2, SQLite Durable Objects,
// KV, and Queues, without any test-only Worker routes or acceptance sockets.
//
// When `s3Port` and `s3BucketName` are supplied in `config.json`, also runs a
// local HTTPS S3-compatible bridge backed directly by Miniflare's `REGISTRY_BUCKET`
// R2 binding so direct-upload clients (`UploadPart`) and the Worker's server-side
// promotion (`CreateMultipartUpload`, `UploadPartCopy`, `CompleteMultipartUpload`)
// execute against the exact same local R2 bucket.
const crypto = require("node:crypto");
const { readFileSync } = require("node:fs");
const https = require("node:https");
const { createRequire } = require("node:module");
const path = require("node:path");

function xmlEscape(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function xmlUnescape(value) {
  return String(value)
    .replaceAll("&quot;", '"')
    .replaceAll("&apos;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");
}

function stripQuotes(etag) {
  const trimmed = String(etag || "").trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function parseBucketAndKey(pathname, expectedBucket) {
  const stripped = pathname.startsWith("/") ? pathname.slice(1) : pathname;
  const slash = stripped.indexOf("/");
  if (slash <= 0) {
    return null;
  }
  const bucket = decodeURIComponent(stripped.slice(0, slash));
  const key = stripped
    .slice(slash + 1)
    .split("/")
    .map((segment) => decodeURIComponent(segment))
    .join("/");
  if (bucket !== expectedBucket || !key) {
    return null;
  }
  return { bucket, key };
}

function parseCopyRange(header) {
  if (!header) {
    return null;
  }
  const match = /^bytes=(\d+)-(\d+)$/.exec(header.trim());
  if (!match) {
    return null;
  }
  const first = Number(match[1]);
  const last = Number(match[2]);
  if (!Number.isSafeInteger(first) || !Number.isSafeInteger(last) || last < first) {
    return null;
  }
  return { offset: first, length: last - first + 1 };
}

function parseCompleteParts(xml) {
  const parts = [];
  const regex = /<Part>\s*<PartNumber>(\d+)<\/PartNumber>\s*<ETag>([^<]+)<\/ETag>\s*<\/Part>/g;
  let match;
  while ((match = regex.exec(xml)) !== null) {
    parts.push({
      partNumber: Number(match[1]),
      etag: stripQuotes(xmlUnescape(match[2])),
    });
  }
  return parts;
}

function sendXml(res, status, xml) {
  const body = Buffer.from(xml, "utf8");
  res.writeHead(status, {
    "content-type": "application/xml",
    "content-length": String(body.length),
    connection: "close",
  });
  res.end(body);
}

async function startS3Bridge({ port, bucketName, cert, key, r2Bucket }) {
  const server = https.createServer({ cert, key }, async (req, res) => {
    try {
      const url = new URL(req.url, `https://localhost:${port}`);
      const target = parseBucketAndKey(url.pathname, bucketName);
      if (!target) {
        sendXml(res, 404, "<Error><Code>NoSuchBucket</Code></Error>");
        return;
      }

      const method = (req.method || "").toUpperCase();
      const uploadId = url.searchParams.get("uploadId");
      const partNumberParam = url.searchParams.get("partNumber");

      // CreateMultipartUpload: POST /<bucket>/<key>?uploads
      if (method === "POST" && url.searchParams.has("uploads")) {
        await readBody(req);
        const created = await r2Bucket.createMultipartUpload(target.key);
        sendXml(
          res,
          200,
          '<?xml version="1.0" encoding="UTF-8"?>' +
            `<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
            `<Bucket>${xmlEscape(bucketName)}</Bucket>` +
            `<Key>${xmlEscape(target.key)}</Key>` +
            `<UploadId>${xmlEscape(created.uploadId)}</UploadId>` +
            `</InitiateMultipartUploadResult>`,
        );
        return;
      }

      // UploadPart or UploadPartCopy: PUT /<bucket>/<key>?partNumber=N&uploadId=ID
      if (method === "PUT" && uploadId && partNumberParam) {
        const partNumber = Number(partNumberParam);
        if (!Number.isInteger(partNumber) || partNumber < 1) {
          sendXml(res, 400, "<Error><Code>InvalidArgument</Code></Error>");
          return;
        }
        const copySource = req.headers["x-amz-copy-source"];
        if (copySource) {
          await readBody(req);
          const sourceTarget = parseBucketAndKey(String(copySource), bucketName);
          if (!sourceTarget) {
            sendXml(res, 404, "<Error><Code>NoSuchKey</Code></Error>");
            return;
          }
          const range = parseCopyRange(req.headers["x-amz-copy-source-range"]);
          const sourceObj = range
            ? await r2Bucket.get(sourceTarget.key, { range })
            : await r2Bucket.get(sourceTarget.key);
          if (!sourceObj) {
            sendXml(res, 404, "<Error><Code>NoSuchKey</Code></Error>");
            return;
          }
          const slice = Buffer.from(await sourceObj.arrayBuffer());
          const upload = r2Bucket.resumeMultipartUpload(target.key, uploadId);
          const uploaded = await upload.uploadPart(partNumber, slice);
          const rawEtag = stripQuotes(uploaded.etag);
          sendXml(
            res,
            200,
            '<?xml version="1.0" encoding="UTF-8"?>' +
              `<CopyPartResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
              `<ETag>&quot;${xmlEscape(rawEtag)}&quot;</ETag>` +
              `</CopyPartResult>`,
          );
          return;
        }

        const body = await readBody(req);
        const declaredLength = req.headers["content-length"];
        if (declaredLength !== undefined && Number(declaredLength) !== body.length) {
          sendXml(res, 400, "<Error><Code>IncompleteBody</Code></Error>");
          return;
        }
        const expectedSha = req.headers["x-amz-content-sha256"];
        if (expectedSha && expectedSha !== "UNSIGNED-PAYLOAD") {
          const actualSha = crypto.createHash("sha256").update(body).digest("hex");
          if (actualSha !== String(expectedSha).toLowerCase()) {
            sendXml(res, 400, "<Error><Code>XAmzContentSHA256Mismatch</Code></Error>");
            return;
          }
        }
        const upload = r2Bucket.resumeMultipartUpload(target.key, uploadId);
        const uploaded = await upload.uploadPart(partNumber, body);
        const rawEtag = stripQuotes(uploaded.etag);
        res.writeHead(200, {
          etag: `"${rawEtag}"`,
          "content-length": "0",
          connection: "close",
        });
        res.end();
        return;
      }

      // CompleteMultipartUpload: POST /<bucket>/<key>?uploadId=ID
      if (method === "POST" && uploadId) {
        const body = await readBody(req);
        const parts = parseCompleteParts(body.toString("utf8"));
        if (parts.length === 0) {
          sendXml(res, 400, "<Error><Code>MalformedXML</Code></Error>");
          return;
        }
        const upload = r2Bucket.resumeMultipartUpload(target.key, uploadId);
        const completed = await upload.complete(parts);
        const rawEtag = stripQuotes(completed.etag);
        sendXml(
          res,
          200,
          '<?xml version="1.0" encoding="UTF-8"?>' +
            `<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
            `<Bucket>${xmlEscape(bucketName)}</Bucket>` +
            `<Key>${xmlEscape(target.key)}</Key>` +
            `<ETag>&quot;${xmlEscape(rawEtag)}&quot;</ETag>` +
            `</CompleteMultipartUploadResult>`,
        );
        return;
      }

      // AbortMultipartUpload: DELETE /<bucket>/<key>?uploadId=ID
      if (method === "DELETE" && uploadId) {
        await readBody(req);
        try {
          await r2Bucket.resumeMultipartUpload(target.key, uploadId).abort();
        } catch (_) {
          // Treat absent uploads as idempotently aborted.
        }
        res.writeHead(204, { "content-length": "0", connection: "close" });
        res.end();
        return;
      }

      // DeleteObject: DELETE /<bucket>/<key>
      if (method === "DELETE" && !uploadId) {
        await readBody(req);
        await r2Bucket.delete(target.key);
        res.writeHead(204, { "content-length": "0", connection: "close" });
        res.end();
        return;
      }

      sendXml(res, 405, "<Error><Code>MethodNotAllowed</Code></Error>");
    } catch (error) {
      console.error("Hybrid S3 bridge error:", error);
      sendXml(res, 500, "<Error><Code>InternalError</Code></Error>");
    }
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve());
  });
  console.info(`Hybrid S3 bridge ready: https://127.0.0.1:${port}`);
  return server;
}

async function main() {
  const [miniflareRoot, configPath] = process.argv.slice(2);
  if (!miniflareRoot || !configPath) {
    throw new Error("usage: aos-hub-hybrid-e2e-worker.cjs <miniflare-root> <config.json>");
  }

  const load = createRequire(
    path.join(miniflareRoot, "lib/node_modules/wrangler/node_modules/hybrid-e2e.cjs"),
  );
  const { Miniflare } = load("miniflare");
  const {
    certificatePath,
    privateKeyPath,
    s3Port,
    s3BucketName,
    ...options
  } = JSON.parse(readFileSync(configPath, "utf8"));

  const httpsCert = readFileSync(certificatePath, "utf8");
  const httpsKey = readFileSync(privateKeyPath, "utf8");

  const runtime = new Miniflare({
    ...options,
    modules: true,
    modulesRoot: path.dirname(options.scriptPath),
    modulesRules: [{ type: "CompiledWasm", include: ["**/*.wasm"] }],
    cf: false,
    https: true,
    httpsCert,
    httpsKey,
  });

  let s3Server = null;
  let closing;
  const stop = () => {
    closing ??= (async () => {
      if (s3Server) {
        await new Promise((resolve) => s3Server.close(() => resolve()));
      }
      await runtime.dispose();
    })().catch((error) => {
      console.error(error);
      process.exitCode = 1;
    });
  };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);

  try {
    const url = await runtime.ready;
    console.info("Hybrid Worker ready:", url.href);
    if (s3Port) {
      const r2Bucket = await runtime.getR2Bucket("REGISTRY_BUCKET");
      s3Server = await startS3Bridge({
        port: s3Port,
        bucketName: s3BucketName,
        cert: httpsCert,
        key: httpsKey,
        r2Bucket,
      });
    }
  } catch (error) {
    if (s3Server) {
      await new Promise((resolve) => s3Server.close(() => resolve()));
    }
    await runtime.dispose().catch(() => {});
    throw error;
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
