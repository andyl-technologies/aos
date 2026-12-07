"""Conditional PutObject contract against a live single-node Garage.

The client is standard-library only: it signs each request with AWS
Signature Version 4 and opens a fresh connection per request, so concurrent
writers really are concurrent HTTP requests.

Usage: python3 conditional-writes.py ENDPOINT REGION BUCKET KEY_ID SECRET
"""

import base64
import datetime
import hashlib
import hmac
import http.client
import sys
import threading
import urllib.parse

# Large enough that Garage stores the body in data blocks rather than inline
# in the object table, which widens the window between check and commit.
BLOCK_BODY_SIZE = 256 * 1024
RACERS = 16


class S3:
    def __init__(self, endpoint, region, bucket, key_id, secret):
        self.host, port = endpoint.split(":")
        self.port = int(port)
        self.region = region
        self.bucket = bucket
        self.key_id = key_id
        self.secret = secret

    def _sign(self, method, path, headers, payload_hash):
        now = datetime.datetime.now(datetime.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        day = now.strftime("%Y%m%d")

        headers = dict(headers)
        headers["host"] = f"{self.host}:{self.port}"
        headers["x-amz-date"] = amz_date
        headers["x-amz-content-sha256"] = payload_hash

        signed = sorted(k.lower() for k in headers)
        lowered = {k.lower(): str(v).strip() for k, v in headers.items()}
        canonical_headers = "".join(f"{k}:{lowered[k]}\n" for k in signed)
        signed_headers = ";".join(signed)
        canonical_request = "\n".join(
            [method, path, "", canonical_headers, signed_headers, payload_hash]
        )

        scope = f"{day}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode()).hexdigest(),
            ]
        )

        key = ("AWS4" + self.secret).encode()
        for part in (day, self.region, "s3", "aws4_request"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        signature = hmac.new(key, string_to_sign.encode(), hashlib.sha256).hexdigest()

        headers["Authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self.key_id}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        return headers

    def request(self, method, key, body=b"", headers=None):
        path = "/" + self.bucket + "/" + urllib.parse.quote(key, safe="/")
        payload_hash = hashlib.sha256(body).hexdigest()
        signed = self._sign(method, path, headers or {}, payload_hash)

        conn = http.client.HTTPConnection(self.host, self.port, timeout=60)
        try:
            conn.request(method, path, body=body, headers=signed)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        finally:
            conn.close()

    def put(self, key, body, **headers):
        return self.request("PUT", key, body, headers)

    def get_body(self, key):
        status, _, data = self.request("GET", key)
        expect(status == 200, f"GET {key} returned {status}")
        return data


def expect(condition, message):
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def expect_status(result, wanted, what):
    status, _, data = result
    expect(status == wanted, f"{what}: wanted {wanted}, got {status}: {data[:400]!r}")
    return result


def create_if_absent(s3):
    first, second = b"first body", b"second body"

    status, headers, _ = expect_status(
        s3.put("create", first, **{"If-None-Match": "*"}), 200, "first create-if-absent"
    )
    expect("etag" in headers, "create-if-absent response lacks an ETag")

    _, _, data = expect_status(
        s3.put("create", second, **{"If-None-Match": "*"}), 412, "second create-if-absent"
    )
    expect(b"PreconditionFailed" in data, f"412 body lacks PreconditionFailed: {data!r}")
    expect(s3.get_body("create") == first, "a refused create-if-absent replaced the object")

    # After a delete, the key is absent again.
    expect_status(s3.request("DELETE", "create"), 204, "delete")
    expect_status(
        s3.put("create", second, **{"If-None-Match": "*"}), 200, "create-if-absent after delete"
    )
    print("PASS create-if-absent")


def if_match(s3):
    expect_status(
        s3.put("cas", b"missing", **{"If-Match": '"00000000000000000000000000000000"'}),
        404,
        "If-Match on a missing key",
    )

    _, headers, _ = expect_status(s3.put("cas", b"version one"), 200, "seed")
    etag1 = headers["etag"]

    _, headers, _ = expect_status(
        s3.put("cas", b"version two", **{"If-Match": etag1}), 200, "If-Match current ETag"
    )
    etag2 = headers["etag"]
    expect(etag1 != etag2, "a new body kept the old ETag")

    _, _, data = expect_status(
        s3.put("cas", b"stale write", **{"If-Match": etag1}), 412, "If-Match stale ETag"
    )
    expect(b"PreconditionFailed" in data, f"412 body lacks PreconditionFailed: {data!r}")
    expect(s3.get_body("cas") == b"version two", "a stale If-Match replaced the object")

    # AWS accepts the ETag with or without its quotes.
    expect_status(
        s3.put("cas", b"version three", **{"If-Match": etag2.strip('"')}),
        200,
        "If-Match unquoted ETag",
    )
    expect(s3.get_body("cas") == b"version three", "unquoted If-Match did not write")
    print("PASS if-match")


def unsupported(s3):
    _, headers, _ = expect_status(s3.put("unsupported", b"seed"), 200, "seed")
    etag = headers["etag"]

    expect_status(
        s3.put("unsupported", b"x", **{"If-None-Match": etag}), 501, "If-None-Match ETag"
    )
    expect_status(
        s3.put("unsupported", b"x", **{"If-None-Match": "*", "If-Match": etag}),
        501,
        "both preconditions",
    )
    expect(s3.get_body("unsupported") == b"seed", "an unsupported precondition wrote")
    print("PASS unsupported-preconditions")


def checksum(s3):
    body = b"checksummed body"
    digest = base64.b64encode(hashlib.sha256(body).digest()).decode()

    wrong = base64.b64encode(hashlib.sha256(b"other").digest()).decode()
    expect_status(
        s3.put("checksum", body, **{"If-None-Match": "*", "x-amz-checksum-sha256": wrong}),
        400,
        "conditional PUT with a wrong checksum",
    )
    expect_status(s3.request("HEAD", "checksum"), 404, "HEAD after refused checksum")

    expect_status(
        s3.put("checksum", body, **{"If-None-Match": "*", "x-amz-checksum-sha256": digest}),
        200,
        "conditional PUT with checksum",
    )
    _, headers, _ = expect_status(
        s3.request("HEAD", "checksum", headers={"x-amz-checksum-mode": "ENABLED"}),
        200,
        "checksum-mode HEAD",
    )
    expect(
        headers.get("x-amz-checksum-sha256") == digest,
        f"HEAD checksum {headers.get('x-amz-checksum-sha256')!r} != {digest!r}",
    )
    print("PASS checksum")


def race(s3, key, size, headers):
    """Starts RACERS conditional PUTs together and returns the winning bodies."""
    barrier = threading.Barrier(RACERS)
    results = [None] * RACERS

    def racer(i):
        body = bytes([i]) * size
        barrier.wait()
        try:
            status, _, data = s3.put(key, body, **headers)
            results[i] = (status, body, data)
        except Exception as error:  # reported below as a failed racer
            results[i] = (None, body, repr(error).encode())

    threads = [threading.Thread(target=racer, args=(i,)) for i in range(RACERS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    winners = []
    for status, body, data in results:
        if status == 200:
            winners.append(body)
        else:
            expect(status == 412, f"{key}: racer got {status}: {data[:400]!r}")

    expect(len(winners) == 1, f"{key}: {len(winners)} of {RACERS} racers succeeded")
    expect(s3.get_body(key) == winners[0], f"{key}: GET does not return the winner")


def races(s3, round_index):
    for size, label in ((64, "inline"), (BLOCK_BODY_SIZE, "block")):
        create_key = f"race-create-{label}-{round_index}"
        race(s3, create_key, size, {"If-None-Match": "*"})

        cas_key = f"race-cas-{label}-{round_index}"
        _, headers, _ = expect_status(s3.put(cas_key, b"seed"), 200, "seed")
        race(s3, cas_key, size, {"If-Match": headers["etag"]})
    print(f"PASS concurrent-races round {round_index}")


def main():
    endpoint, region, bucket, key_id, secret = sys.argv[1:6]
    s3 = S3(endpoint, region, bucket, key_id, secret)

    create_if_absent(s3)
    if_match(s3)
    unsupported(s3)
    checksum(s3)

    # Repeat the races; a racy implementation fails some rounds, not all.
    for round_index in range(5):
        races(s3, round_index)
    print("conditional writes passed")


if __name__ == "__main__":
    main()
