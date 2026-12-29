import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it } from "node:test";
import { handleRequest, resolveRoute } from "../src/index.ts";
import {
  EMPTY_PAYLOAD_SHA256,
  encodeObjectPath,
  parseSingleByteRange,
  signGcsRequest,
} from "../src/sigv4.ts";

const BASE_ENV = {
  GCS_ACCESS_KEY_ID: "GOOG1ETESTACCESSKEY",
  GCS_SECRET_ACCESS_KEY: "test-secret-key-value",
  RADAR_HOST: "radar-images.19374629.xyz",
  RADAR_BUCKET: "radar_images.19374629.xyz",
  ARPEGE_HOST: "weatherdata.19374629.xyz",
  ARPEGE_BUCKET: "themeteo-arpege-723485906637",
  GCS_REGION: "auto",
  ARPEGE_MAX_RANGE_BYTES: "1048576",
  ARPEGE_META_CACHE_TTL: "60",
  RADAR_META_CACHE_TTL: "60",
  RADAR_IMAGE_CACHE_TTL: "604800",
  ENABLE_CACHE: "true",
};

function createMemoryCache() {
  const store = new Map();
  return {
    store,
    async match(req) {
      const key = typeof req === "string" ? req : req.url;
      const hit = store.get(key);
      return hit ? hit.clone() : undefined;
    },
    async put(req, res) {
      const key = typeof req === "string" ? req : req.url;
      store.set(key, res.clone());
    },
  };
}

function createCtx() {
  const tasks = [];
  return {
    tasks,
    waitUntil(promise) {
      tasks.push(promise);
    },
    async flush() {
      await Promise.all(tasks);
    },
  };
}

function hmac(key, data) {
  return crypto.createHmac("sha256", key).update(data, "utf8").digest();
}

function sha256(data) {
  return crypto.createHash("sha256").update(data, "utf8").digest("hex");
}

describe("SigV4 signing & helpers", () => {
  it("encodes bucket and object key segments per RFC 3986", () => {
    assert.equal(
      encodeObjectPath("my-bucket", "/folder/file name(1).webp"),
      "my-bucket/folder/file%20name%281%29.webp"
    );
  });

  it("matches deterministic AWS SigV4 signature and excludes Accept-Encoding", async () => {
    const fixedNow = new Date("2026-12-24T13:45:00.000Z");
    const signed = await signGcsRequest({
      method: "GET",
      bucket: "themeteo-arpege-723485906637",
      objectKey: "arpege_short_term.bin",
      accessKeyId: BASE_ENV.GCS_ACCESS_KEY_ID,
      secretAccessKey: BASE_ENV.GCS_SECRET_ACCESS_KEY,
      region: "auto",
      now: fixedNow,
      rangeHeader: "bytes=0-2399",
    });

    assert.equal(
      signed.url,
      "https://storage.googleapis.com/themeteo-arpege-723485906637/arpege_short_term.bin"
    );
    assert.equal(signed.headers.get("Range"), "bytes=0-2399");
    assert.equal(signed.headers.get("Accept-Encoding"), "identity");
    assert.equal(signed.headers.get("x-amz-date"), "20261224T134500Z");
    assert.equal(signed.headers.get("x-amz-content-sha256"), EMPTY_PAYLOAD_SHA256);

    const auth = signed.headers.get("Authorization");
    assert.ok(auth.includes("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
    assert.ok(!auth.toLowerCase().includes("accept-encoding"));
    assert.ok(!auth.toLowerCase().includes("range"));

    // Independent Node crypto reference calculation
    const expectedCanonical = [
      "GET",
      "/themeteo-arpege-723485906637/arpege_short_term.bin",
      "",
      "host:storage.googleapis.com",
      `x-amz-content-sha256:${EMPTY_PAYLOAD_SHA256}`,
      "x-amz-date:20261224T134500Z",
      "",
      "host;x-amz-content-sha256;x-amz-date",
      EMPTY_PAYLOAD_SHA256,
    ].join("\n");
    const expectedStringToSign = [
      "AWS4-HMAC-SHA256",
      "20261224T134500Z",
      "20261224/auto/s3/aws4_request",
      sha256(expectedCanonical),
    ].join("\n");
    const kDate = hmac(`AWS4${BASE_ENV.GCS_SECRET_ACCESS_KEY}`, "20261224");
    const kRegion = hmac(kDate, "auto");
    const kService = hmac(kRegion, "s3");
    const kSigning = hmac(kService, "aws4_request");
    const expectedSig = crypto
      .createHmac("sha256", kSigning)
      .update(expectedStringToSign, "utf8")
      .digest("hex");

    assert.equal(signed.canonicalRequest, expectedCanonical);
    assert.equal(signed.stringToSign, expectedStringToSign);
    assert.equal(
      auth,
      `AWS4-HMAC-SHA256 Credential=${BASE_ENV.GCS_ACCESS_KEY_ID}/20261224/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=${expectedSig}`
    );
  });

  it("signs HEAD requests using HEAD method in canonical request", async () => {
    const signed = await signGcsRequest({
      method: "HEAD",
      bucket: "radar_images.19374629.xyz",
      objectKey: "metadata.bin",
      accessKeyId: BASE_ENV.GCS_ACCESS_KEY_ID,
      secretAccessKey: BASE_ENV.GCS_SECRET_ACCESS_KEY,
      now: new Date("2026-12-24T13:45:00.000Z"),
    });
    assert.ok(signed.canonicalRequest.startsWith("HEAD\n/radar_images.19374629.xyz/metadata.bin\n"));
  });
});

describe("parseSingleByteRange", () => {
  it("accepts valid single bounded ranges including exact max limit", () => {
    const r1 = parseSingleByteRange("bytes=0-2399", 1_048_576);
    assert.equal(r1.ok, true);
    assert.deepEqual(r1.range, {
      start: 0,
      end: 2399,
      length: 2400,
      normalizedHeader: "bytes=0-2399",
    });

    const r2 = parseSingleByteRange(" bytes=100-1099 ", 1000);
    assert.equal(r2.ok, true);
    assert.equal(r2.range.length, 1000);
  });

  it("rejects missing, malformed, multi, open-ended, suffix, inverted, and oversized ranges", () => {
    assert.equal(parseSingleByteRange(null, 1000).ok, false);
    assert.equal(parseSingleByteRange("", 1000).ok, false);
    assert.equal(parseSingleByteRange("bytes=0-10,20-30", 1000).ok, false);
    assert.equal(parseSingleByteRange("bytes=0-", 1000).ok, false);
    assert.equal(parseSingleByteRange("bytes=-500", 1000).ok, false);
    assert.equal(parseSingleByteRange("bytes=50-10", 1000).ok, false);
    assert.equal(parseSingleByteRange("bytes=0-1000", 1000).ok, false); // 1001 bytes
    assert.equal(parseSingleByteRange("items=0-10", 1000).ok, false);
  });
});

describe("Worker HTTP routing & guardrails", () => {
  it("responds 204 with full CORS headers on OPTIONS preflight", async () => {
    const req = new Request("https://weatherdata.19374629.xyz/arpege_short_term.bin", {
      method: "OPTIONS",
    });
    const res = await handleRequest(req, BASE_ENV);
    assert.equal(res.status, 204);
    assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
    assert.ok(res.headers.get("Access-Control-Allow-Methods").includes("HEAD"));
    assert.ok(res.headers.get("Access-Control-Allow-Headers").includes("Range"));
    assert.ok(res.headers.get("Access-Control-Expose-Headers").includes("Content-Range"));
  });

  it("responds 200 JSON on GET /health without exposing secrets", async () => {
    const req = new Request("https://radar-images.19374629.xyz/health");
    const res = await handleRequest(req, BASE_ENV);
    assert.equal(res.status, 200);
    const bodyText = await res.text();
    assert.ok(!bodyText.includes(BASE_ENV.GCS_ACCESS_KEY_ID));
    assert.ok(!bodyText.includes(BASE_ENV.GCS_SECRET_ACCESS_KEY));
    const json = JSON.parse(bodyText);
    assert.equal(json.status, "ok");
    assert.equal(json.routes.radar.bucket, undefined);
    assert.equal(json.routes.arpege.bucket, undefined);
    assert.ok(!bodyText.includes("themeteo-arpege-723485906637"));
    assert.ok(!bodyText.includes("radar_images.19374629.xyz"));
  });

  it("rejects non-GET/HEAD/OPTIONS methods with 405", async () => {
    const req = new Request("https://radar-images.19374629.xyz/metadata.bin", {
      method: "POST",
    });
    const res = await handleRequest(req, BASE_ENV);
    assert.equal(res.status, 405);
    assert.equal(res.headers.get("Allow"), "GET, HEAD, OPTIONS");
  });

  it("rejects path traversal and non-allowlisted weatherdata paths", async () => {
    const noFetch = async () => {
      throw new Error("Should not call upstream GCS");
    };

    const traversal = await handleRequest(
      new Request("https://radar-images.19374629.xyz/a%2f..%2fsecret"),
      BASE_ENV,
      undefined,
      { fetchFn: noFetch }
    );
    assert.equal(traversal.status, 400);

    const backslash = await handleRequest(
      new Request("https://radar-images.19374629.xyz/a%5cb"),
      BASE_ENV,
      undefined,
      { fetchFn: noFetch }
    );
    assert.equal(backslash.status, 400);

    const doubleSlash = await handleRequest(
      new Request("https://radar-images.19374629.xyz/a//b"),
      BASE_ENV,
      undefined,
      { fetchFn: noFetch }
    );
    assert.equal(doubleSlash.status, 400);

    const root = await handleRequest(
      new Request("https://radar-images.19374629.xyz/"),
      BASE_ENV,
      undefined,
      { fetchFn: noFetch }
    );
    assert.equal(root.status, 404);

    assert.equal(
      resolveRoute(new URL("https://weatherdata.19374629.xyz/arome_short_term.bin"), BASE_ENV),
      null
    );
    const nonArpege = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/arome_short_term.bin"),
      BASE_ENV,
      undefined,
      { fetchFn: noFetch }
    );
    assert.equal(nonArpege.status, 404);
  });

  it("returns 500 JSON when HMAC credentials are missing", async () => {
    const res = await handleRequest(
      new Request("https://radar-images.19374629.xyz/metadata.bin"),
      { RADAR_BUCKET: "radar_images.19374629.xyz" }
    );
    assert.equal(res.status, 500);
    const json = await res.json();
    assert.equal(json.error, "Server Misconfiguration");
  });

  it("supports compatibility secret aliases (GCS_HMAC_*)", async () => {
    let calledUrl = "";
    const res = await handleRequest(
      new Request("https://radar-images.19374629.xyz/metadata.bin"),
      {
        GCS_HMAC_ACCESS_KEY_ID: "ALIAS_ID",
        GCS_HMAC_SECRET_ACCESS_KEY: "ALIAS_SECRET",
      },
      undefined,
      {
        cache: null,
        fetchFn: async (url) => {
          calledUrl = String(url);
          return new Response(new Uint8Array(32), {
            status: 200,
            headers: {
              "Content-Type": "application/octet-stream",
              Date: "Thu, 24 Dec 2026 13:33:13 GMT",
            },
          });
        },
      }
    );
    assert.equal(res.status, 200);
    assert.equal(calledUrl, "https://storage.googleapis.com/radar_images.19374629.xyz/metadata.bin");
  });

  it("supports live radar-images-worker secret names (GCS_ACCESS_KEY, GCS_SECRET, GCS_BUCKET) without leaking them in /health", async () => {
    const liveEnv = {
      GCS_ACCESS_KEY: "LIVE_KEY",
      GCS_SECRET: "LIVE_SECRET",
      GCS_BUCKET: "custom-radar-bucket",
    };
    const seen = [];
    const fetchFn = async (url, init) => {
      seen.push({
        url: String(url),
        auth: init.headers.get("Authorization") || "",
      });
      if (String(url).includes("arpege_short_term.bin")) {
        return new Response(new Uint8Array(2400), {
          status: 206,
          statusText: "Partial Content",
          headers: {
            "Content-Type": "application/octet-stream",
            "Content-Length": "2400",
            "Content-Range": "bytes 0-2399/926546400",
            "Accept-Ranges": "bytes",
          },
        });
      }
      return new Response(new Uint8Array(32), {
        status: 200,
        headers: {
          "Content-Type": "application/octet-stream",
          Date: "Thu, 24 Dec 2026 13:33:13 GMT",
        },
      });
    };

    const radarRes = await handleRequest(
      new Request("https://radar-images.19374629.xyz/metadata.bin"),
      liveEnv,
      undefined,
      { cache: null, fetchFn }
    );
    assert.equal(radarRes.status, 200);
    assert.equal(seen[0].url, "https://storage.googleapis.com/custom-radar-bucket/metadata.bin");
    assert.ok(seen[0].auth.includes("Credential=LIVE_KEY/"));

    const arpegeRes = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/arpege_short_term.bin", {
        headers: { Range: "bytes=0-2399" },
      }),
      liveEnv,
      undefined,
      { cache: null, fetchFn }
    );
    assert.equal(arpegeRes.status, 206);
    assert.equal(seen[1].url, "https://storage.googleapis.com/themeteo-arpege-723485906637/arpege_short_term.bin");
    assert.ok(seen[1].auth.includes("Credential=LIVE_KEY/"));

    const healthRes = await handleRequest(
      new Request("https://radar-images.19374629.xyz/health"),
      liveEnv
    );
    assert.equal(healthRes.status, 200);
    const healthText = await healthRes.text();
    assert.ok(!healthText.includes("LIVE_KEY"));
    assert.ok(!healthText.includes("LIVE_SECRET"));
    assert.ok(!healthText.includes("custom-radar-bucket"));
  });

  it("serves radar metadata.bin (GET cache MISS -> HIT, preserves Date) and HEAD", async () => {
    const cache = createMemoryCache();
    const ctx = createCtx();
    let fetchCalls = 0;
    const seenMethods = [];

    const fetchFn = async (_url, init) => {
      fetchCalls++;
      seenMethods.push(init.method);
      return new Response(init.method === "HEAD" ? null : new Uint8Array(32), {
        status: 200,
        headers: {
          "Content-Type": "application/octet-stream",
          "Content-Length": "32",
          Date: "Thu, 24 Dec 2026 13:33:13 GMT",
        },
      });
    };

    const r1 = await handleRequest(
      new Request("https://radar-images.19374629.xyz/metadata.bin"),
      BASE_ENV,
      ctx,
      { cache, fetchFn }
    );
    await ctx.flush();
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get("X-Gateway-Cache"), "MISS");
    assert.equal(r1.headers.get("Date"), "Thu, 24 Dec 2026 13:33:13 GMT");
    assert.equal(r1.headers.get("Cache-Control"), "public, max-age=60, s-maxage=60");
    assert.equal((await r1.arrayBuffer()).byteLength, 32);

    const r2 = await handleRequest(
      new Request("https://radar-images.19374629.xyz/metadata.bin"),
      BASE_ENV,
      ctx,
      { cache, fetchFn }
    );
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get("X-Gateway-Cache"), "HIT");
    assert.equal(r2.headers.get("Date"), "Thu, 24 Dec 2026 13:33:13 GMT");
    assert.equal(fetchCalls, 1);

    const rHead = await handleRequest(
      new Request("https://radar-images.19374629.xyz/metadata.bin", { method: "HEAD" }),
      BASE_ENV,
      ctx,
      { cache, fetchFn }
    );
    assert.equal(rHead.status, 200);
    assert.equal((await rHead.arrayBuffer()).byteLength, 0);
    assert.deepEqual(seenMethods, ["GET", "HEAD"]);
  });

  it("caches radar webp images as immutable for 7 days and preserves 404 body", async () => {
    const cache = createMemoryCache();
    const ctx = createCtx();
    let fetchCalls = 0;
    const seenInits = [];

    const fetchFn = async (url, init) => {
      fetchCalls++;
      seenInits.push({ url: String(url), method: init.method, cache: init.cache, cf: init.cf });
      if (String(url).includes("missing.webp")) {
        return new Response("not found xml", { status: 404, statusText: "Not Found" });
      }
      return new Response(init.method === "HEAD" ? null : "fake-webp", {
        status: 200,
        headers: { "Content-Type": "image/webp" },
      });
    };

    const r1 = await handleRequest(
      new Request("https://radar-images.19374629.xyz/radar_20261224133000.webp"),
      BASE_ENV,
      ctx,
      { cache, fetchFn }
    );
    await ctx.flush();
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get("Cache-Control"), "public, max-age=604800, immutable");
    assert.equal(r1.headers.get("X-Gateway-Cache"), "MISS");
    assert.equal(seenInits[0].cache, "no-store");
    assert.equal(seenInits[0].cf, undefined);

    const r2 = await handleRequest(
      new Request("https://radar-images.19374629.xyz/radar_20261224133000.webp"),
      BASE_ENV,
      ctx,
      { cache, fetchFn }
    );
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get("X-Gateway-Cache"), "HIT");
    assert.equal(fetchCalls, 1);

    const rHead = await handleRequest(
      new Request("https://radar-images.19374629.xyz/radar_20261224133000.webp", {
        method: "HEAD",
      }),
      BASE_ENV,
      ctx,
      { cache, fetchFn }
    );
    assert.equal(rHead.status, 200);
    assert.equal((await rHead.arrayBuffer()).byteLength, 0);
    assert.equal(seenInits[1].method, "HEAD");
    assert.equal(seenInits[1].cache, "no-store");
    assert.equal(seenInits[1].cf, undefined);

    const r404 = await handleRequest(
      new Request("https://radar-images.19374629.xyz/missing.webp"),
      BASE_ENV,
      ctx,
      { cache, fetchFn }
    );
    assert.equal(r404.status, 404);
    assert.equal(r404.headers.get("Access-Control-Allow-Origin"), "*");
    assert.equal(await r404.text(), "Erreur Storage: Not Found");
  });

  it("caches ARPEGE metadata JSON with max-age=0, s-maxage=60, must-revalidate", async () => {
    const cache = createMemoryCache();
    const ctx = createCtx();
    let fetchCalls = 0;

    const fetchFn = async () => {
      fetchCalls++;
      return new Response(JSON.stringify({ pointByteSize: 2400 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const r1 = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/arpege_short_term_metadata.json"),
      BASE_ENV,
      ctx,
      { cache, fetchFn }
    );
    await ctx.flush();
    assert.equal(r1.status, 200);
    assert.equal(
      r1.headers.get("Cache-Control"),
      "public, max-age=0, s-maxage=60, must-revalidate"
    );
    assert.equal(r1.headers.get("X-Gateway-Cache"), "MISS");

    const r2 = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/arpege_short_term_metadata.json"),
      BASE_ENV,
      ctx,
      { cache, fetchFn }
    );
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get("X-Gateway-Cache"), "HIT");
    assert.equal(fetchCalls, 1);
  });

  it("rejects ARPEGE .bin GET without Range or with oversized Range without calling GCS", async () => {
    let fetchCalls = 0;
    const fetchFn = async () => {
      fetchCalls++;
      throw new Error("Should not call upstream GCS");
    };

    const noRange = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/arpege_short_term.bin"),
      BASE_ENV,
      undefined,
      { fetchFn }
    );
    assert.equal(noRange.status, 416);
    assert.equal(noRange.headers.get("Access-Control-Allow-Origin"), "*");

    const tooLarge = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/arpege_short_term.bin", {
        headers: { Range: "bytes=0-2000000" },
      }),
      BASE_ENV,
      undefined,
      { fetchFn }
    );
    assert.equal(tooLarge.status, 416);
    assert.equal(fetchCalls, 0);
  });

  it("streams valid ARPEGE .bin Range 206 with cache=no-store (no cf.cacheTtl) and never stores in cache", async () => {
    const cache = createMemoryCache();
    const ctx = createCtx();
    let seenInit = null;
    const payload = new Uint8Array(2400).fill(7);

    const res = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/arpege_short_term.bin", {
        headers: { Range: "bytes=0-2399" },
      }),
      BASE_ENV,
      ctx,
      {
        cache,
        fetchFn: async (_url, init) => {
          seenInit = init;
          return new Response(payload, {
            status: 206,
            statusText: "Partial Content",
            headers: {
              "Content-Type": "application/octet-stream",
              "Content-Length": "2400",
              "Content-Range": "bytes 0-2399/926546400",
              "Accept-Ranges": "bytes",
              ETag: '"abc123"',
            },
          });
        },
      }
    );
    await ctx.flush();

    assert.equal(res.status, 206);
    assert.equal(seenInit.cache, "no-store");
    assert.equal(seenInit.cf, undefined);
    assert.equal(seenInit.headers.get("Range"), "bytes=0-2399");
    assert.equal(seenInit.headers.get("Accept-Encoding"), "identity");
    assert.equal(res.headers.get("Content-Range"), "bytes 0-2399/926546400");
    assert.equal(res.headers.get("Content-Length"), "2400");
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.equal(res.headers.get("X-Gateway-Cache"), "BYPASS");
    assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
    assert.equal(cache.store.size, 0);
    assert.equal((await res.arrayBuffer()).byteLength, 2400);
  });

  it("aborts and returns 502 if GCS responds 200 OK instead of 206 for ARPEGE .bin GET", async () => {
    let cancelled = false;
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(1024));
      },
      cancel() {
        cancelled = true;
      },
    });

    const res = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/arpege_short_term.bin", {
        headers: { Range: "bytes=0-2399" },
      }),
      BASE_ENV,
      undefined,
      {
        fetchFn: async () => new Response(body, { status: 200, statusText: "OK" }),
      }
    );

    assert.equal(res.status, 502);
    assert.equal(cancelled, true);
  });

  it("allows HEAD on ARPEGE .bin without Range and signs with HEAD", async () => {
    let seenMethod = "";
    let seenCache = "";
    let seenCf = undefined;
    const res = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/arpege_short_term.bin", {
        method: "HEAD",
      }),
      BASE_ENV,
      undefined,
      {
        fetchFn: async (_url, init) => {
          seenMethod = init.method;
          seenCache = init.cache;
          seenCf = init.cf;
          assert.ok(init.headers.get("Authorization").startsWith("AWS4-HMAC-SHA256 "));
          return new Response(null, {
            status: 200,
            headers: {
              "Content-Length": "926546400",
              "Accept-Ranges": "bytes",
            },
          });
        },
      }
    );

    assert.equal(seenMethod, "HEAD");
    assert.equal(seenCache, "no-store");
    assert.equal(seenCf, undefined);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("Content-Length"), "926546400");
    assert.equal((await res.arrayBuffer()).byteLength, 0);
  });

  it("exposes aero route in GET /health without leaking secrets or bucket names", async () => {
    const res = await handleRequest(
      new Request("https://radar-images.19374629.xyz/health"),
      BASE_ENV
    );
    assert.equal(res.status, 200);
    const bodyText = await res.text();
    const json = JSON.parse(bodyText);
    assert.equal(json.routes.aero.host, "weatherdata.19374629.xyz");
    assert.equal(json.routes.aero.bucket, undefined);
    assert.ok(!bodyText.includes("themeteo-aero-723485906637"));
    assert.deepEqual(json.routes.aero.paths, [
      "/aero/arome_aviation_sfc.bin",
      "/aero/arome_aviation_sfc_metadata.json",
      "/aero/arome_aviation_prof.bin",
      "/aero/arome_aviation_prof_metadata.json",
    ]);
  });

  it("caches aero metadata JSON (MISS -> HIT) with CORS and must-revalidate", async () => {
    const cache = createMemoryCache();
    const ctx = createCtx();
    let fetchCalls = 0;

    const fetchFn = async (url) => {
      fetchCalls++;
      assert.ok(url.includes("/themeteo-aero-723485906637/aero/arome_aviation_sfc_metadata.json"));
      return new Response(JSON.stringify({ point_byte_size: 1853 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const r1 = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/aero/arome_aviation_sfc_metadata.json"),
      BASE_ENV,
      ctx,
      { cache, fetchFn }
    );
    await ctx.flush();
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get("Cache-Control"), "public, max-age=0, s-maxage=60, must-revalidate");
    assert.equal(r1.headers.get("X-Gateway-Cache"), "MISS");
    assert.equal(r1.headers.get("Access-Control-Allow-Origin"), "*");

    const r2 = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/aero/arome_aviation_sfc_metadata.json"),
      BASE_ENV,
      ctx,
      { cache, fetchFn }
    );
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get("X-Gateway-Cache"), "HIT");
    assert.equal(fetchCalls, 1);
  });

  it("rejects aero .bin GET without Range (416) and non-allowlisted /aero/* paths (404) without calling GCS", async () => {
    let fetchCalls = 0;
    const fetchFn = async () => {
      fetchCalls++;
      throw new Error("Should not call upstream GCS");
    };

    const noRange = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/aero/arome_aviation_sfc.bin"),
      BASE_ENV,
      undefined,
      { fetchFn }
    );
    assert.equal(noRange.status, 416);
    assert.equal(noRange.headers.get("Access-Control-Allow-Origin"), "*");

    const badAero = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/aero/secret.bin", {
        headers: { Range: "bytes=0-10" },
      }),
      BASE_ENV,
      undefined,
      { fetchFn }
    );
    assert.equal(badAero.status, 404);
    assert.equal(fetchCalls, 0);
  });

  it("streams valid aero .bin Range 206 with cache=no-store and CORS", async () => {
    const cache = createMemoryCache();
    const ctx = createCtx();
    let seenUrl = "";
    let seenInit = null;
    const payload = new Uint8Array(1853).fill(9);

    const res = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/aero/arome_aviation_sfc.bin", {
        headers: { Range: "bytes=0-1852" },
      }),
      BASE_ENV,
      ctx,
      {
        cache,
        fetchFn: async (url, init) => {
          seenUrl = url;
          seenInit = init;
          return new Response(payload, {
            status: 206,
            statusText: "Partial Content",
            headers: {
              "Content-Type": "application/octet-stream",
              "Content-Length": "1853",
              "Content-Range": "bytes 0-1852/484450173",
              "Accept-Ranges": "bytes",
            },
          });
        },
      }
    );
    await ctx.flush();

    assert.ok(seenUrl.includes("/themeteo-aero-723485906637/aero/arome_aviation_sfc.bin"));
    assert.equal(res.status, 206);
    assert.equal(seenInit.cache, "no-store");
    assert.equal(seenInit.headers.get("Range"), "bytes=0-1852");
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
    assert.equal(cache.store.size, 0);
    assert.equal((await res.arrayBuffer()).byteLength, 1853);
  });

  it("ignores Range header on radar webp and metadata.bin to prevent edge-cache bypass", async () => {
    const cache = createMemoryCache();
    const ctx = createCtx();
    let fetchCalls = 0;
    const seenRanges = [];

    const fetchFn = async (_url, init) => {
      fetchCalls++;
      seenRanges.push(init.headers.get("Range"));
      return new Response("cached-payload", {
        status: 200,
        headers: { "Content-Type": "application/octet-stream" },
      });
    };

    for (const path of ["/radar_20261224133000.webp", "/metadata.bin"]) {
      const r1 = await handleRequest(
        new Request(`https://radar-images.19374629.xyz${path}`, {
          headers: { Range: "bytes=0-" },
        }),
        BASE_ENV,
        ctx,
        { cache, fetchFn }
      );
      await ctx.flush();
      assert.equal(r1.status, 200);
      assert.equal(r1.headers.get("X-Gateway-Cache"), "MISS");

      const r2 = await handleRequest(
        new Request(`https://radar-images.19374629.xyz${path}`, {
          headers: { Range: "bytes=0-" },
        }),
        BASE_ENV,
        ctx,
        { cache, fetchFn }
      );
      assert.equal(r2.status, 200);
      assert.equal(r2.headers.get("X-Gateway-Cache"), "HIT");
    }

    assert.equal(fetchCalls, 2);
    assert.deepEqual(seenRanges, [null, null]);
  });

  it("returns 429 from BIN_RANGE_LIMITER without calling GCS", async () => {
    let fetchCalls = 0;
    let seenKey = "";
    const env = {
      ...BASE_ENV,
      BIN_RANGE_LIMITER: {
        async limit({ key }) {
          seenKey = key;
          return { success: false };
        },
      },
    };
    const res = await handleRequest(
      new Request("https://weatherdata.19374629.xyz/arpege_short_term.bin", {
        headers: { Range: "bytes=0-100", "CF-Connecting-IP": "203.0.113.10" },
      }),
      env,
      undefined,
      {
        fetchFn: async () => {
          fetchCalls++;
          throw new Error("Should not call upstream GCS");
        },
      }
    );
    assert.equal(res.status, 429);
    assert.equal(res.headers.get("Retry-After"), "60");
    assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
    assert.equal(seenKey, "bin:203.0.113.10");
    assert.equal(fetchCalls, 0);
  });

  it("enforces META_IMG_LIMITER only on cache MISS (429) while serving cache HIT", async () => {
    const cache = createMemoryCache();
    const ctx = createCtx();
    let fetchCalls = 0;
    let limiterCalls = 0;
    let allow = true;
    const env = {
      ...BASE_ENV,
      META_IMG_LIMITER: {
        async limit({ key }) {
          limiterCalls++;
          assert.equal(key, "meta:198.51.100.5");
          return { success: allow };
        },
      },
    };
    const fetchFn = async () => {
      fetchCalls++;
      return new Response("img-bytes", {
        status: 200,
        headers: { "Content-Type": "image/webp" },
      });
    };

    const r1 = await handleRequest(
      new Request("https://radar-images.19374629.xyz/radar_cached.webp", {
        headers: { "CF-Connecting-IP": "198.51.100.5" },
      }),
      env,
      ctx,
      { cache, fetchFn }
    );
    await ctx.flush();
    assert.equal(r1.status, 200);
    assert.equal(limiterCalls, 1);
    assert.equal(fetchCalls, 1);

    allow = false;
    const rHit = await handleRequest(
      new Request("https://radar-images.19374629.xyz/radar_cached.webp", {
        headers: { "CF-Connecting-IP": "198.51.100.5" },
      }),
      env,
      ctx,
      { cache, fetchFn }
    );
    assert.equal(rHit.status, 200);
    assert.equal(rHit.headers.get("X-Gateway-Cache"), "HIT");
    assert.equal(limiterCalls, 1);

    const rMiss = await handleRequest(
      new Request("https://radar-images.19374629.xyz/radar_uncached.webp", {
        headers: { "CF-Connecting-IP": "198.51.100.5" },
      }),
      env,
      ctx,
      { cache, fetchFn }
    );
    assert.equal(rMiss.status, 429);
    assert.equal(rMiss.headers.get("Retry-After"), "60");
    assert.equal(rMiss.headers.get("Access-Control-Allow-Origin"), "*");
    assert.equal(limiterCalls, 2);
    assert.equal(fetchCalls, 1);
  });
});
