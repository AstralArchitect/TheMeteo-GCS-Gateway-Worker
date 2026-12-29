import { parseSingleByteRange, signGcsRequest } from "./sigv4.ts";
import type { Env, RouteTarget, WorkerDeps } from "./types.ts";

const DEFAULT_RADAR_HOST = "radar-images.19374629.xyz";
const DEFAULT_RADAR_BUCKET = "radar_images.19374629.xyz";
const DEFAULT_ARPEGE_HOST = "weatherdata.19374629.xyz";
const DEFAULT_ARPEGE_BUCKET = "themeteo-arpege-723485906637";
const DEFAULT_AERO_HOST = "weatherdata.19374629.xyz";
const DEFAULT_AERO_BUCKET = "themeteo-aero-723485906637";
const DEFAULT_ARPEGE_MAX_RANGE_BYTES = 1_048_576; // 1 MiB
const DEFAULT_AERO_MAX_RANGE_BYTES = 1_048_576; // 1 MiB
const DEFAULT_ARPEGE_META_CACHE_TTL = 60;
const DEFAULT_AERO_META_CACHE_TTL = 60;
const DEFAULT_RADAR_META_CACHE_TTL = 60;
const DEFAULT_RADAR_IMAGE_CACHE_TTL = 604_800; // 7 days

const AERO_BIN_KEYS: ReadonlySet<string> = new Set([
  "aero/arome_aviation_sfc.bin",
  "aero/arome_aviation_prof.bin",
]);
const AERO_META_KEYS: ReadonlySet<string> = new Set([
  "aero/arome_aviation_sfc_metadata.json",
  "aero/arome_aviation_prof_metadata.json",
]);

const CORS_BASE_HEADERS: ReadonlyArray<readonly [string, string]> = [
  ["Access-Control-Allow-Origin", "*"],
  [
    "Access-Control-Expose-Headers",
    "Content-Range, Content-Length, Accept-Ranges, ETag, Last-Modified",
  ],
];

const CORS_PREFLIGHT_HEADERS: ReadonlyArray<readonly [string, string]> = [
  ...CORS_BASE_HEADERS,
  ["Access-Control-Allow-Methods", "GET, HEAD, OPTIONS"],
  [
    "Access-Control-Allow-Headers",
    "Content-Type, Range, If-None-Match, If-Modified-Since",
  ],
  ["Access-Control-Max-Age", "86400"],
];

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function getHmacCredentials(
  env: Env
): { accessKeyId: string; secretAccessKey: string } | null {
  const accessKeyId =
    env.GCS_ACCESS_KEY_ID ||
    env.GCS_ACCESS_KEY ||
    env.GCS_HMAC_ACCESS_KEY_ID ||
    env.GCP_ACCESS_KEY_ID ||
    env.AWS_ACCESS_KEY_ID ||
    "";
  const secretAccessKey =
    env.GCS_SECRET_ACCESS_KEY ||
    env.GCS_SECRET ||
    env.GCS_HMAC_SECRET_ACCESS_KEY ||
    env.GCP_SECRET_ACCESS_KEY ||
    env.AWS_SECRET_ACCESS_KEY ||
    "";

  if (!accessKeyId.trim() || !secretAccessKey.trim()) {
    return null;
  }
  return {
    accessKeyId: accessKeyId.trim(),
    secretAccessKey: secretAccessKey.trim(),
  };
}

function applyCors(headers: Headers): Headers {
  for (const [k, v] of CORS_BASE_HEADERS) {
    headers.set(k, v);
  }
  return headers;
}

function jsonResponse(body: unknown, status: number, extra?: HeadersInit): Response {
  const headers = new Headers(extra);
  headers.set("Content-Type", "application/json; charset=UTF-8");
  applyCors(headers);
  return new Response(JSON.stringify(body), { status, headers });
}

function textErrorResponse(
  message: string,
  status: number,
  extra?: HeadersInit
): Response {
  const headers = new Headers(extra);
  headers.set("Content-Type", "text/plain; charset=UTF-8");
  applyCors(headers);
  return new Response(message, { status, headers });
}

/**
 * Validates raw URL pathname before routing or forwarding to GCS.
 * Returns normalized object key (no leading slash) or null if invalid/unsafe.
 */
function sanitizeObjectKey(rawPathname: string): string | null {
  if (!rawPathname || rawPathname === "/") {
    return null;
  }
  if (rawPathname.includes("\\") || rawPathname.includes("\0") || rawPathname.includes("//")) {
    return null;
  }

  let decoded: string;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    return null;
  }

  if (decoded.includes("\\") || decoded.includes("\0") || decoded.includes("//")) {
    return null;
  }

  const trimmed = decoded.replace(/^\/+/, "");
  if (!trimmed) {
    return null;
  }

  const segments = trimmed.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      return null;
    }
  }

  return trimmed;
}

/**
 * Maps an incoming URL to a private GCS bucket and caching/Range policy.
 * Returns `null` if the path is not permitted on that hostname.
 */
export function resolveRoute(url: URL, env: Env): RouteTarget | null {
  const objectKey = sanitizeObjectKey(url.pathname);
  if (!objectKey) {
    return null;
  }

  const hostname = url.hostname.toLowerCase();
  const arpegeHost = (env.ARPEGE_HOST || DEFAULT_ARPEGE_HOST).toLowerCase();
  const arpegeBucket = env.ARPEGE_BUCKET || DEFAULT_ARPEGE_BUCKET;
  const aeroHost = (env.AERO_HOST || DEFAULT_AERO_HOST).toLowerCase();
  const aeroBucket = env.AERO_BUCKET || DEFAULT_AERO_BUCKET;
  const radarBucket = env.RADAR_BUCKET || env.GCS_BUCKET || DEFAULT_RADAR_BUCKET;

  if (hostname === arpegeHost || hostname === aeroHost) {
    if (hostname === arpegeHost) {
      if (objectKey === "arpege_short_term.bin") {
        return {
          kind: "arpege",
          mode: "arpege-bin",
          bucket: arpegeBucket,
          objectKey,
        };
      }
      if (objectKey === "arpege_short_term_metadata.json") {
        return {
          kind: "arpege",
          mode: "arpege-meta",
          bucket: arpegeBucket,
          objectKey,
        };
      }
    }
    if (hostname === aeroHost) {
      if (AERO_BIN_KEYS.has(objectKey)) {
        return {
          kind: "aero",
          mode: "aero-bin",
          bucket: aeroBucket,
          objectKey,
        };
      }
      if (AERO_META_KEYS.has(objectKey)) {
        return {
          kind: "aero",
          mode: "aero-meta",
          bucket: aeroBucket,
          objectKey,
        };
      }
    }
    return null;
  }

  return {
    kind: "radar",
    mode: objectKey === "metadata.bin" ? "radar-meta" : "radar-image",
    bucket: radarBucket,
    objectKey,
  };
}

function buildUpstreamErrorResponse(
  status: number,
  statusText: string
): Response {
  if (status === 404) {
    return textErrorResponse("Erreur Storage: Not Found", 404);
  }
  const safeLabel = statusText || "Upstream Error";
  return textErrorResponse(`Erreur Storage: ${safeLabel}`, status);
}

function buildSuccessHeaders(
  upstreamHeaders: Headers,
  options: {
    cacheControl: string;
    cacheStatus: "HIT" | "MISS" | "BYPASS";
    preserveDate?: boolean;
  }
): Headers {
  const headers = new Headers(upstreamHeaders);
  headers.set("Cache-Control", options.cacheControl);
  headers.set("X-Gateway-Cache", options.cacheStatus);
  headers.set("Accept-Ranges", headers.get("Accept-Ranges") || "bytes");

  if (!options.preserveDate) {
    // Allow edge runtime to manage Date unless required (radar metadata.bin uses Date).
  }

  // Avoid leaking internal GCS upload/auth headers while keeping standard metadata intact.
  headers.delete("set-cookie");
  applyCors(headers);
  return headers;
}

function getDefaultEdgeCache(deps?: WorkerDeps): Cache | null {
  if (deps && deps.cache !== undefined) {
    return deps.cache;
  }
  if (typeof caches !== "undefined" && caches && "default" in caches) {
    return (caches as unknown as { default: Cache }).default;
  }
  return null;
}

function getCacheTtlForMode(mode: RouteTarget["mode"], env: Env): number {
  switch (mode) {
    case "arpege-meta":
      return parsePositiveInt(env.ARPEGE_META_CACHE_TTL, DEFAULT_ARPEGE_META_CACHE_TTL);
    case "aero-meta":
      return parsePositiveInt(env.AERO_META_CACHE_TTL, DEFAULT_AERO_META_CACHE_TTL);
    case "radar-meta":
      return parsePositiveInt(env.RADAR_META_CACHE_TTL, DEFAULT_RADAR_META_CACHE_TTL);
    case "radar-image":
      return parsePositiveInt(env.RADAR_IMAGE_CACHE_TTL, DEFAULT_RADAR_IMAGE_CACHE_TTL);
    case "arpege-bin":
    case "aero-bin":
      return 0;
  }
}

function getClientIp(request: Request): string {
  return (
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
    "unknown"
  );
}

export async function handleRequest(
  request: Request,
  env: Env,
  ctx?: Pick<ExecutionContext, "waitUntil">,
  deps?: WorkerDeps
): Promise<Response> {
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    const headers = new Headers();
    for (const [k, v] of CORS_PREFLIGHT_HEADERS) {
      headers.set(k, v);
    }
    return new Response(null, { status: 204, headers });
  }

  const url = new URL(request.url);

  if (method === "GET" && url.pathname === "/health") {
    return jsonResponse(
      {
        status: "ok",
        service: "themeteo-gcs-gateway",
        routes: {
          radar: {
            host: env.RADAR_HOST || DEFAULT_RADAR_HOST,
          },
          arpege: {
            host: env.ARPEGE_HOST || DEFAULT_ARPEGE_HOST,
            paths: ["/arpege_short_term.bin", "/arpege_short_term_metadata.json"],
            maxRangeBytes: parsePositiveInt(
              env.ARPEGE_MAX_RANGE_BYTES,
              DEFAULT_ARPEGE_MAX_RANGE_BYTES
            ),
          },
          aero: {
            host: env.AERO_HOST || DEFAULT_AERO_HOST,
            paths: [
              "/aero/arome_aviation_sfc.bin",
              "/aero/arome_aviation_sfc_metadata.json",
              "/aero/arome_aviation_prof.bin",
              "/aero/arome_aviation_prof_metadata.json",
            ],
            maxRangeBytes: parsePositiveInt(
              env.AERO_MAX_RANGE_BYTES,
              DEFAULT_AERO_MAX_RANGE_BYTES
            ),
          },
        },
        cacheEnabled: (env.ENABLE_CACHE ?? "true").toLowerCase() !== "false",
      },
      200
    );
  }

  if (method !== "GET" && method !== "HEAD") {
    return textErrorResponse("Method Not Allowed", 405, {
      Allow: "GET, HEAD, OPTIONS",
    });
  }

  // Explicitly detect empty or traversal paths before route resolution.
  if (url.pathname === "/" || url.pathname === "") {
    return textErrorResponse("Erreur Storage: Not Found", 404);
  }
  const sanitizedKey = sanitizeObjectKey(url.pathname);
  if (!sanitizedKey) {
    return textErrorResponse("Invalid object path", 400);
  }

  const route = resolveRoute(url, env);
  if (!route) {
    return textErrorResponse("Erreur Storage: Not Found", 404);
  }

  const creds = getHmacCredentials(env);
  if (!creds) {
    return jsonResponse(
      {
        error: "Server Misconfiguration",
        message: "Missing GCS HMAC credentials (GCS_ACCESS_KEY_ID / GCS_SECRET_ACCESS_KEY or GCS_ACCESS_KEY / GCS_SECRET).",
      },
      500
    );
  }

  const fetchFn = deps?.fetchFn ?? fetch;
  const now = deps?.now ? deps.now() : new Date();
  const clientIp = getClientIp(request);
  const isCacheEnabled = (env.ENABLE_CACHE ?? "true").toLowerCase() !== "false";
  const edgeCache = isCacheEnabled ? getDefaultEdgeCache(deps) : null;

  // --- Binary Range endpoints (ARPEGE & Aero): strict single-range streaming, NEVER cached as full object ---
  if (route.mode === "arpege-bin" || route.mode === "aero-bin") {
    let rangeHeader: string | undefined;
    if (method === "GET") {
      const maxRangeBytes = route.mode === "aero-bin"
        ? parsePositiveInt(env.AERO_MAX_RANGE_BYTES, DEFAULT_AERO_MAX_RANGE_BYTES)
        : parsePositiveInt(env.ARPEGE_MAX_RANGE_BYTES, DEFAULT_ARPEGE_MAX_RANGE_BYTES);
      const parsedRange = parseSingleByteRange(
        request.headers.get("Range"),
        maxRangeBytes
      );
      if (!parsedRange.ok) {
        return textErrorResponse(
          `Range Not Satisfiable: ${parsedRange.reason}`,
          416,
          { "Accept-Ranges": "bytes" }
        );
      }
      rangeHeader = parsedRange.range.normalizedHeader;
    }

    if (env.BIN_RANGE_LIMITER) {
      const { success } = await env.BIN_RANGE_LIMITER.limit({ key: `bin:${clientIp}` });
      if (!success) {
        return textErrorResponse("Too Many Requests", 429, { "Retry-After": "60" });
      }
    }

    const signed = await signGcsRequest({
      method,
      bucket: route.bucket,
      objectKey: route.objectKey,
      accessKeyId: creds.accessKeyId,
      secretAccessKey: creds.secretAccessKey,
      region: env.GCS_REGION || "auto",
      now,
      rangeHeader,
      forceIdentityEncoding: true,
    });

    let upstream: Response;
    try {
      // Bypass Cloudflare's subrequest cache: .bin is a default-cached extension,
      // and cached subrequests may convert cold HEAD to GET (breaking SigV4) or strip Range.
      // Do NOT combine `cf.cacheTtl` with `cache: "no-store"` — Workers throws:
      // "CacheTtl: 0, is not compatible with cache: no-store header."
      upstream = await fetchFn(signed.url, {
        method,
        headers: signed.headers,
        cache: "no-store",
      } as RequestInit);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return jsonResponse(
        { error: "Bad Gateway", message: "Failed to reach GCS upstream.", detail },
        502
      );
    }

    if (!upstream.ok && upstream.status !== 206) {
      await upstream.body?.cancel();
      return buildUpstreamErrorResponse(upstream.status, upstream.statusText);
    }

    // Critical egress guardrail: refuse full 200 OK payload on GET for 884 MB binary.
    if (method === "GET" && upstream.status !== 206) {
      await upstream.body?.cancel();
      return jsonResponse(
        {
          error: "Bad Gateway",
          message: `Refusing non-partial upstream response (${upstream.status}) for Range request.`,
        },
        502
      );
    }

    const headers = buildSuccessHeaders(upstream.headers, {
      cacheControl: "no-store",
      cacheStatus: "BYPASS",
    });

    return new Response(method === "HEAD" ? null : upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers,
    });
  }

  // --- Metadata & radar images (always cached at Edge on GET; ignore client Range to prevent cache bypass) ---
  const cacheTtl = getCacheTtlForMode(route.mode, env);
  const canUseEdgeCache = Boolean(edgeCache) && method === "GET" && cacheTtl > 0;

  const cacheKeyUrl = `https://${url.hostname.toLowerCase()}/${route.objectKey}`;
  const cacheKeyRequest = canUseEdgeCache
    ? new Request(cacheKeyUrl, { method: "GET" })
    : null;

  if (canUseEdgeCache && edgeCache && cacheKeyRequest) {
    const cached = await edgeCache.match(cacheKeyRequest);
    if (cached) {
      const cachedHeaders = new Headers(cached.headers);
      cachedHeaders.set("X-Gateway-Cache", "HIT");
      applyCors(cachedHeaders);
      return new Response(cached.body, {
        status: cached.status,
        statusText: cached.statusText,
        headers: cachedHeaders,
      });
    }
  }

  if (env.META_IMG_LIMITER) {
    const { success } = await env.META_IMG_LIMITER.limit({ key: `meta:${clientIp}` });
    if (!success) {
      return textErrorResponse("Too Many Requests", 429, { "Retry-After": "60" });
    }
  }

  const signed = await signGcsRequest({
    method,
    bucket: route.bucket,
    objectKey: route.objectKey,
    accessKeyId: creds.accessKeyId,
    secretAccessKey: creds.secretAccessKey,
    region: env.GCS_REGION || "auto",
    now,
  });

  let upstream: Response;
  try {
    // Bypass Cloudflare's subrequest cache: .webp and .bin are default-cached extensions,
    // so cached subrequests convert cold HEAD into GET (causing GCS SigV4 403).
    // Do NOT combine `cf.cacheTtl` with `cache: "no-store"` — Workers throws:
    // "CacheTtl: 0, is not compatible with cache: no-store header."
    // Edge caching is managed explicitly via caches.default above.
    upstream = await fetchFn(signed.url, {
      method,
      headers: signed.headers,
      cache: "no-store",
    } as RequestInit);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return jsonResponse(
      { error: "Bad Gateway", message: "Failed to reach GCS upstream.", detail },
      502
    );
  }

  if (!upstream.ok && upstream.status !== 206) {
    await upstream.body?.cancel();
    return buildUpstreamErrorResponse(upstream.status, upstream.statusText);
  }

  const cacheControl =
    route.mode === "arpege-meta" || route.mode === "aero-meta"
      ? `public, max-age=0, s-maxage=${cacheTtl}, must-revalidate`
      : route.mode === "radar-meta"
        ? `public, max-age=${cacheTtl}, s-maxage=${cacheTtl}`
        : `public, max-age=${cacheTtl}, immutable`;

  const responseHeaders = buildSuccessHeaders(upstream.headers, {
    cacheControl,
    cacheStatus: canUseEdgeCache ? "MISS" : "BYPASS",
    preserveDate: route.mode === "radar-meta",
  });

  const response = new Response(method === "HEAD" ? null : upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders,
  });

  if (canUseEdgeCache && edgeCache && cacheKeyRequest && response.status === 200) {
    const putPromise = edgeCache.put(cacheKeyRequest, response.clone());
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(putPromise);
    } else {
      await putPromise;
    }
  }

  return response;
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext
  ): Promise<Response> {
    return handleRequest(request, env, ctx);
  },
};
