export interface Env {
  /** Primary GCS XML API HMAC credentials (set via `wrangler secret put`). */
  GCS_ACCESS_KEY_ID?: string;
  GCS_SECRET_ACCESS_KEY?: string;

  /** Optional compatibility aliases for existing Worker deployments (incl. live radar-images-worker). */
  GCS_ACCESS_KEY?: string;
  GCS_SECRET?: string;
  GCS_BUCKET?: string;
  GCS_HMAC_ACCESS_KEY_ID?: string;
  GCS_HMAC_SECRET_ACCESS_KEY?: string;
  GCP_ACCESS_KEY_ID?: string;
  GCP_SECRET_ACCESS_KEY?: string;
  AWS_ACCESS_KEY_ID?: string;
  AWS_SECRET_ACCESS_KEY?: string;

  /** Routing and bucket configuration (defined in wrangler.toml [vars]). */
  RADAR_HOST?: string;
  RADAR_BUCKET?: string;
  ARPEGE_HOST?: string;
  ARPEGE_BUCKET?: string;
  AERO_HOST?: string;
  AERO_BUCKET?: string;
  GCS_REGION?: string;

  /** Safety limit for single-range GET requests on arpege_short_term.bin / aero *.bin (bytes). */
  ARPEGE_MAX_RANGE_BYTES?: string;
  AERO_MAX_RANGE_BYTES?: string;

  /** Edge cache TTLs in seconds. */
  ARPEGE_META_CACHE_TTL?: string;
  AERO_META_CACHE_TTL?: string;
  RADAR_META_CACHE_TTL?: string;
  RADAR_IMAGE_CACHE_TTL?: string;

  /** Toggle Cloudflare Edge caching ("true" or "false"). Default: "true". */
  ENABLE_CACHE?: string;

  /** Native Cloudflare Workers Rate Limiting bindings. */
  BIN_RANGE_LIMITER?: RateLimitBinding;
  META_IMG_LIMITER?: RateLimitBinding;
}

export interface RateLimitBinding {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface ByteRange {
  start: number;
  end: number;
  length: number;
  normalizedHeader: string;
}

export type ParseRangeResult =
  | { ok: true; range: ByteRange }
  | { ok: false; reason: string };

export type RouteKind = "radar" | "arpege" | "aero";

export type RouteMode =
  | "radar-meta"
  | "radar-image"
  | "arpege-meta"
  | "arpege-bin"
  | "aero-meta"
  | "aero-bin";

export interface RouteTarget {
  kind: RouteKind;
  mode: RouteMode;
  bucket: string;
  objectKey: string;
}

export interface WorkerDeps {
  fetchFn?: typeof fetch;
  cache?: Cache | null;
  now?: () => Date;
}
