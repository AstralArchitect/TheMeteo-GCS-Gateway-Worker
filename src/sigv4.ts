import type { ParseRangeResult } from "./types.ts";

export const GCS_XML_HOST = "storage.googleapis.com";
export const EMPTY_PAYLOAD_SHA256 =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const TEXT_ENCODER = new TextEncoder();

/**
 * RFC 3986 percent-encoding required by AWS Signature Version 4.
 * Keeps unreserved characters A-Z a-z 0-9 - _ . ~ verbatim.
 */
export function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (char) =>
    "%" + char.charCodeAt(0).toString(16).toUpperCase()
  );
}

/**
 * Encodes `<bucket>/<objectKey>` path-style for storage.googleapis.com,
 * encoding each path segment independently while keeping `/` delimiters.
 */
export function encodeObjectPath(bucket: string, objectKey: string): string {
  const cleanKey = objectKey.replace(/^\/+/, "");
  const segments = [bucket, ...cleanKey.split("/")].map(encodeRfc3986);
  return segments.join("/");
}

/**
 * Strictly validates a single bounded HTTP byte range (`bytes=<start>-<end>`).
 * Rejects missing headers, multi-ranges, open-ended ranges, suffix ranges,
 * inverted bounds, and ranges larger than `maxBytes`.
 */
export function parseSingleByteRange(
  headerValue: string | null | undefined,
  maxBytes: number
): ParseRangeResult {
  if (!headerValue) {
    return { ok: false, reason: "Missing Range header." };
  }

  const trimmed = headerValue.trim();
  const match = /^bytes=(\d+)-(\d+)$/.exec(trimmed);
  if (!match) {
    return {
      ok: false,
      reason: "Only a single bounded byte range (bytes=start-end) is allowed.",
    };
  }

  const start = Number(match[1]);
  const end = Number(match[2]);

  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end)) {
    return { ok: false, reason: "Byte range bounds are out of safe integer range." };
  }

  if (end < start) {
    return { ok: false, reason: "Byte range end must be greater than or equal to start." };
  }

  const length = end - start + 1;
  if (length <= 0 || length > maxBytes) {
    return {
      ok: false,
      reason: `Requested range length (${length} bytes) exceeds maximum (${maxBytes} bytes).`,
    };
  }

  return {
    ok: true,
    range: {
      start,
      end,
      length,
      normalizedHeader: `bytes=${start}-${end}`,
    },
  };
}

function toHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

async function hmacSha256(
  key: BufferSource,
  message: string
): Promise<ArrayBuffer> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return crypto.subtle.sign("HMAC", cryptoKey, TEXT_ENCODER.encode(message));
}

async function sha256Hex(message: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(message));
  return toHex(digest);
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const iso = date.toISOString(); // YYYY-MM-DDTHH:mm:ss.sssZ
  const dateStamp = iso.slice(0, 10).replace(/-/g, "");
  const timeStamp = iso.slice(11, 19).replace(/:/g, "");
  return {
    amzDate: `${dateStamp}T${timeStamp}Z`,
    dateStamp,
  };
}

export interface SignGcsRequestInput {
  method: "GET" | "HEAD";
  bucket: string;
  objectKey: string;
  accessKeyId: string;
  secretAccessKey: string;
  region?: string;
  now?: Date;
  rangeHeader?: string;
  forceIdentityEncoding?: boolean;
}

export interface SignedGcsRequest {
  url: string;
  headers: Headers;
  canonicalRequest: string;
  stringToSign: string;
}

/**
 * Signs a GET or HEAD request for the Google Cloud Storage XML API using
 * AWS Signature Version 4 and Web Crypto (`crypto.subtle`).
 *
 * Only `host;x-amz-content-sha256;x-amz-date` are signed. Headers such as
 * `Accept-Encoding` and `Range` are intentionally excluded from SignedHeaders
 * because Google Front End may normalize `Accept-Encoding` in transit, which
 * would otherwise cause `SignatureDoesNotMatch` errors.
 */
export async function signGcsRequest(
  input: SignGcsRequestInput
): Promise<SignedGcsRequest> {
  const region = input.region?.trim() || "auto";
  const now = input.now ?? new Date();
  const { amzDate, dateStamp } = formatAmzDate(now);

  const canonicalUri = `/${encodeObjectPath(input.bucket, input.objectKey)}`;
  const url = `https://${GCS_XML_HOST}${canonicalUri}`;

  const canonicalHeaders =
    `host:${GCS_XML_HOST}\n` +
    `x-amz-content-sha256:${EMPTY_PAYLOAD_SHA256}\n` +
    `x-amz-date:${amzDate}\n`;
  const signedHeaders = "host;x-amz-content-sha256;x-amz-date";

  const canonicalRequest = [
    input.method,
    canonicalUri,
    "", // canonical query string (none)
    canonicalHeaders,
    signedHeaders,
    EMPTY_PAYLOAD_SHA256,
  ].join("\n");

  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;
  const hashedCanonicalRequest = await sha256Hex(canonicalRequest);

  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    hashedCanonicalRequest,
  ].join("\n");

  const kDate = await hmacSha256(
    TEXT_ENCODER.encode(`AWS4${input.secretAccessKey}`),
    dateStamp
  );
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, "s3");
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = toHex(await hmacSha256(kSigning, stringToSign));

  const headers = new Headers();
  headers.set("x-amz-content-sha256", EMPTY_PAYLOAD_SHA256);
  headers.set("x-amz-date", amzDate);
  headers.set(
    "Authorization",
    `AWS4-HMAC-SHA256 Credential=${input.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`
  );

  if (input.rangeHeader) {
    headers.set("Range", input.rangeHeader);
    headers.set("Accept-Encoding", "identity");
  } else if (input.forceIdentityEncoding) {
    headers.set("Accept-Encoding", "identity");
  }

  return {
    url,
    headers,
    canonicalRequest,
    stringToSign,
  };
}
