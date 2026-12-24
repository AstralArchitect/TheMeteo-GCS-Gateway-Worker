/**
 * Code source d'origine récupéré tel quel depuis le Cloudflare Worker déployé
 * `radar-images-worker` (déployé le 2026-07-27T09:23:54Z, compatibility_date 2024-01-01).
 *
 * Configuration Cloudflare observée lors de la récupération :
 * - Custom Domain : radar-images.19374629.xyz (zone 19374629.xyz)
 * - Secrets (noms uniquement) : GCS_ACCESS_KEY, GCS_SECRET, GCS_BUCKET
 * - Dépendance bundler d'origine : aws4fetch
 *
 * Conservé comme sauvegarde de référence. Le Worker unifié (Radar + ARPEGE)
 * est implémenté dans `src/index.ts` (zéro dépendance runtime).
 */
import { AwsClient } from "aws4fetch";

export default {
  async fetch(request, env, ctx) {
    if (!["GET", "HEAD", "OPTIONS"].includes(request.method)) {
      return new Response("Méthode non autorisée", { status: 405 });
    }
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Range",
          "Access-Control-Max-Age": "86400",
        },
      });
    }
    const cache = caches.default;
    let response = await cache.match(request);
    if (response) {
      return response;
    }
    const aws = new AwsClient({
      accessKeyId: env.GCS_ACCESS_KEY,
      secretAccessKey: env.GCS_SECRET,
      service: "s3",
      region: "auto",
    });
    const bucketName = env.GCS_BUCKET || "radar_images.19374629.xyz";
    const targetUrl = `https://storage.googleapis.com/${bucketName}${url.pathname}${url.search}`;
    const headers = {};
    const rangeHeader = request.headers.get("Range");
    if (rangeHeader) {
      headers["Range"] = rangeHeader;
    }
    try {
      const signedRequest = await aws.sign(targetUrl, {
        method: request.method,
        headers,
      });
      const gcsResponse = await fetch(signedRequest);
      if (!gcsResponse.ok) {
        return new Response(`Erreur Storage: ${gcsResponse.statusText}`, {
          status: gcsResponse.status,
        });
      }
      response = new Response(gcsResponse.body, gcsResponse);
      response.headers.set("Cache-Control", "public, max-age=604800, immutable");
      response.headers.set("Access-Control-Allow-Origin", "*");
      if (gcsResponse.status === 200 || gcsResponse.status === 206) {
        ctx.waitUntil(cache.put(request, response.clone()));
      }
      return response;
    } catch (error) {
      return new Response(`Erreur interne du Worker: ${error.message}`, {
        status: 500,
      });
    }
  },
};
