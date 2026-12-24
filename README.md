# TheMeteo GCS Gateway — Cloudflare Worker

Passerelle Cloudflare Worker (TypeScript, **zéro dépendance runtime**, signature **AWS SigV4** via Web Crypto) servant des buckets **Google Cloud Storage privés** via votre domaine Cloudflare `19374629.xyz`.

Elle regroupe deux fonctions dans un seul Worker :

1. **Images radar** (`radar-images.19374629.xyz/*`) → bucket privé `gs://radar_images.19374629.xyz` (remplace l'ancien Worker `radar-images-worker`, dont le code source d'origine récupéré est sauvegardé dans `legacy/radar-images-worker.js`, en corrigeant le cache de `metadata.bin` à `60 s` et la prise en charge propre de `HEAD`).
2. **Prévisions ARPEGE** (`weatherdata.19374629.xyz/arpege_short_term*`) → bucket privé `gs://themeteo-arpege-723485906637` (streaming **HTTP `Range` strict `206 Partial Content`** afin d'éviter l'egress Carrier Peering GCP→R2 tout en ne modifiant pas l'application Android).

---

## Architecture & Routage

| Route Cloudflare | Bucket GCS privé | Comportement |
|---|---|---|
| `radar-images.19374629.xyz/metadata.bin` | `radar_images.19374629.xyz` | `GET` / `HEAD`, cache Edge `60 s`, en-tête `Date` conservé pour `RadarRepository.kt` |
| `radar-images.19374629.xyz/radar_*.webp` | `radar_images.19374629.xyz` | `GET` / `HEAD`, cache Edge `7 jours` (`immutable`), `404` → `Erreur Storage: Not Found` |
| `weatherdata.19374629.xyz/arpege_short_term_metadata.json` | `themeteo-arpege-723485906637` | `GET` / `HEAD`, `Cache-Control: public, max-age=0, s-maxage=60, must-revalidate` |
| `weatherdata.19374629.xyz/arpege_short_term.bin` | `themeteo-arpege-723485906637` | `GET` **avec `Range` simple borné obligatoire** (max `1 MiB`), `HEAD` autorisé sans `Range`, **jamais mis en cache complet** (`cf.cacheTtl = 0`) |
| `GET /health` | — | Diagnostic JSON des routes et buckets (aucun secret exposé) |

Tout autre chemin sur `weatherdata.19374629.xyz` retourne `404` : vos autres fichiers (`arome_*`, `ifs_*`, `global_extended_*`) ne sont **pas** interceptés par ce Worker et continuent d'être servis directement par Cloudflare R2.

---

## Protections anti-egress sur `arpege_short_term.bin`

Le fichier binaire ARPEGE pèse ~884 Mo, alors que l'application Android ne lit que ~2 400 octets par requête :

1. **Refus des `GET` sans `Range` valide** : absence de `Range`, multi-ranges (`bytes=0-10,20-30`), plages ouvertes (`bytes=0-`), suffixes (`bytes=-500`) ou taille > `ARPEGE_MAX_RANGE_BYTES` (défaut `1048576` octets / 1 MiB) → **`416 Range Not Satisfiable`** sans même contacter GCS.
2. **Désactivation du cache Edge sur `.bin`** : `cf: { cacheTtl: 0, cacheEverything: false }` et aucun appel à `caches.default`, empêchant Cloudflare de télécharger les 884 Mo en arrière-plan.
3. **Garde-fou `206` strict** : si GCS répond `200 OK` sur un `GET` de `arpege_short_term.bin`, le flux est immédiatement annulé (`upstream.body.cancel()`) et le Worker renvoie **`502 Bad Gateway`**.
4. **Signature SigV4 compatible GCS** : seuls `host;x-amz-content-sha256;x-amz-date` sont signés (`Accept-Encoding` est volontairement exclu de `SignedHeaders` car Google Front End peut le réécrire en transit et provoquer des `SignatureDoesNotMatch`).

---

## Installation & Déploiement

### 1. Prérequis
- Node.js 22+
- Compte Cloudflare avec la zone `19374629.xyz`
- Paire de clés **HMAC Google Cloud Storage** ayant accès en lecture aux buckets `radar_images.19374629.xyz` et `themeteo-arpege-723485906637` (Google Cloud Console → **Cloud Storage → Settings → Interoperability**)

### 2. Tests et vérification locale
```bash
npm install
npm run typecheck
npm test
```

Pour tester en local avec Wrangler :
```bash
cp .dev.vars.example .dev.vars
# Renseignez GCS_ACCESS_KEY_ID et GCS_SECRET_ACCESS_KEY dans .dev.vars
npm run dev
```

### 3. Secrets & déploiement sur Cloudflare
Le `wrangler.toml` cible le Worker existant **`radar-images-worker`** afin de réutiliser en place les secrets HMAC (`GCS_ACCESS_KEY`, `GCS_SECRET`, `GCS_BUCKET`) et le Custom Domain `radar-images.19374629.xyz` déjà configurés :

```bash
npx wrangler login
# Uniquement si vous créez un nouveau Worker ou renouvelez les clés :
npx wrangler secret put GCS_ACCESS_KEY_ID
npx wrangler secret put GCS_SECRET_ACCESS_KEY
npm run deploy
```

*(Les alias de secrets `GCS_ACCESS_KEY` / `GCS_SECRET` / `GCS_BUCKET` utilisés par le Worker existant `radar-images-worker`, ainsi que `GCS_HMAC_ACCESS_KEY_ID` / `GCS_HMAC_SECRET_ACCESS_KEY`, `GCP_ACCESS_KEY_ID` / `GCP_SECRET_ACCESS_KEY` et `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`, sont reconnus automatiquement. `GCS_BUCKET` n'est jamais exposé par `/health`.)*

### 4. Configuration du routage dans Cloudflare
Déclaré dans `wrangler.toml` (`[[routes]]`) pour **`radar-images-worker`** sur la zone `19374629.xyz` :

1. **Radar (Custom Domain existant)** :
   - Pattern : `radar-images.19374629.xyz` (`custom_domain = true`)
2. **ARPEGE (Worker Route devant le Custom Domain R2)** :
   - Pattern : `weatherdata.19374629.xyz/arpege_short_term*`
   - Zone : `19374629.xyz`

---

## Vérifications (`curl`)

```bash
# 1. Santé du Worker
curl -s https://radar-images.19374629.xyz/health

# 2. Radar : metadata.bin (GET + HEAD)
curl -i https://radar-images.19374629.xyz/metadata.bin
curl -I https://radar-images.19374629.xyz/metadata.bin

# 3. ARPEGE : metadata JSON
curl -i https://weatherdata.19374629.xyz/arpege_short_term_metadata.json

# 4. ARPEGE : GET sans Range -> doit renvoyer 416
curl -i https://weatherdata.19374629.xyz/arpege_short_term.bin

# 5. ARPEGE : GET avec Range (2 400 octets) -> doit renvoyer 206 Partial Content
curl -i -H "Range: bytes=0-2399" https://weatherdata.19374629.xyz/arpege_short_term.bin --output /dev/null

# 6. ARPEGE : HEAD sans Range -> doit renvoyer 200 (0 octet)
curl -I https://weatherdata.19374629.xyz/arpege_short_term.bin
```
