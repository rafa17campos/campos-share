import { hasExpired } from '../../../lib/shareInput.ts';
import { getStorage } from '../../../lib/storage.ts';
import { isValidAssetName } from '../../../lib/shares.ts';
import { servingOf } from '../../../lib/contentType.ts';
import {
  verifyUnlockCookieValue,
  unlockBinding,
  getUnlockCookieFromRequest,
} from '../../../lib/auth.ts';
import { UNTRUSTED_CONTENT_POLICY } from '../../../lib/sandbox.ts';

const SLUG_REGEX = /^[a-z0-9]+(-[a-z0-9]+)*$/;

function notFound(): Response {
  return new Response('Not Found', {
    status: 404,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'X-Robots-Tag': 'noindex, nofollow',
    },
  });
}

/**
 * The `Range` header when it asks for one range of bytes, which is what players seek with and
 * downloads resume with. Several ranges, or anything else, get the whole file, as HTTP allows.
 */
function singleRange(request: Request): string | undefined {
  if (request.method !== 'GET') return undefined;
  const asked = request.headers.get('range')?.trim().match(/^bytes=(?:(\d+)-(\d*)|-(\d+))$/i);
  if (!asked || (asked[2] && Number(asked[2]) < Number(asked[1]))) return undefined;
  return asked[0].toLowerCase();
}

export async function GET(
  request: Request,
  { params }: { params: Promise<{ slug: string; filename: string[] }> }
) {
  const { slug, filename } = await params;

  if (!SLUG_REGEX.test(slug) || !filename || filename.length === 0) {
    return notFound();
  }

  const assetName = filename.join('/');
  // Prevent path traversal or reserved system blobs (any segment starting with __)
  if (!isValidAssetName(assetName)) {
    return notFound();
  }

  const storage = getStorage();
  const meta = await storage.getMeta(slug);

  if (!meta) {
    return notFound();
  }

  // Phase 2: Expiry check
  if (hasExpired(meta.expiresAt)) {
    return notFound();
  }

  // Phase 2: Password protection check
  const isProtected = Boolean(meta.passwordHash);
  if (isProtected) {
    const cookieValue = getUnlockCookieFromRequest(request, slug);
    const isUnlocked = verifyUnlockCookieValue(cookieValue, slug, unlockBinding(meta));

    if (!isUnlocked) {
      return new Response('Unauthorized', {
        status: 401,
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          'Cache-Control': 'private, no-cache',
          'X-Robots-Tag': 'noindex, nofollow',
        },
      });
    }
  }

  // The served type comes from the record, never from the stored object. A presigned upload URL
  // carries an allowedContentTypes constraint that the store does not enforce (measured), so a
  // blob's own content type is attacker-influenced; __meta.json holds what was declared and
  // accepted. Serving the blob's type would let an upload land as text/html and run as script on
  // this origin, alongside every other share and its unlock cookie.
  const declared = meta.assets.find((a) => a.name === assetName)?.contentType;
  if (!declared) {
    return notFound();
  }

  // A file can be replaced in place and keep its URL, so nothing may cache it as immutable. Every
  // response carries the store's ETag and the browser's If-None-Match goes through to the store,
  // which answers 304 without moving the bytes when nothing changed.
  const ifNoneMatch = request.headers.get('if-none-match') ?? undefined;
  let asset = await storage.getAsset(slug, assetName, { ifNoneMatch, range: singleRange(request) });
  // If-Range asks for the part only if the file is still the one the caller has the rest of. It is
  // compared here, so it does not depend on the store doing it; a weak ETag never qualifies.
  const ifRange = request.headers.get('if-range')?.trim();
  if (asset?.contentRange && ifRange && (ifRange.startsWith('W/') || ifRange !== asset.etag)) {
    await asset.stream?.cancel();
    asset = await storage.getAsset(slug, assetName, { ifNoneMatch });
  }
  if (!asset) {
    return notFound();
  }

  let cacheControl = 'public, max-age=0, must-revalidate';
  if (isProtected) {
    cacheControl = 'private, no-cache';
  } else if (meta.expiresAt) {
    cacheControl = 'private, max-age=0, must-revalidate';
  }

  const { contentType, sandboxed } = servingOf(declared);
  const headers: Record<string, string> = {
    'Content-Type': contentType,
    'Cache-Control': cacheControl,
    'X-Robots-Tag': 'noindex, nofollow',
    'X-Content-Type-Options': 'nosniff',
    'Accept-Ranges': 'bytes',
    ETag: asset.etag,
  };
  // Anyone with the link can read an unprotected file, and a page published here has an opaque origin:
  // without this its scripts could not fetch a file published next to it.
  if (!isProtected) {
    headers['Access-Control-Allow-Origin'] = '*';
    headers['Access-Control-Expose-Headers'] = 'Accept-Ranges, Content-Range, ETag';
  }
  if (sandboxed) {
    headers['Content-Security-Policy'] = UNTRUSTED_CONTENT_POLICY;
  }

  if (asset.contentRange) headers['Content-Range'] = asset.contentRange;
  if (asset.contentRange && !asset.stream) {
    return new Response(null, { status: 416, headers });
  }
  if (asset.notModified || !asset.stream) {
    return new Response(null, { status: 304, headers });
  }

  headers['Content-Length'] = String(asset.size);
  return new Response(asset.stream, { status: asset.contentRange ? 206 : 200, headers });
}
