import { hasExpired } from '../../lib/shareInput.ts';
import crypto from 'node:crypto';
import { getStorage } from '../../lib/storage.ts';
import { isInlineText } from '../../lib/text.ts';
import { getBaseUrl } from '../../lib/config.ts';
import { PAGE_ASSET_NAME } from '../../lib/shares.ts';
import { issuePageDbToken } from '../../lib/pageDb.ts';
import { UNTRUSTED_CONTENT_POLICY } from '../../lib/sandbox.ts';
import {
  renderSharePage,
  injectUploadedHtml,
  renderPasswordPrompt,
} from '../../lib/renderer.ts';
import {
  verifyUnlockCookieValue,
  unlockBinding,
  getUnlockCookieFromRequest,
} from '../../lib/auth.ts';

const SLUG_REGEX = /^[a-z0-9]+(-[a-z0-9]+)*$/;

const UPLOADED_PAGE_SANDBOX = UNTRUSTED_CONTENT_POLICY;
/**
 * The pages this service renders itself (a folder's page, the password prompt) run no script, so
 * none is allowed: a link or markup that slipped past the renderer still cannot run on this origin.
 */
const RENDERED_PAGE_POLICY = "script-src 'none'; object-src 'self'; base-uri 'none'; form-action 'self'";

/**
 * The text of every asset small enough to show in the page, so a note reads as itself rather than
 * as a download card. A read that fails leaves that asset as a card rather than failing the page.
 */
async function readInlineText(
  storage: ReturnType<typeof getStorage>,
  meta: Awaited<ReturnType<ReturnType<typeof getStorage>['getMeta']>>,
): Promise<Record<string, string>> {
  if (!meta) return {};
  const entries = await Promise.all(
    meta.assets
      .filter((a) => isInlineText(a.name, a.contentType, a.sizeBytes))
      .map(async (a) => {
        try {
          const asset = await storage.getAsset(meta.slug, a.name);
          if (!asset || !asset.stream) return null;
          return [a.name, await new Response(asset.stream).text()] as const;
        } catch {
          return null;
        }
      }),
  );
  return Object.fromEntries(entries.filter((e): e is readonly [string, string] => e !== null));
}

export async function GET(
  request: Request,
  { params }: { params: Promise<{ slug: string }> }
) {
  const { slug } = await params;
  for (let attempt = 1; attempt <= 3; attempt++) {
    const response = await serveShare(request, slug);
    if (response) return response;
  }
  return new Response('This page is being changed. Try again in a moment.', {
    status: 503,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
      'Retry-After': '1',
      'X-Robots-Tag': 'noindex, nofollow',
    },
  });
}

/** The answer for a share, or null when it changed while it was being read and has to be read again. */
async function serveShare(request: Request, slug: string): Promise<Response | null> {

  if (!SLUG_REGEX.test(slug)) {
    return new Response('Not Found', {
      status: 404,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'X-Robots-Tag': 'noindex, nofollow',
      },
    });
  }

  const storage = getStorage();
  const meta = await storage.getMeta(slug);

  if (!meta) {
    return new Response('Not Found', {
      status: 404,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'X-Robots-Tag': 'noindex, nofollow',
      },
    });
  }

  // Phase 2: Expiry evaluation
  if (hasExpired(meta.expiresAt)) {
    return new Response('Not Found', {
      status: 404,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'X-Robots-Tag': 'noindex, nofollow',
      },
    });
  }

  // Phase 2: Password protection evaluation
  const isProtected = Boolean(meta.passwordHash);
  if (isProtected) {
    const cookieValue = getUnlockCookieFromRequest(request, slug);
    const isUnlocked = verifyUnlockCookieValue(cookieValue, slug, unlockBinding(meta));

    if (!isUnlocked) {
      const url = new URL(request.url);
      const hasError = url.searchParams.get('error') === '1';
      const promptHtml = renderPasswordPrompt(slug, hasError);
      return new Response(promptHtml, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'private, no-cache',
          'X-Robots-Tag': 'noindex, nofollow',
          'Content-Security-Policy': RENDERED_PAGE_POLICY,
        },
      });
    }
  }

  // A share can be changed in place and keep its URL, so every copy has to be revalidated. Its files
  // follow the same rule.
  let cacheControl = 'public, max-age=0, must-revalidate';
  if (isProtected) {
    cacheControl = 'private, no-cache';
  } else if (meta.expiresAt) {
    cacheControl = 'private, max-age=0, must-revalidate';
  }

  const baseUrl = getBaseUrl();
  let contentHtml = '';
  // An uploaded page is HTML we did not write, served from the same origin as every other share.
  // The sandbox directive gives it an opaque origin, so document.cookie is empty, storage throws,
  // and a fetch back to this origin is cross-origin and unauthenticated — an uploaded page cannot
  // reach another share's unlock cookie. allow-scripts keeps ordinary pages working; it is safe
  // only while allow-same-origin is absent, and allow-same-origin must never be added.
  let sandboxPolicy: string | null = null;

  if (meta.kind === 'uploaded') {
    const htmlAsset = await storage.getAsset(slug, PAGE_ASSET_NAME);
    if (htmlAsset) {
      const response = new Response(htmlAsset.stream);
      const rawHtml = await response.text();
      // The record said that this page is open to anyone. If it has changed since, the document may be
      // one that came with a password.
      if (!isProtected && (await storage.getMeta(slug))?.rev !== meta.rev) return null;
      // The page token is handed out here and only here: after the expiry check and the password gate.
      const pageDb = meta.database
        ? { endpoint: `${baseUrl}/api/db/${slug}`, token: issuePageDbToken(meta) }
        : undefined;
      contentHtml = injectUploadedHtml(rawHtml, meta, { pageDb });
      sandboxPolicy = UPLOADED_PAGE_SANDBOX;
    } else {
      contentHtml = renderSharePage(meta, baseUrl, await readInlineText(storage, meta));
    }
  } else {
    contentHtml = renderSharePage(meta, baseUrl, await readInlineText(storage, meta));
  }

  // ETag for revalidation
  const etag = `"${crypto.createHash('sha256').update(contentHtml).digest('base64url')}"`;
  const headers: Record<string, string> = {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': cacheControl,
    'X-Robots-Tag': 'noindex, nofollow',
    'X-Content-Type-Options': 'nosniff',
    ETag: etag,
  };
  headers['Content-Security-Policy'] = sandboxPolicy ?? RENDERED_PAGE_POLICY;

  const ifNoneMatch = request.headers.get('if-none-match');
  if (ifNoneMatch === etag) {
    return new Response(null, { status: 304, headers });
  }

  return new Response(contentHtml, { status: 200, headers });
}
