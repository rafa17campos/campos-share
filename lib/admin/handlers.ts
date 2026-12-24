/**
 * lib/admin/handlers.ts
 *
 * Every request under `/admin` enters through `handleAdmin`, so the checks sit in one place: the
 * panel exists only when configured, a write must come from the panel's own page, and past the
 * login nothing answers without a session. Anything that destroys published content also needs a
 * passkey signature for that one action, so a stolen or borrowed session can read and add, but not
 * delete or overwrite.
 *
 * The share operations are the ones in `lib/shares.ts`, as for `/api` and `/mcp`.
 */

import { clientAddress, RateLimiter } from '../mcp/ratelimit.ts';
import type { ShareInputBody, ShareInputRejection } from '../shareInput.ts';
import {
  PAGE_ASSET_NAME,
  SLUG_REGEX,
  appendAssets,
  createShare,
  deleteShare,
  isRejection,
  issueUploadUrls,
  listShares,
  removeAsset,
  replaceShare,
  syncAssetFromStorage,
  toShareDetail,
  type ShareDetail,
  type UploadRequest,
} from '../shares.ts';
import { getStorage, type ShareMeta, type StorageProvider } from '../storage.ts';
import { getAdminPasskeys, getAdminSecret, getAdminSite } from './config.ts';
import { ADMIN_HEADERS, adminPageResponse } from './pages.ts';
import { readAssertion, verifyAssertion } from './passkey.ts';
import {
  CHALLENGE_COOKIE,
  SESSION_COOKIE,
  clearCookie,
  createChallenge,
  createConfirmation,
  createSessionCookie,
  isConfirmed,
  readChallenge,
  readSession,
  type AdminSession,
} from './session.ts';

/** Login attempts per address. A signature cannot be guessed; this only keeps the noise down. */
export const adminLoginLimiter = new RateLimiter(30, 15 * 60 * 1000);

const CONFIRMATION_HEADER = 'x-admin-confirmation';

function json(body: unknown, status = 200, cookies: string[] = []): Response {
  const headers = new Headers({ ...ADMIN_HEADERS, 'Content-Type': 'application/json' });
  for (const c of cookies) headers.append('Set-Cookie', c);
  return new Response(JSON.stringify(body), { status, headers });
}

const rejected = (r: ShareInputRejection) => json({ error: r.error }, r.status);

/** The same answer the site gives to any unknown address. */
function notFound(): Response {
  return new Response('Not Found', {
    status: 404,
    headers: { ...ADMIN_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' },
  });
}

/**
 * Whether the request was made by a page of this very origin. SameSite=Strict is not enough: it
 * lets through every other subdomain of the same registrable domain.
 */
function isFromPanel(request: Request): boolean {
  if (request.headers.get('origin') !== getAdminSite().origin) return false;
  const site = request.headers.get('sec-fetch-site');
  return site === null || site === 'same-origin';
}

/** The path below `/admin`, decoded; null when it cannot be decoded. */
function readPath(request: Request): string[] | null {
  try {
    return new URL(request.url).pathname
      .replace(/^\/admin\/?/, '')
      .split('/')
      .filter(Boolean)
      .map(decodeURIComponent);
  } catch {
    return null;
  }
}

async function readBody(request: Request): Promise<Record<string, unknown> | null> {
  try {
    const body = await request.json();
    return body && typeof body === 'object' && !Array.isArray(body) ? body : null;
  } catch {
    return null;
  }
}

export async function handleAdmin(request: Request): Promise<Response> {
  if (!getAdminSecret()) return notFound();
  const path = readPath(request);
  if (!path) return notFound();
  const passkeys = getAdminPasskeys();

  if (path[0] !== 'api') {
    if (request.method !== 'GET' && request.method !== 'HEAD') return notFound();
    // The setup page changes nothing: it prints a public key for the owner to configure by hand.
    // It is open only until there is a passkey to log in with.
    if (path.length === 1 && path[0] === 'setup') {
      if (passkeys.length === 0 || (await readSession(request))) return adminPageResponse('setup', passkeys);
      return new Response(null, { status: 303, headers: { ...ADMIN_HEADERS, Location: '/admin' } });
    }
    if (path.length > 0 || passkeys.length === 0) return notFound();
    return adminPageResponse((await readSession(request)) ? 'panel' : 'login', passkeys);
  }

  if (passkeys.length === 0) return notFound();
  if (request.method !== 'GET' && !isFromPanel(request)) return json({ error: 'Forbidden' }, 403);

  const session = await readSession(request);
  const route = `${request.method} ${path.slice(1, 3).join('/')}`;
  if (path.length === 3 && route === 'POST passkey/options') return passkeyOptions(request, session);
  if (path.length === 3 && route === 'POST passkey/verify') return passkeyVerify(request, session);
  if (!session) return json({ error: 'Unauthorized' }, 401);
  if (path.length === 2 && route === 'POST logout') return json({}, 200, [clearCookie(SESSION_COOKIE)]);

  return handleShares(request, session, path.slice(1));
}

/* ------------------------------------------------------------------------------------------ */
/* Passkeys                                                                                     */
/* ------------------------------------------------------------------------------------------ */

/** A challenge to log in with, or to confirm the `action` in the body once logged in. */
async function passkeyOptions(request: Request, session: AdminSession | null): Promise<Response> {
  const body = await readBody(request);
  if (!body) return json({ error: 'Invalid JSON payload' }, 400);
  const { rpId } = getAdminSite();
  if (body.action === undefined) {
    // No list of passkeys: a visitor learns nothing, and the browser offers the ones it holds.
    const { challenge, setCookie } = await createChallenge(null);
    return json({ challenge, rpId, allow: [] }, 200, [setCookie]);
  }
  if (!session) return json({ error: 'Unauthorized' }, 401);
  if (typeof body.action !== 'string' || body.action.length > 512) {
    return json({ error: 'Field "action" must be a string' }, 400);
  }
  const { challenge, setCookie } = await createChallenge({ action: body.action, sid: session.id });
  return json({ challenge, rpId, allow: getAdminPasskeys().map((p) => p.id) }, 200, [setCookie]);
}

/** Checks the signature of the pending challenge and grants what that challenge was for. */
async function passkeyVerify(request: Request, session: AdminSession | null): Promise<Response> {
  const address = clientAddress(request);
  if (address !== 'unknown' && !session) {
    const limit = adminLoginLimiter.hit(address);
    if (!limit.allowed) return json({ error: 'Too many attempts' }, 429);
  }
  const spent = clearCookie(CHALLENGE_COOKIE);
  const pending = await readChallenge(request);
  const assertion = readAssertion(await readBody(request));
  const passkey =
    pending && assertion
      ? verifyAssertion(assertion, { challenge: pending.challenge, ...getAdminSite() }, getAdminPasskeys())
      : null;
  if (!pending || !passkey) {
    log('passkey-refused', session);
    return json({ error: 'Passkey not accepted' }, 401, [spent]);
  }
  if (pending.purpose === null) {
    log('login', { passkey });
    return json({}, 200, [spent, await createSessionCookie(passkey)]);
  }
  if (!session || session.id !== pending.purpose.sid) return json({ error: 'Unauthorized' }, 401, [spent]);
  return json({ confirmation: await createConfirmation(pending.purpose) }, 200, [spent]);
}

/** Runs `then` only when the request carries a passkey confirmation of exactly this action. */
async function confirmed(
  request: Request,
  session: AdminSession,
  action: string,
  then: () => Promise<Response>
): Promise<Response> {
  if (!(await isConfirmed(request.headers.get(CONFIRMATION_HEADER), session, action))) {
    return json({ error: 'Confirm this action with your passkey', action }, 403);
  }
  log(action, session);
  return then();
}

/** What happened and which passkey did it; never file content, titles or passwords. */
function log(event: string, who: Pick<AdminSession, 'passkey'> | null): void {
  console.info(JSON.stringify({ admin: event, passkey: who?.passkey.name ?? null }));
}

/* ------------------------------------------------------------------------------------------ */
/* Shares                                                                                       */
/* ------------------------------------------------------------------------------------------ */

type AdminShare = ShareDetail & { sizeBytes: number };

/** A page's size is not in its record, so it is asked of the store. */
async function toAdminShare(storage: StorageProvider, meta: ShareMeta): Promise<AdminShare> {
  const detail = toShareDetail(meta);
  if (meta.kind !== 'uploaded') return { ...detail, sizeBytes: detail.totalSize };
  const page = await storage.headAsset(meta.slug, PAGE_ASSET_NAME).catch(() => null);
  return { ...detail, sizeBytes: page?.size ?? 0 };
}

const LIST_BATCH = 10;

async function listForPanel(storage: StorageProvider): Promise<AdminShare[]> {
  const metas = await listShares(storage);
  const shares: AdminShare[] = [];
  for (let i = 0; i < metas.length; i += LIST_BATCH) {
    shares.push(...(await Promise.all(metas.slice(i, i + LIST_BATCH).map((m) => toAdminShare(storage, m)))));
  }
  return shares;
}

/** `path` is what follows `/admin/api`: uploads, shares, shares/{slug}, shares/{slug}/assets[/{name}]. */
async function handleShares(request: Request, session: AdminSession, path: string[]): Promise<Response> {
  const { method } = request;
  const storage = getStorage();
  const [resource, slug, sub, ...rest] = path;
  const name = rest.join('/');

  if (method === 'GET' && resource === 'shares' && path.length === 1) {
    return json(await listForPanel(storage));
  }

  if (method === 'DELETE' && resource === 'shares' && slug && SLUG_REGEX.test(slug)) {
    if (path.length === 2) {
      return confirmed(request, session, `delete-share:${slug}`, async () => {
        await deleteShare(storage, slug);
        return json({ shareDeleted: true });
      });
    }
    if (sub === 'assets' && name) {
      return confirmed(request, session, `delete-file:${slug}/${name}`, async () => {
        const result = await removeAsset(storage, slug, name);
        return isRejection(result) ? rejected(result) : json({ shareDeleted: result.shareDeleted });
      });
    }
  }

  if (method !== 'POST' && method !== 'PUT') return json({ error: 'Not Found' }, 404);
  const body = await readBody(request);
  if (!body) return json({ error: 'Invalid JSON payload' }, 400);

  if (method === 'POST' && resource === 'uploads' && path.length === 1) {
    return uploads(request, session, storage, body);
  }
  if (method === 'POST' && resource === 'shares' && path.length === 1) {
    const result = await createShare(storage, String(body.slug ?? ''), body as ShareInputBody);
    if (isRejection(result)) return rejected(result);
    log(`create-share:${result.meta.slug}`, session);
    return json(await toAdminShare(storage, result.meta), 201);
  }
  if (resource !== 'shares' || !slug) return json({ error: 'Not Found' }, 404);

  if (method === 'PUT' && path.length === 2) {
    return replacePage(request, session, storage, slug, body);
  }
  if (method === 'POST' && sub === 'assets' && !name) {
    const assets = Array.isArray(body.assets) ? body.assets : [];
    const result = await appendAssets(storage, slug, assets);
    if (isRejection(result)) return rejected(result);
    log(`add-files:${slug}`, session);
    return json(await toAdminShare(storage, result.meta));
  }
  // After a confirmed overwrite: only brings the record in line with the bytes already stored. The
  // file keeps its content type, so this cannot turn a picture into a page.
  if (method === 'PUT' && sub === 'assets' && name) {
    const result = await syncAssetFromStorage(storage, slug, name);
    return isRejection(result) ? rejected(result) : json(await toAdminShare(storage, result.meta));
  }
  return json({ error: 'Not Found' }, 404);
}

/**
 * Presigned URLs the browser uploads to. An overwrite destroys what was there, so it goes one file
 * at a time and confirmed; the URL is the permission, there is nothing left to check afterwards.
 */
async function uploads(
  request: Request,
  session: AdminSession,
  storage: StorageProvider,
  body: Record<string, unknown>
): Promise<Response> {
  const slug = String(body.slug ?? '');
  const files: UploadRequest[] = (Array.isArray(body.files) ? body.files : []).map((f) => ({
    name: f?.name,
    contentType: f?.contentType,
    sizeBytes: f?.sizeBytes,
    overwrite: f?.overwrite === true,
  }));
  const issue = async () => {
    const result = await issueUploadUrls(storage, slug, files);
    return isRejection(result) ? rejected(result) : json({ tokens: result.tokens });
  };
  if (!files.some((f) => f.overwrite)) return issue();
  if (files.length > 1) return json({ error: 'Files are overwritten one at a time' }, 400);
  return confirmed(request, session, `overwrite-file:${slug}/${files[0].name}`, issue);
}

/** Replaces the HTML of a page. A folder is changed file by file, never as a whole. */
async function replacePage(
  request: Request,
  session: AdminSession,
  storage: StorageProvider,
  slug: string,
  body: Record<string, unknown>
): Promise<Response> {
  return confirmed(request, session, `replace-page:${slug}`, async () => {
    const existing = SLUG_REGEX.test(slug) ? await storage.getMeta(slug) : null;
    if (!existing) return json({ error: 'Not Found' }, 404);
    if (existing.kind !== 'uploaded') return json({ error: `Share "${slug}" is a folder, not a page` }, 409);
    const result = await replaceShare(storage, slug, { ...body, kind: 'uploaded' } as ShareInputBody);
    return isRejection(result) ? rejected(result) : json(await toAdminShare(storage, result.meta));
  });
}
