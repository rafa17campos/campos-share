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

import crypto from 'node:crypto';
import { clientAddress, RateLimiter } from '../mcp/ratelimit.ts';
import type { DeclaredFile, ShareInputBody, ShareInputRejection } from '../shareInput.ts';
import {
  PAGE_ASSET_NAME,
  SLUG_REGEX,
  appendAssets,
  contentVersion,
  createShare,
  deleteShare,
  hasExpired,
  isRejection,
  issueUploadUrls,
  listShares,
  removeAsset,
  replaceShare,
  syncAssetFromStorage,
  toShareDetail,
  type ShareWriteResult,
  type UploadRequest,
} from '../shares.ts';
import { getStorage, type ShareMeta, type StorageProvider } from '../storage.ts';
import { getAdminPasskeys, getAdminSecret, getAdminSite, type AdminPasskey } from './config.ts';
import { ADMIN_HEADERS, adminPageResponse } from './pages.ts';
import { readAssertion, verifyAssertion } from './passkey.ts';
import {
  CHALLENGE_COOKIE,
  SESSION_COOKIE,
  clearCookie,
  createChallenge,
  createConfirmation,
  createSessionCookie,
  readChallenge,
  readConfirmation,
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

/** `code` is what the page words for the person, in their language; `error` is for whoever debugs. */
const refuse = (status: number, code: string, error: string, cookies: string[] = []) => json({ code, error }, status, cookies);
const rejected = (r: ShareInputRejection) => refuse(r.status, r.code ?? 'invalid', r.error);
const unknownRoute = () => refuse(404, 'not-found', 'Not Found');
const unauthorized = (cookies: string[] = []) => refuse(401, 'unauthorized', 'Unauthorized', cookies);
const invalidJson = () => refuse(400, 'invalid', 'Invalid JSON payload');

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
  if (request.method !== 'GET' && !isFromPanel(request)) return refuse(403, 'forbidden', 'Forbidden');

  const session = await readSession(request);
  const route = `${request.method} ${path.slice(1, 3).join('/')}`;
  if (path.length === 3 && route === 'POST passkey/options') return passkeyOptions(request, session);
  if (path.length === 3 && route === 'POST passkey/verify') return passkeyVerify(request, session);
  if (!session) return unauthorized();
  if (path.length === 2 && route === 'POST logout') return json({}, 200, [clearCookie(SESSION_COOKIE)]);

  return handleShares(request, session, path.slice(1));
}

/* ------------------------------------------------------------------------------------------ */
/* Passkeys                                                                                     */
/* ------------------------------------------------------------------------------------------ */

/** A challenge to log in with, or to confirm the `action` in the body once logged in. */
async function passkeyOptions(request: Request, session: AdminSession | null): Promise<Response> {
  const body = await readBody(request);
  if (!body) return invalidJson();
  const { rpId } = getAdminSite();
  if (body.action === undefined) {
    // No list of passkeys: a visitor learns nothing, and the browser offers the ones it holds.
    const { challenge, setCookie } = await createChallenge(null);
    return json({ challenge, rpId, allow: [] }, 200, [setCookie]);
  }
  if (!session) return unauthorized();
  const { action, state } = body;
  const subject = typeof action === 'string' && action.length <= 512 ? await subjectOf(action) : null;
  if (typeof action !== 'string' || !subject) return refuse(400, 'invalid', 'Field "action" does not name an action');
  if (typeof state !== 'string') return refuse(400, 'invalid', 'Field "state" is required, as the share was read with');
  // What gets signed is what the owner was looking at, not whatever is there by now.
  if (state !== subject.state) return refuse(409, 'stale', `What "${action}" is about changed since it was read`);
  const { challenge, setCookie } = await createChallenge({ action, sid: session.id, state });
  return json({ challenge, rpId, allow: getAdminPasskeys().map((p) => p.id) }, 200, [setCookie]);
}

/** Checks the signature of the pending challenge and grants what that challenge was for. */
async function passkeyVerify(request: Request, session: AdminSession | null): Promise<Response> {
  const address = clientAddress(request);
  if (address !== 'unknown' && !session && !adminLoginLimiter.hit(address).allowed) {
    log('passkey', null, 429);
    return refuse(429, 'too-many-attempts', 'Too many attempts');
  }
  const spent = clearCookie(CHALLENGE_COOKIE);
  const pending = await readChallenge(request);
  const assertion = readAssertion(await readBody(request));
  const passkey =
    pending && assertion
      ? verifyAssertion(assertion, { challenge: pending.challenge, ...getAdminSite() }, getAdminPasskeys())
      : null;
  if (!pending || !passkey) {
    log('passkey', session?.passkey ?? null, 401);
    return refuse(401, 'passkey-refused', 'Passkey not accepted', [spent]);
  }
  if (pending.purpose === null) {
    log('login', passkey, 200);
    return json({}, 200, [spent, await createSessionCookie(passkey)]);
  }
  if (session?.id !== pending.purpose.sid) {
    log('passkey', passkey, 401);
    return unauthorized([spent]);
  }
  return json({ confirmation: await createConfirmation(pending.purpose, passkey, pending.expiresAt) }, 200, [spent]);
}

/** The one action about several shares: all those expired. */
const DELETE_EXPIRED = 'delete-expired';

/** The share any other action is about: they read `verb:slug` or `verb:slug/file`. */
function slugOfAction(action: string): string | null {
  const slug = action.slice(action.indexOf(':') + 1).split('/')[0];
  return SLUG_REGEX.test(slug) ? slug : null;
}

/** The records an action is about and the state they are in, both from the same read. */
type Subject = { metas: ShareMeta[]; state: string };

/** What an action is about, as it is now; null when it names nothing. */
async function subjectOf(action: string): Promise<Subject | null> {
  if (action === DELETE_EXPIRED) {
    const metas = await listExpired(getStorage());
    return { metas, state: stateOfAll(metas) };
  }
  const slug = slugOfAction(action);
  if (!slug) return null;
  const meta = await getStorage().getMeta(slug);
  return { metas: meta ? [meta] : [], state: stateOfRecord(meta) };
}

/** Changes with every write to the share (`rev`), and when it is deleted and published again. */
function stateOfRecord(meta: ShareMeta | null): string {
  return meta ? `${meta.createdAt} ${meta.rev ?? ''}` : '';
}

/** Also changes when a share joins or leaves the set. */
function stateOfAll(metas: ShareMeta[]): string {
  const states = metas.map((meta) => [meta.slug, stateOfRecord(meta)]);
  return crypto.createHash('sha256').update(JSON.stringify(states)).digest('base64url');
}

/**
 * Runs `then` only when the request carries a passkey confirmation of exactly this action. It gets the
 * records whose state was checked: reading them again could bring some that nobody signed for.
 */
async function confirmed(
  request: Request,
  session: AdminSession,
  action: string,
  then: (signer: AdminPasskey, metas: ShareMeta[]) => Promise<Response>
): Promise<Response> {
  const subject = await subjectOf(action);
  const passkey = subject
    ? await readConfirmation(request.headers.get(CONFIRMATION_HEADER), { action, sid: session.id, state: subject.state })
    : null;
  if (!subject || !passkey) {
    log(action, session.passkey, 403);
    return refuse(403, 'unconfirmed', `Confirm "${action}" with a passkey`);
  }
  return logged(action, passkey, () => then(passkey, subject.metas));
}

/** What was tried, with which passkey, and how it ended; never file content, titles or passwords. */
function log(event: string, passkey: AdminPasskey | null, status: number): void {
  console.info(JSON.stringify({ admin: event.slice(0, 300), passkey: passkey?.name ?? null, status }));
}

async function logged(event: string, passkey: AdminPasskey, run: () => Promise<Response>): Promise<Response> {
  let status = 500;
  try {
    const response = await run();
    status = response.status;
    return response;
  } finally {
    log(event, passkey, status);
  }
}

/* ------------------------------------------------------------------------------------------ */
/* Shares                                                                                       */
/* ------------------------------------------------------------------------------------------ */

async function listForPanel(storage: StorageProvider): Promise<Response> {
  // A page's size is not in its record.
  const [metas, pageSizes] = await Promise.all([listShares(storage), storage.sizesOf(PAGE_ASSET_NAME)]);
  return json(
    metas.map((meta) => {
      const detail = toShareDetail(meta);
      return { ...detail, sizeBytes: meta.kind === 'uploaded' ? (pageSizes.get(meta.slug) ?? 0) : detail.totalSize };
    })
  );
}

/** One share as it is now, with what has to be handed back to replace its page or destroy any of it. */
async function readForPanel(storage: StorageProvider, slug: string): Promise<Response> {
  const meta: ShareMeta | null = await storage.getMeta(slug);
  if (!meta) return unknownRoute();
  const page = meta.kind === 'uploaded' ? await storage.headAsset(slug, PAGE_ASSET_NAME) : null;
  return json({ ...toShareDetail(meta), state: stateOfRecord(meta), pageVersion: page ? contentVersion(page.etag) : null });
}

const listExpired = async (storage: StorageProvider) => (await listShares(storage)).filter((meta) => hasExpired(meta.expiresAt));

/** Every expired share, with the state to hand back to delete them all. */
async function readExpired(storage: StorageProvider): Promise<Response> {
  const metas = await listExpired(storage);
  return json({ shares: metas.map(toShareDetail), state: stateOfAll(metas) });
}

/**
 * Deletes the shares signed for, one by one, each looked at again first: one that changed since then
 * stays. One that fails stays too, and does not keep the others from going.
 */
async function deleteExpired(storage: StorageProvider, signer: AdminPasskey, metas: ShareMeta[]): Promise<Response> {
  let deleted = 0;
  let left = 0;
  for (const meta of metas) {
    const event = `delete-share:${meta.slug}`;
    try {
      const now = await storage.getMeta(meta.slug);
      if (!now) continue; // somebody else deleted it
      if (stateOfRecord(now) !== stateOfRecord(meta)) {
        left += 1;
        continue;
      }
      await logged(event, signer, async () => {
        await deleteShare(storage, meta.slug);
        return json({});
      });
      deleted += 1;
    } catch (err) {
      console.error(event, (err as Error)?.name, (err as Error)?.message);
      left += 1;
    }
  }
  return json({ deleted, left });
}

const written = (result: ShareWriteResult | { meta: ShareMeta } | ShareInputRejection, status = 200) =>
  isRejection(result) ? rejected(result) : json(toShareDetail(result.meta), status);

/** `path` is what follows `/admin/api`: uploads, expired, shares, shares/{slug}, shares/{slug}/assets[/{name}]. */
async function handleShares(request: Request, session: AdminSession, path: string[]): Promise<Response> {
  const { method } = request;
  const storage = getStorage();
  const [resource, slug, sub, ...rest] = path;
  const name = rest.join('/');

  if (method === 'GET' && resource === 'shares' && path.length === 1) return listForPanel(storage);
  if (resource === 'expired' && path.length === 1) {
    if (method === 'GET') return readExpired(storage);
    if (method === 'DELETE') return confirmed(request, session, DELETE_EXPIRED, (signer, metas) => deleteExpired(storage, signer, metas));
  }
  if (slug !== undefined && !SLUG_REGEX.test(slug)) return unknownRoute();
  if (method === 'GET' && resource === 'shares' && path.length === 2) return readForPanel(storage, slug);

  if (method === 'DELETE' && resource === 'shares' && slug) {
    if (path.length === 2) {
      return confirmed(request, session, `delete-share:${slug}`, async () => {
        await deleteShare(storage, slug);
        return json({});
      });
    }
    if (sub === 'assets' && name) {
      // The last file takes the share with it, and that is another action to confirm.
      return confirmed(request, session, `delete-file:${slug}/${name}`, async () => {
        const result = await removeAsset(storage, slug, name, { keepShare: true });
        return isRejection(result) ? rejected(result) : json({});
      });
    }
  }

  if (method !== 'POST' && method !== 'PUT') return unknownRoute();
  const body = await readBody(request);
  if (!body) return invalidJson();
  const audited = (event: string, run: () => Promise<Response>) => logged(event, session.passkey, run);

  if (method === 'POST' && resource === 'uploads' && path.length === 1) {
    return uploads(request, session, storage, body);
  }
  if (method === 'POST' && resource === 'shares' && path.length === 1) {
    const newSlug = String(body.slug ?? '');
    return audited(`create-share:${newSlug}`, async () => written(await createShare(storage, newSlug, body as ShareInputBody), 201));
  }
  if (resource !== 'shares' || !slug) return unknownRoute();

  if (method === 'PUT' && path.length === 2) {
    // Fields left out keep what the record says now, not what the page showed when it was loaded.
    const { version, ...changes } = body;
    if (typeof version !== 'string' || !version) return refuse(400, 'invalid', 'Field "version" is required');
    return confirmed(request, session, `replace-page:${slug}`, async () =>
      written(await replaceShare(storage, slug, changes as ShareInputBody, { asPagePatch: true, ifVersion: version }))
    );
  }
  if (method === 'POST' && sub === 'assets' && !name) {
    const assets = (Array.isArray(body.assets) ? body.assets : []) as DeclaredFile[];
    return audited(`add-files:${slug}`, async () => written(await appendAssets(storage, slug, assets)));
  }
  // After a confirmed overwrite: only brings the record in line with the bytes already stored. The
  // file keeps its content type, so this cannot turn a picture into a page.
  if (method === 'PUT' && sub === 'assets' && name) {
    return audited(`sync-file:${slug}/${name}`, async () => written(await syncAssetFromStorage(storage, slug, name)));
  }
  return unknownRoute();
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
    // The files of a new share must not end up inside one that is already there.
    if (body.newShare === true && SLUG_REGEX.test(slug) && (await storage.getMeta(slug))) {
      return refuse(409, 'slug-taken', `Share "${slug}" already exists`);
    }
    const result = await issueUploadUrls(storage, slug, files);
    return isRejection(result) ? rejected(result) : json({ tokens: result.tokens });
  };
  if (!files.some((f) => f.overwrite)) return logged(`upload-files:${slug}`, session.passkey, issue);
  if (files.length > 1) return refuse(400, 'invalid', 'Files are overwritten one at a time');
  const [{ name }] = files;
  return confirmed(request, session, `overwrite-file:${slug}/${name}`, async () => {
    // Bytes stored for a file the share no longer has would belong to nothing and block its name.
    const meta = await storage.getMeta(slug);
    if (!meta?.assets.some((a) => a.name === name)) return unknownRoute();
    return issue();
  });
}
