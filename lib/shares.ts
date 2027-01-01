/**
 * lib/shares.ts
 *
 * The one place a share is created, replaced, extended or removed. The HTTP API, the MCP tools and
 * the owner's panel are doors into the same operations, and keeping the operations here means a rule
 * such as "a share cannot be created under a reserved slug" holds behind all of them.
 *
 * Every function takes the storage it works on rather than reaching for the global, so a test can
 * hand it a MemoryStorage and the HTTP routes can hand it the real one.
 */

import {
  AssetConflictError,
  MetaConflictError,
  isReservedAssetName,
  type AssetHead,
  type PutAssetOptions,
  type ShareAsset,
  type ShareMeta,
  type StorageProvider,
  type UploadTokensResult,
} from './storage.ts';
import crypto from 'node:crypto';
import { hashPassword } from './auth.ts';
import { PAGE_DB_ASSET_NAME, ensurePageDb } from './pageDb.ts';
import { backoffBeforeRetry } from './conflictRetry.ts';
import { getBaseUrl, getMaxFileMb } from './config.ts';
import {
  SLUG_REGEX,
  SWEEP_AGE_MS,
  findUpload,
  hasExpired,
  isRejection,
  isValidAssetName,
  readSha256,
  rejectContentType,
  rejectFile,
  validateShareInput,
  type DeclaredFile,
  type ShareInputBody,
  type ShareInputRejection,
} from './shareInput.ts';

export { SLUG_REGEX, hasExpired, isRejection, isValidAssetName };
export type { ShareInputRejection };

/**
 * The blob an uploaded page's HTML lives in. It carries the reserved `__` prefix, so it is not an
 * asset any caller can name, list or replace through the file operations: a page is changed by
 * replacing the share itself.
 */
export const PAGE_ASSET_NAME = '__page.html';

/**
 * Slugs that would sit on top of an application route. The static routes win in Next.js, so a
 * share created under one of these would exist in storage and be unreachable on the web.
 */
const RESERVED_SLUGS = new Set(['admin', 'api', 'mcp', 'oauth']);

export function isValidSlug(slug: unknown): slug is string {
  return typeof slug === 'string' && SLUG_REGEX.test(slug) && !RESERVED_SLUGS.has(slug);
}

/**
 * A slug and a file name that routes of their own hide (`/api/shares/orphans`, `/<slug>/unlock`).
 * Nothing new is published under them. They are still valid names, so what was published before
 * they were reserved can be read, changed and deleted.
 */
const NO_NEW_SHARE = 'orphans';
const NO_NEW_FILE = 'unlock';

function rejectNewFile(files: { name: string }[], existing: ShareAsset[] = []): ShareInputRejection | null {
  if (!files.some((f) => f.name === NO_NEW_FILE) || existing.some((a) => a.name === NO_NEW_FILE)) return null;
  return { error: `A file cannot be named "${NO_NEW_FILE}": its address is the one that opens a password-protected share`, status: 400 };
}

export function invalidSlugRejection(): ShareInputRejection {
  return {
    error:
      'Invalid slug. Slugs must be lowercase alphanumeric with single hyphens, and "admin", "api", "mcp", "oauth" and "orphans" are reserved.',
    status: 400,
    code: 'slug-invalid',
  };
}

export function shareUrl(slug: string): string {
  return `${getBaseUrl()}/${encodeURIComponent(slug)}`;
}

export function assetUrl(slug: string, name: string): string {
  return `${getBaseUrl()}/${encodeURIComponent(slug)}/${encodeURIComponent(name.toWellFormed())}`;
}

export type AssetView = ShareAsset & { url: string };

export function toAssetView(slug: string, asset: ShareAsset): AssetView {
  return {
    name: asset.name,
    originalName: asset.originalName,
    contentType: asset.contentType,
    sizeBytes: asset.sizeBytes,
    etag: asset.etag,
    sha256: asset.sha256,
    updatedAt: asset.updatedAt,
    url: assetUrl(slug, asset.name),
  };
}

export type ShareSummary = {
  slug: string;
  title: string;
  description?: string;
  lang: string;
  kind: ShareMeta['kind'];
  createdAt: string;
  url: string;
  assetCount: number;
  totalSize: number;
  expiresAt: string | null;
  isExpired: boolean;
  isPasswordProtected: boolean;
  /** Whether the page keeps a shared database (always false for a folder). */
  hasDatabase: boolean;
};

export type ShareDetail = ShareSummary & { assets: AssetView[] };

/** The public shape of a share: everything in the record except the password hash. */
export function toShareSummary(meta: ShareMeta): ShareSummary {
  return {
    slug: meta.slug,
    title: meta.title,
    description: meta.description,
    lang: meta.lang,
    kind: meta.kind,
    createdAt: meta.createdAt,
    url: shareUrl(meta.slug),
    assetCount: meta.assets.length,
    totalSize: meta.assets.reduce((sum, a) => sum + (a.sizeBytes || 0), 0),
    expiresAt: meta.expiresAt || null,
    isExpired: hasExpired(meta.expiresAt),
    isPasswordProtected: Boolean(meta.passwordHash),
    hasDatabase: Boolean(meta.database),
  };
}

export function toShareDetail(meta: ShareMeta): ShareDetail {
  return {
    ...toShareSummary(meta),
    assets: meta.assets.map((a) => toAssetView(meta.slug, a)),
  };
}

export type UploadRequest = { name: string; contentType: string; sizeBytes: number; overwrite?: boolean };

/**
 * Issues presigned upload URLs for `files` under `slug`. A slug that already exists is fine as
 * long as none of the names is already one of its assets: that is how a file joins an existing
 * share. A name that is already there is a conflict, because create never overwrites, unless the
 * file says `overwrite`, in which case the upload replaces the bytes behind the same URL.
 */
export async function issueUploadUrls(
  storage: StorageProvider,
  slug: string,
  files: UploadRequest[]
): Promise<UploadTokensResult | ShareInputRejection> {
  if (!isValidSlug(slug)) return invalidSlugRejection();
  if (files.length === 0) {
    return { error: 'At least one file must be declared in files array', status: 400 };
  }
  const maxMb = getMaxFileMb();
  for (const f of files) {
    const refused = rejectFile(f);
    if (refused) return refused;
    if (typeof f.sizeBytes !== 'number' || !Number.isFinite(f.sizeBytes) || f.sizeBytes <= 0) {
      return { error: `File "${f.name}" must specify a positive numeric sizeBytes`, status: 400 };
    }
    if (f.sizeBytes > maxMb * 1024 * 1024) {
      return {
        error: `File "${f.name}" exceeds the maximum allowed size of ${maxMb} MB`,
        status: 400,
      };
    }
  }

  const existing = await storage.getMeta(slug);
  if (!existing && slug === NO_NEW_SHARE) return invalidSlugRejection();
  const reserved = rejectNewFile(files, existing?.assets);
  if (reserved) return reserved;
  if (existing) {
    if (existing.kind !== 'generated') {
      return {
        error: `Share "${slug}" is an uploaded page and cannot hold files`,
        status: 409,
        code: 'wrong-kind',
      };
    }
    const taken = files.find((f) => !f.overwrite && existing.assets.some((a) => a.name === f.name));
    if (taken) {
      return {
        error: `Share "${slug}" already has a file named "${taken.name}"; choose another name, delete it first, or declare overwrite`,
        status: 409,
        code: 'file-taken',
      };
    }
  }

  return storage.createUploadTokens(slug, files);
}

export type ShareWriteResult = {
  meta: ShareMeta;
  created: boolean;
  /** For a replaced page, the version of the document just written, from `contentVersion`. */
  pageVersion?: string;
  /** For a replaced file, the version of the bytes just written, which another write may have replaced since. */
  fileVersion?: string;
  /** The `rev` the record got in this write. */
  rev?: string;
};

export function sha256Hex(data: Buffer | Uint8Array | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * The version of a stored file as callers see it: the store's ETag without quotes or weak marker,
 * so a model that copies it by hand cannot get it wrong. Two reads return the same version exactly
 * when the bytes did not change in between.
 */
export function contentVersion(etag: string): string {
  return etag.replace(/^W\//, '').replace(/^"|"$/g, '');
}

function staleVersion(slug: string, name: string, version: string): ShareInputRejection {
  const what = name === PAGE_ASSET_NAME ? `The page "${slug}"` : `"${slug}/${name}"`;
  return { error: `${what} changed since version ${version} was read; nothing was written`, status: 412, code: 'stale' };
}

/**
 * The store's ETag of a file if it is still at `version`, or the rejection that says it is not.
 * The ETag goes to `putAsset` as `ifMatch`, so a write that lands between this check and the put
 * is caught by the store as well.
 */
async function currentEtagAt(
  storage: StorageProvider,
  slug: string,
  name: string,
  version: string
): Promise<string | ShareInputRejection> {
  const head = await storage.headAsset(slug, name);
  if (!head || !head.exists || contentVersion(head.etag) !== contentVersion(version)) {
    return staleVersion(slug, name, version);
  }
  return head.etag;
}

/** Only write if the content is still at this version, from `contentVersion`; omit to overwrite unconditionally. */
export type ContentWriteOptions = { ifVersion?: string };

export type ReplaceShareOptions = ContentWriteOptions & {
  /**
   * Replace a page and nothing else, taking what `body` leaves out from the record as it is when it
   * is written. A folder is refused, even one that took the page's place a moment ago.
   */
  asPagePatch?: boolean;
};

const MUTATION_ATTEMPTS = 8;

/**
 * Read the record, change it, write it back only if nobody else wrote it in between, and start
 * over when somebody did. This is what makes adding, replacing and removing single files safe to
 * run concurrently: two callers never build their record from the same stale copy and silently
 * undo each other. `change` returns the new record, or a rejection to stop with.
 */
async function mutateShare(
  storage: StorageProvider,
  slug: string,
  change: (meta: ShareMeta) => Promise<ShareMeta | ShareInputRejection>
): Promise<ShareWriteResult | ShareInputRejection> {
  if (!SLUG_REGEX.test(slug)) return { error: 'Not Found', status: 404, code: 'not-found' };
  for (let attempt = 1; ; attempt++) {
    const current = await storage.readMeta(slug);
    if (!current) return { error: 'Not Found', status: 404, code: 'not-found' };
    const next = await change(current.meta);
    if (isRejection(next)) return next;
    try {
      const rev = await storage.saveMeta(slug, next, { ifMatch: current.etag });
      return { meta: next, created: false, rev };
    } catch (err) {
      if (!(err instanceof MetaConflictError) || attempt >= MUTATION_ATTEMPTS) throw err;
      await backoffBeforeRetry(attempt);
    }
  }
}

function alreadyExists(slug: string): ShareInputRejection {
  return { error: `Share "${slug}" already exists`, status: 409, code: 'slug-taken' };
}

/**
 * Writes the page of a share just claimed with `rev`, never over a page that appeared since. False
 * when the claim still stands and the page there is not its own: a slower publication of a share
 * deleted meanwhile, or a replacement that has not reached the record yet.
 */
async function storeFirstPage(
  storage: StorageProvider,
  slug: string,
  html: string,
  rev: string,
  leftover: AssetHead | null
): Promise<boolean> {
  let condition: PutAssetOptions = leftover?.exists ? { ifMatch: leftover.etag } : { ifAbsent: true };
  for (let attempt = 1; ; attempt++) {
    try {
      await storage.putAsset(slug, PAGE_ASSET_NAME, html, 'text/html; charset=utf-8', condition);
      return true;
    } catch (err) {
      if (!(err instanceof AssetConflictError)) throw err;
      const there = await storage.readAssetForUpdate(slug, PAGE_ASSET_NAME);
      if (there) {
        // Ours after all when the store's answer got lost and the write was tried again.
        if (Buffer.from(html).equals(there.data)) return true;
        // Replaced, or deleted and published again: this publication happened, and is over.
        return (await storage.getMeta(slug))?.rev !== rev;
      }
      // Deleted since: the way is free.
      if (attempt === 3) throw err;
      condition = { ifAbsent: true };
    }
  }
}

/**
 * Creates a share from validated input. Every file it names has to exist already. The record is
 * written only if the slug still has none, so of two callers creating the same share one gets a
 * conflict instead of silently replacing the other's.
 */
export async function createShare(
  storage: StorageProvider,
  slug: string,
  body: ShareInputBody
): Promise<ShareWriteResult | ShareInputRejection> {
  if (!isValidSlug(slug)) return invalidSlugRejection();

  const existing = await storage.getMeta(slug);
  if (existing) return alreadyExists(slug);
  if (slug === NO_NEW_SHARE) return invalidSlugRejection();

  const validated = await validateShareInput(slug, body, storage);
  if (isRejection(validated)) return validated;
  const reserved = rejectNewFile(validated.assets);
  if (reserved) return reserved;

  const passwordHash = validated.password ? await hashPassword(validated.password) : null;

  const meta: ShareMeta = {
    slug,
    title: validated.title,
    description: validated.description,
    lang: validated.lang,
    createdAt: new Date().toISOString(),
    kind: validated.kind,
    assets: validated.assets,
    expiresAt: validated.expiresAt || null,
    passwordHash,
    ...(validated.database ? { database: true } : {}),
  };
  // A page may be there without a record, left by a publication that did not finish, and so may a
  // database, left by a write that was under way while its page was deleted.
  const [leftover, leftoverDb] =
    validated.kind === 'uploaded'
      ? await Promise.all([storage.headAsset(slug, PAGE_ASSET_NAME), storage.headAsset(slug, PAGE_DB_ASSET_NAME)])
      : [null, null];
  let rev: string;
  try {
    rev = await storage.saveMeta(slug, meta, { ifAbsent: true });
  } catch (err) {
    if (err instanceof MetaConflictError) return alreadyExists(slug);
    throw err;
  }
  // The record claims the slug, so the page goes after it: written before, it could land on the page
  // of whoever claimed the slug first. A claim without its own page is taken back, while it is still
  // this one: left in place it would serve somebody else's page, or none.
  if (validated.kind === 'uploaded' && validated.html) {
    const takeBack = async () => {
      // Only the record, and only unchanged: a replacement may be landing at this very moment. The
      // page left behind is not served without one, and the next publication writes over it.
      const now = await storage.readMeta(slug).catch(() => null);
      if (now?.meta.rev === rev) await storage.deleteAssetAt(slug, '__meta.json', now.etag).catch(() => undefined);
    };
    let stored: boolean;
    try {
      // The data of an earlier page is not this one's.
      if (leftoverDb) await storage.deleteAssetAt(slug, PAGE_DB_ASSET_NAME, leftoverDb.etag);
      stored = await storeFirstPage(storage, slug, validated.html, rev, leftover);
    } catch (err) {
      await takeBack();
      throw err;
    }
    if (!stored) {
      await takeBack();
      return { error: `Somebody else wrote to "${slug}" while it was being published; it was not published. Try again`, status: 409 };
    }
  }
  if (meta.database) await ensurePageDb(storage, slug);
  return { meta, created: true };
}

type Protection = Pick<ShareMeta, 'passwordHash' | 'expiresAt'>;

/** The one of two expiries that comes first. A stored date that will not parse is already expired. */
function earlierExpiry(stored: string | null | undefined, asked: string | null | undefined): string | null | undefined {
  if (!asked) return stored;
  if (!stored) return asked;
  return new Date(asked).getTime() < new Date(stored).getTime() ? asked : stored;
}

/**
 * Takes back the protection a refused replacement had put in the record. If somebody wrote the
 * record since, they may have kept the password it found there, which its salted hash identifies;
 * the same expiry may be one they asked for, so that one stays.
 */
async function restoreProtection(
  storage: StorageProvider,
  slug: string,
  { before, after, rev }: { before: Protection; after: Protection; rev?: string }
): Promise<void> {
  await mutateShare(storage, slug, async (meta) => ({
    ...meta,
    passwordHash: meta.passwordHash === after.passwordHash ? before.passwordHash : meta.passwordHash,
    expiresAt: meta.rev === rev ? before.expiresAt : meta.expiresAt,
  }));
}

/**
 * Replaces the metadata and asset set of an existing share, pruning the blobs that are no longer
 * named. Fields absent from `body` for expiry and password keep their stored value. A share whose
 * expiry has passed is refused unless `body` restates `expiresAt`: the expiry is an access control,
 * so a replace never drops it unasked, and keeping it would republish content nobody can reach. The
 * record is written before anything is pruned, so a write that loses the race deletes nothing.
 *
 * A page and its record are two writes, and neither document may be served under less protection
 * than it was given. So a password or an earlier expiry reaches the record before the new page is
 * stored, and the removal of a password or a later expiry reaches it after. A replacement that is
 * then refused puts the protection back as it was; one that fails halfway leaves the stricter one.
 */
export async function replaceShare(
  storage: StorageProvider,
  slug: string,
  body: ShareInputBody,
  options: ReplaceShareOptions = {}
): Promise<ShareWriteResult | ShareInputRejection> {
  let obsolete: string[] = [];
  // Our own page write, so a retry after a record conflict is conditional on it, not on the version read.
  let pageWritten: string | undefined;
  let databaseTurnedOn = false;
  // Hashed once: a second pass recognises the password the first one put in the record.
  let newHash: string | undefined;
  // What the record said before this replacement tightened it, and what it was given.
  let tightening: Protection | undefined;
  let tightened: { before: Protection; after: Protection; rev?: string } | undefined;
  const pass = () => mutateShare(storage, slug, async (existing) => {
    tightening = undefined;
    if (options.asPagePatch && existing.kind !== 'uploaded') {
      return { error: `Share "${slug}" is a folder, not a page`, status: 409, code: 'wrong-kind' };
    }
    const { title, description, lang } = existing;
    const input = options.asPagePatch ? { title, description, lang, ...body, kind: 'uploaded' } : body;
    const validated = await validateShareInput(slug, input, storage, existing.assets);
    if (isRejection(validated)) return validated;
    const reserved = rejectNewFile(validated.assets, existing.assets);
    if (reserved) return reserved;
    if (validated.expiresAt === undefined && hasExpired(existing.expiresAt)) {
      return {
        error: `Share "${slug}" expired at ${existing.expiresAt}. Send "expiresAt" with a new date, or null to remove the expiry, to replace it.`,
        status: 409,
        code: 'expired',
      };
    }

    if (validated.password) newHash ??= await hashPassword(validated.password);
    const passwordHash = validated.password === undefined ? existing.passwordHash : validated.password ? newHash : null;

    if (validated.kind === 'uploaded' && validated.html) {
      let ifMatch: string | undefined;
      if (options.ifVersion !== undefined) {
        if (pageWritten !== undefined) {
          ifMatch = pageWritten;
        } else {
          const current = await currentEtagAt(storage, slug, PAGE_ASSET_NAME, options.ifVersion);
          if (typeof current !== 'string') return current;
          ifMatch = current;
        }
      }
      if (existing.kind === 'uploaded') {
        const strict = {
          passwordHash: passwordHash || existing.passwordHash,
          expiresAt: earlierExpiry(existing.expiresAt, validated.expiresAt),
        };
        if (strict.passwordHash !== existing.passwordHash || strict.expiresAt !== existing.expiresAt) {
          tightening = { passwordHash: existing.passwordHash, expiresAt: existing.expiresAt };
          return { ...existing, ...strict };
        }
      }
      try {
        const written = await storage.putAsset(slug, PAGE_ASSET_NAME, validated.html, 'text/html; charset=utf-8', { ifMatch });
        pageWritten = written.etag;
      } catch (err) {
        if (err instanceof AssetConflictError) return staleVersion(slug, PAGE_ASSET_NAME, options.ifVersion ?? '');
        throw err;
      }
    }

    const keep = new Set(validated.assets.map((a) => a.name));
    obsolete = existing.assets.filter((a) => !keep.has(a.name)).map((a) => `${slug}/${a.name}`);
    if (existing.kind === 'uploaded' && validated.kind !== 'uploaded') {
      // A folder has no page and no database: both go with the page they belonged to.
      obsolete.push(`${slug}/${PAGE_ASSET_NAME}`, `${slug}/${PAGE_DB_ASSET_NAME}`);
    }

    // Turning the database off keeps its data; only deleting the page (or making it a folder) removes it.
    const database =
      validated.kind === 'uploaded' && (validated.database !== undefined ? validated.database : Boolean(existing.database));
    databaseTurnedOn = database && !existing.database;

    return {
      slug,
      title: validated.title,
      description: validated.description,
      lang: validated.lang,
      createdAt: existing.createdAt,
      kind: validated.kind,
      assets: validated.assets,
      expiresAt: validated.expiresAt !== undefined ? validated.expiresAt : existing.expiresAt,
      passwordHash,
      ...(database ? { database: true } : {}),
    };
  });
  let result = await pass();
  // Another pass stores the page. It tightens again if somebody loosened the record in between.
  for (let attempt = 1; tightening && !isRejection(result); attempt++) {
    if (attempt >= MUTATION_ATTEMPTS) throw new MetaConflictError(slug);
    tightened = { before: tightening, after: result.meta, rev: result.rev };
    result = await pass();
  }
  if (isRejection(result)) {
    // If this fails too, the record is left stricter than it was, never looser.
    if (tightened) await restoreProtection(storage, slug, tightened).catch(() => undefined);
    return result;
  }
  if (obsolete.length > 0) {
    await storage.deleteBlobs(obsolete);
  }
  if (databaseTurnedOn) await ensurePageDb(storage, slug);
  return pageWritten === undefined ? result : { ...result, pageVersion: contentVersion(pageWritten) };
}

function notAFolder(slug: string): ShareInputRejection {
  return { error: `Share "${slug}" is an uploaded page and cannot hold files`, status: 409, code: 'wrong-kind' };
}

function noSuchFile(slug: string, name: string): ShareInputRejection {
  return { error: `Share "${slug}" has no file named "${name}"`, status: 404, code: 'not-found' };
}

/**
 * Adds already-uploaded files to a generated share, keeping everything else as it is. Each file
 * must already exist in storage; its size and ETag come from there, never from the caller.
 */
export async function appendAssets(
  storage: StorageProvider,
  slug: string,
  additions: DeclaredFile[]
): Promise<ShareWriteResult | ShareInputRejection> {
  if (additions.length === 0) {
    return { error: 'At least one asset is required', status: 400 };
  }
  for (const f of additions) {
    const refused = rejectFile(f);
    if (refused) return refused;
    const digest = readSha256(f.sha256);
    if (typeof digest === 'object') return digest;
  }
  const names = new Set<string>();
  for (const f of additions) {
    if (names.has(f.name)) return { error: `Asset "${f.name}" is declared twice`, status: 400 };
    names.add(f.name);
  }

  return mutateShare(storage, slug, async (meta) => {
    if (meta.kind !== 'generated') return notAFolder(slug);
    const taken = additions.find((f) => meta.assets.some((a) => a.name === f.name));
    if (taken) {
      return {
        error: `Share "${slug}" already has a file named "${taken.name}"; choose another name or delete it first`,
        status: 409,
        code: 'file-taken',
      };
    }
    const reserved = rejectNewFile(additions);
    if (reserved) return reserved;
    const resolved: ShareAsset[] = [];
    for (const f of additions) {
      const head = await findUpload(storage, slug, f.name, []);
      if (isRejection(head)) return head;
      const sha256 = readSha256(f.sha256) as string | undefined;
      resolved.push({
        name: f.name,
        originalName: f.originalName || f.name,
        contentType: f.contentType,
        sizeBytes: head.size,
        etag: head.etag,
        ...(sha256 ? { sha256 } : {}),
      });
    }
    return { ...meta, assets: [...meta.assets, ...resolved] };
  });
}

/**
 * Replaces the bytes of one file in place. The URL stays the same; the record notes the new size,
 * the store's new ETag and when it happened.
 */
export async function replaceAssetContent(
  storage: StorageProvider,
  slug: string,
  name: string,
  data: Buffer | Uint8Array | string,
  contentType: string,
  options: ContentWriteOptions = {}
): Promise<ShareWriteResult | ShareInputRejection> {
  const refused = rejectContentType(contentType);
  if (refused) return refused;
  const before = await storage.getMeta(slug);
  if (!before) return { error: 'Not Found', status: 404, code: 'not-found' };
  if (before.kind !== 'generated') return notAFolder(slug);
  if (!before.assets.some((a) => a.name === name)) return noSuchFile(slug, name);

  let ifMatch: string | undefined;
  if (options.ifVersion !== undefined) {
    const current = await currentEtagAt(storage, slug, name, options.ifVersion);
    if (typeof current !== 'string') return current;
    ifMatch = current;
  }
  let written: { size: number; etag: string };
  try {
    written = await storage.putAsset(slug, name, data, contentType, { ifMatch });
  } catch (err) {
    if (err instanceof AssetConflictError) return staleVersion(slug, name, options.ifVersion ?? '');
    throw err;
  }
  const sha256 = sha256Hex(data);
  const updatedAt = new Date().toISOString();
  const result = await mutateShare(storage, slug, async (meta) => {
    if (!meta.assets.some((a) => a.name === name)) return noSuchFile(slug, name);
    // Replaced again since: the record describes the newer bytes, and whoever wrote them says how.
    if ((await storage.headAsset(slug, name))?.etag !== written.etag) return meta;
    return {
      ...meta,
      assets: meta.assets.map((a) =>
        a.name === name ? { ...a, contentType, sizeBytes: written.size, etag: written.etag, sha256, updatedAt } : a
      ),
    };
  });
  return isRejection(result) ? result : { ...result, fileVersion: contentVersion(written.etag) };
}

export type SyncAssetResult = { meta: ShareMeta; changed: boolean };

/**
 * Brings the record of one file in line with the bytes actually in storage, after a presigned
 * upload replaced them. A record with the store's current ETag is left alone. Safe to repeat.
 */
export async function syncAssetFromStorage(
  storage: StorageProvider,
  slug: string,
  name: string,
  options: { contentType?: string; originalName?: string; sha256?: string } = {}
): Promise<SyncAssetResult | ShareInputRejection> {
  const declared = readSha256(options.sha256);
  if (typeof declared === 'object') return declared;
  const refused = options.contentType === undefined ? null : rejectContentType(options.contentType);
  if (refused) return refused;
  let changed = false;
  const result = await mutateShare(storage, slug, async (meta) => {
    const stored = meta.assets.find((a) => a.name === name);
    if (!stored) return noSuchFile(slug, name);
    // Read again on every attempt: a conflict may mean that the file was replaced once more.
    const head = await storage.headAsset(slug, name);
    if (!head || !head.exists) {
      return { error: `File "${name}" is missing from storage under "${slug}/"`, status: 404 };
    }
    const renamed = options.originalName !== undefined && options.originalName !== stored.originalName;
    const retyped = options.contentType !== undefined && options.contentType !== stored.contentType;
    const redigested = declared !== undefined && declared !== stored.sha256;
    // A record written before etags were kept can only be compared by size; it adopts the etag now.
    const bytesChanged = stored.etag ? stored.etag !== head.etag : stored.sizeBytes !== head.size;
    changed = bytesChanged || renamed || retyped || redigested;
    if (!changed && stored.etag === head.etag) return meta;
    return {
      ...meta,
      assets: meta.assets.map((a) =>
        a.name === name
          ? {
              ...a,
              originalName: options.originalName ?? a.originalName,
              contentType: options.contentType ?? a.contentType,
              sizeBytes: head.size,
              etag: head.etag,
              // A digest the caller did not restate no longer describes bytes that changed.
              ...(declared !== undefined ? { sha256: declared } : bytesChanged ? { sha256: undefined } : {}),
              ...(bytesChanged ? { updatedAt: new Date().toISOString() } : {}),
            }
          : a
      ),
    };
  });
  if (isRejection(result)) return result;
  return { meta: result.meta, changed };
}

export type RemoveAssetResult = { meta: ShareMeta | null; shareDeleted: boolean };

/**
 * Removes one file from a generated share. A generated share must name at least one file, so
 * removing the last one removes the share. The record is written first, so a caller that lost the
 * race to an addition sees its file in the new record instead of an empty share. With `keepShare`
 * the last file is refused instead.
 */
export async function removeAsset(
  storage: StorageProvider,
  slug: string,
  name: string,
  options: { keepShare?: boolean } = {}
): Promise<RemoveAssetResult | ShareInputRejection> {
  const result = await mutateShare(storage, slug, async (meta) => {
    if (meta.kind !== 'generated') return notAFolder(slug);
    if (!meta.assets.some((a) => a.name === name)) return noSuchFile(slug, name);
    if (options.keepShare && meta.assets.length === 1) {
      return { error: `"${name}" is the only file of "${slug}"; delete the share instead`, status: 409, code: 'last-file' };
    }
    return { ...meta, assets: meta.assets.filter((a) => a.name !== name) };
  });
  if (isRejection(result)) return result;
  if (result.meta.assets.length === 0) {
    await storage.deleteShare(slug);
    return { meta: null, shareDeleted: true };
  }
  await storage.deleteBlobs([`${slug}/${name}`]);
  return { meta: result.meta, shareDeleted: false };
}

export async function deleteShare(storage: StorageProvider, slug: string): Promise<void> {
  await storage.deleteShare(slug);
}

export type SweepResult = {
  /** Prefixes without a record that lost their files. */
  prefixes: string[];
  /** Files deleted from shares that exist, as `<slug>/<name>`. */
  files: string[];
};

/** Whether the record, or the lack of one, leaves a stored file to nobody. */
function isOrphan(meta: ShareMeta | null, name: string): boolean {
  if (!meta) return true;
  return !isReservedAssetName(name) && !meta.assets.some((a) => a.name === name);
}

/**
 * Deletes what was uploaded and never published: everything under a prefix without a record, once
 * its newest file is older than SWEEP_AGE_MS, and the files older than that in a share whose record
 * does not name them. A share's own blobs (its record, page and database) are never touched.
 *
 * What is deleted can no longer be published (see PUBLISHABLE_AGE_MS), so the record, read again
 * right before, names it if it ever will. The one way back is to upload it again, and its age, also
 * read again, tells. Between that and the deletion there are two requests to the store; an upload
 * that lands there with the same bytes is lost, and publishing it then says that it does not exist.
 */
export async function sweepOrphans(storage: StorageProvider): Promise<SweepResult> {
  const cutoff = Date.now() - SWEEP_AGE_MS;
  const bySlug = Map.groupBy(await storage.listFiles(), (f) => f.slug);
  const prefixes = new Set<string>();
  const files: string[] = [];
  // A record that cannot be read says nothing about its files, so they stay.
  const recordOf = (slug: string) => storage.getMeta(slug).catch(() => undefined);
  for (const [slug, listed] of bySlug) {
    const hadRecord = listed.some((f) => f.name === '__meta.json');
    // An upload still going on keeps the files it brought earlier.
    if (!hadRecord && listed.some((f) => f.uploadedAt >= cutoff)) continue;
    const old = listed.filter((f) => f.uploadedAt < cutoff && f.name !== '__meta.json');
    if (old.length === 0) continue;
    const listedFor = hadRecord ? await recordOf(slug) : null;
    if (listedFor === undefined) continue;
    for (const { name, etag } of old.filter((f) => isOrphan(listedFor, f.name))) {
      const head = await storage.headAsset(slug, name);
      if (!head || head.uploadedAt >= cutoff) continue;
      const meta = await recordOf(slug);
      if (meta === undefined || Boolean(meta) !== hadRecord) break;
      if (!isOrphan(meta, name) || !(await storage.deleteAssetAt(slug, name, etag))) continue;
      if (hadRecord) files.push(`${slug}/${name}`);
      else prefixes.add(slug);
    }
  }
  return { prefixes: [...prefixes], files };
}

/** Every share, oldest first, so pages and listings are stable between calls. */
export async function listShares(storage: StorageProvider, slugPrefix: string = ''): Promise<ShareMeta[]> {
  const all = await storage.listAllShares(slugPrefix);
  return all.sort((a, b) => a.createdAt.localeCompare(b.createdAt) || a.slug.localeCompare(b.slug));
}
