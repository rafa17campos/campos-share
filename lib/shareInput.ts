/**
 * lib/shareInput.ts
 *
 * The one place a share's fields are validated. Creating and replacing are the same shape with a
 * different verb, and keeping two copies of these rules is how replacing came to reject a share
 * without a description long after creating had stopped.
 *
 * `hasExpired` lives here rather than at each read because it is the same rule seen from the other
 * side: five routes each carried their own copy of the comparison, and every copy skipped the
 * check when the stored date would not parse — an expiry that fails open is not an expiry.
 */

import {
  isReservedAssetName,
  type AssetHead,
  type ShareAsset,
  type StorageProvider,
} from './storage.ts';
import { isValidContentType } from './contentType.ts';

export const SLUG_REGEX = /^[a-z0-9]+(-[a-z0-9]+)*$/;

export type ShareInputBody = {
  title?: unknown;
  description?: unknown;
  lang?: unknown;
  kind?: unknown;
  html?: unknown;
  expiresAt?: unknown;
  password?: unknown;
  database?: unknown;
  assets?: Array<{ name?: string; originalName?: string; contentType?: string; sha256?: string }>;
};

/** Shortest password a share can be given. One set before this rule keeps opening its share. */
export const MIN_PASSWORD_LENGTH = 8;

const MINUTE_MS = 60 * 1000;

/** How old a file that no record names has to be to be deleted, by `sweepOrphans` or by `dropAbandoned`. */
export const SWEEP_AGE_MS = 24 * 60 * MINUTE_MS;

/**
 * How old such a file may be and still be published. Nobody can see a publication under way, which
 * has found its file and not written its record yet, and publishing leaves no mark on the file. So
 * what can be deleted can no longer be published: the ten minutes in between are more than a request
 * lives.
 */
export const PUBLISHABLE_AGE_MS = SWEEP_AGE_MS - 10 * MINUTE_MS;

export const SHA256_HEX = /^[0-9a-f]{64}$/;

/** A declared digest, normalised; undefined when absent; a rejection when malformed. */
export function readSha256(raw: unknown): string | undefined | ShareInputRejection {
  if (raw === undefined || raw === null || raw === '') return undefined;
  if (typeof raw !== 'string' || !SHA256_HEX.test(raw.trim().toLowerCase())) {
    return { error: 'Field "sha256" must be the 64-character lowercase hex SHA-256 of the file', status: 400 };
  }
  return raw.trim().toLowerCase();
}

export type ShareInputRejection = {
  error: string;
  status: number;
  /** Names the reason for a program: the panel, which words it itself, and the callers of `/api`. MCP answers with `error`. */
  code?: 'slug-taken' | 'file-taken' | 'slug-invalid' | 'expired' | 'stale' | 'wrong-kind' | 'last-file' | 'not-found' | 'password-short' | 'partly-replaced';
};

export type ShareInputAccepted = {
  title: string;
  description?: string;
  lang: string;
  kind: 'generated' | 'uploaded';
  html: string | null;
  assets: ShareAsset[];
  /** Absent means "leave it as it is"; null clears it; a string is a canonical ISO instant. */
  expiresAt?: string | null;
  /** Absent means "leave it as it is"; null removes the password; a string sets one. */
  password?: string | null;
  /** Absent means "leave it as it is" (off for a new share); only a page can turn it on. */
  database?: boolean;
};

/**
 * Whether a share has stopped being served. A stored date that will not parse counts as expired:
 * the alternative is serving a share whose expiry silently did nothing.
 */
export function hasExpired(expiresAt: string | null | undefined, now: number = Date.now()): boolean {
  if (!expiresAt) return false;
  const at = new Date(expiresAt).getTime();
  return Number.isNaN(at) ? true : now > at;
}

type FieldResult<T> = { value: T } | ShareInputRejection;

function readExpiresAt(raw: unknown): FieldResult<string | null | undefined> {
  if (raw === undefined) return { value: undefined };
  if (raw === null || raw === '') return { value: null };
  if (typeof raw !== 'string') {
    return { error: 'Field "expiresAt" must be an ISO date string, null, or omitted', status: 400 };
  }
  const at = new Date(raw).getTime();
  if (Number.isNaN(at)) {
    return { error: `Field "expiresAt" is not a date this can read: "${raw}"`, status: 400 };
  }
  return { value: new Date(at).toISOString() };
}

function readPassword(raw: unknown): FieldResult<string | null | undefined> {
  if (raw === undefined) return { value: undefined };
  if (raw === null || raw === '') return { value: null };
  if (typeof raw !== 'string') {
    return { error: 'Field "password" must be a string, null, or omitted', status: 400 };
  }
  if (raw.length < MIN_PASSWORD_LENGTH) {
    return { error: `Field "password" must have at least ${MIN_PASSWORD_LENGTH} characters`, status: 400, code: 'password-short' };
  }
  return { value: raw };
}

export function isRejection<T extends object>(
  result: ShareInputRejection | T
): result is ShareInputRejection {
  return 'error' in result && 'status' in result;
}

export function rejectionResponse(rejection: ShareInputRejection): Response {
  return new Response(JSON.stringify({ error: rejection.error, code: rejection.code }), {
    status: rejection.status,
    headers: { 'Content-Type': 'application/json' },
  });
}

/** What `isValidAssetName` asks for, as an error message says it. */
export const ASSET_NAME_RULE =
  'at most 255 characters, no leading or trailing slash, no trailing space, no "..", none of \\ % ? #, and no segment that is empty, "." or starts with "__"';

/** Whether an asset name can be stored and served: no traversal, no absolute path, no reserved segment. */
export function isValidAssetName(name: unknown): name is string {
  if (typeof name !== 'string' || name.length === 0 || name.length > 255) return false;
  // The store's SDK puts the name in a URL as it is, where `%2E%2E` climbs into another share and
  // `?` and `#` cut the name short.
  if (/[\\%?#\x00-\x1f]/.test(name)) return false;
  // Half a surrogate pair has no URL at all, and a URL loses the space it ends in.
  if (!name.isWellFormed() || name.endsWith(' ')) return false;
  if (name.split('/').some((segment) => segment === '' || segment === '.' || segment.includes('..'))) return false;
  return !isReservedAssetName(name);
}

/** A file as callers declare it, once `rejectFile` let it through. */
export type DeclaredFile = { name: string; originalName?: string; contentType: string; sha256?: string };

/** Why a declared file cannot be stored, or null. Every way of adding a file asks here. */
export function rejectFile(file: unknown): ShareInputRejection | null {
  const { name, contentType, originalName } = (file ?? {}) as Record<string, unknown>;
  if (!name || typeof name !== 'string' || !contentType || typeof contentType !== 'string') {
    return { error: 'Each file must specify a valid "name" and "contentType"', status: 400 };
  }
  if (isReservedAssetName(name)) {
    return {
      error: `Asset name "${name}" contains a reserved prefix ("__"). File segments starting with "__" are reserved.`,
      status: 400,
    };
  }
  if (!isValidAssetName(name)) {
    return { error: `Asset name "${name}" is not a valid file name; ${ASSET_NAME_RULE}`, status: 400 };
  }
  if (originalName !== undefined && originalName !== null && typeof originalName !== 'string') {
    return { error: `File "${name}" has an "originalName" that is not a string`, status: 400 };
  }
  return rejectContentType(contentType);
}

export function rejectContentType(contentType: string): ShareInputRejection | null {
  if (isValidContentType(contentType)) return null;
  return { error: `"${contentType}" is not a content type. Send a single "type/subtype", with parameters if needed`, status: 400 };
}

/**
 * Deletes a file that no record names, if it is old enough, so that its name can be used again.
 * Uploading over it might not do: a store may keep the date of a file that gets the same bytes.
 */
export async function dropAbandoned(storage: StorageProvider, slug: string, name: string): Promise<boolean> {
  const head = await storage.headAsset(slug, name);
  return head !== null && Date.now() - head.uploadedAt > SWEEP_AGE_MS && storage.deleteAssetAt(slug, name, head.etag);
}

/** The stored file a share is about to name, or why it cannot. `known` are the files its record already names. */
export async function findUpload(
  storage: StorageProvider,
  slug: string,
  name: string,
  known: ShareAsset[]
): Promise<AssetHead | ShareInputRejection> {
  const head = await storage.headAsset(slug, name);
  if (!head || !head.exists) {
    return { error: `Declared asset "${name}" does not exist in storage under prefix "${slug}/"`, status: 400 };
  }
  if (Date.now() - head.uploadedAt > PUBLISHABLE_AGE_MS && !known.some((a) => a.name === name)) {
    const next = (await dropAbandoned(storage, slug, name))
      ? 'It has been deleted: upload it again'
      : 'Try again in ten minutes, or upload it under another name';
    return { error: `"${slug}/${name}" was uploaded too long ago to be published. ${next}`, status: 400 };
  }
  return head;
}

/** `known` are the files the share's record already names, for a replacement. */
export async function validateShareInput(
  slug: string,
  body: ShareInputBody,
  storage: StorageProvider,
  known: ShareAsset[] = []
): Promise<ShareInputRejection | ShareInputAccepted> {
  const { title, description, lang, kind, html, assets } = body;

  const expiry = readExpiresAt(body.expiresAt);
  if ('error' in expiry) return expiry;
  const secret = readPassword(body.password);
  if ('error' in secret) return secret;

  if (body.database !== undefined && typeof body.database !== 'boolean') {
    return { error: 'Field "database" must be true, false, or omitted', status: 400 };
  }
  const database = body.database as boolean | undefined;

  if (!title || typeof title !== 'string' || !title.trim()) {
    return { error: 'Field "title" is required and must be non-empty', status: 400 };
  }

  if (description !== undefined && description !== null && typeof description !== 'string') {
    return { error: 'Field "description" must be a string when present', status: 400 };
  }

  if (!lang || typeof lang !== 'string' || !lang.trim()) {
    return { error: 'Field "lang" is required and must be non-empty', status: 400 };
  }

  if (kind !== 'generated' && kind !== 'uploaded') {
    return { error: 'Field "kind" must be either "generated" or "uploaded"', status: 400 };
  }

  if (kind === 'uploaded') {
    if (!html || typeof html !== 'string' || !html.trim()) {
      return {
        error: 'For kind "uploaded", "html" is required and must be non-empty',
        status: 400,
      };
    }
    if (assets && assets.length > 0) {
      return {
        error: 'For kind "uploaded", assets array must be empty or omitted',
        status: 400,
      };
    }
    return {
      title,
      description: (description as string | undefined) ?? undefined,
      lang,
      kind,
      html,
      assets: [],
      expiresAt: expiry.value,
      password: secret.value,
      ...(database !== undefined ? { database } : {}),
    };
  }

  if (html) {
    return { error: 'For kind "generated", "html" field must be null or omitted', status: 400 };
  }
  if (database) {
    return { error: 'Only a page (kind "uploaded") can have a database', status: 400 };
  }
  if (!Array.isArray(assets) || assets.length === 0) {
    return { error: 'For kind "generated", at least one asset is required', status: 400 };
  }

  const names = new Set<string>();
  const resolved: ShareAsset[] = [];
  for (const asset of assets as DeclaredFile[]) {
    const refused = rejectFile(asset);
    if (refused) return refused;
    if (names.has(asset.name)) return { error: `Asset "${asset.name}" is declared twice`, status: 400 };
    names.add(asset.name);
    const sha256 = readSha256(asset.sha256);
    if (typeof sha256 === 'object') return sha256;
    const head = await findUpload(storage, slug, asset.name, known);
    if (isRejection(head)) return head;
    resolved.push({
      name: asset.name,
      originalName: asset.originalName || asset.name,
      contentType: asset.contentType || head.contentType,
      sizeBytes: head.size,
      etag: head.etag,
      ...(sha256 ? { sha256 } : {}),
    });
  }

  return {
    title,
    description: (description as string | undefined) ?? undefined,
    lang,
    kind,
    html: null,
    assets: resolved,
    expiresAt: expiry.value,
    password: secret.value,
  };
}
