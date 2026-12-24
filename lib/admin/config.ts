/**
 * lib/admin/config.ts
 *
 * Configuration of the owner's panel at `/admin`. The panel is off unless it is configured, and it
 * shares nothing with the other doors: its own signing secret, and passkeys instead of the MCP
 * passphrase or the API token. Only public keys are configured here, so nothing in ADMIN_PASSKEYS
 * lets whoever reads it log in.
 */

import { createPublicKey, type KeyObject } from 'node:crypto';
import { getBaseUrl } from '../config.ts';

export type AdminPasskey = {
  /** Credential id, base64url. */
  id: string;
  /** What the owner calls it, for the log and the setup page. */
  name: string;
  /** Public key as configured: SPKI DER, base64url. */
  publicKey: string;
  key: KeyObject;
};

const OTHER_SECRETS = [
  'BLOB_READ_WRITE_TOKEN',
  'MCP_LOGIN_PASSPHRASE_HASH',
  'MCP_OAUTH_SECRET',
  'MCP_STATIC_TOKEN',
  'SHARE_API_TOKEN',
  'SHARE_COOKIE_SECRET',
];

/** The key that signs everything the panel hands out, or null when the panel is off. */
export function getAdminSecret(): Uint8Array | null {
  const secret = process.env.ADMIN_SESSION_SECRET?.trim();
  if (!secret) return null;
  if (secret.length < 32) {
    throw new Error('ADMIN_SESSION_SECRET must be at least 32 characters long.');
  }
  // One leaked secret must not open two doors.
  for (const other of OTHER_SECRETS) {
    if (process.env[other]?.trim() === secret) {
      throw new Error(`ADMIN_SESSION_SECRET must not reuse ${other}.`);
    }
  }
  return new TextEncoder().encode(secret);
}

/** An ES256 (P-256) or RS256 (2048+ bits) public key, the two the setup page asks for; null otherwise. */
function readPublicKey(encoded: string): KeyObject | null {
  try {
    const key = createPublicKey({ key: Buffer.from(encoded, 'base64url'), format: 'der', type: 'spki' });
    const accepted =
      (key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1') ||
      (key.asymmetricKeyType === 'rsa' && (key.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048);
    return accepted ? key : null;
  } catch {
    return null;
  }
}

/** The passkeys that may log in. A malformed value is an error, never an empty list. */
export function getAdminPasskeys(): AdminPasskey[] {
  const raw = process.env.ADMIN_PASSKEYS?.trim();
  if (!raw) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('ADMIN_PASSKEYS must be a JSON array.');
  }
  if (!Array.isArray(parsed)) throw new Error('ADMIN_PASSKEYS must be a JSON array.');
  return parsed.map((entry, i) => {
    const { id, name, publicKey } = (entry ?? {}) as Record<string, unknown>;
    if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{16,}$/.test(id)) {
      throw new Error(`ADMIN_PASSKEYS[${i}] needs an "id" in base64url.`);
    }
    const key = typeof publicKey === 'string' ? readPublicKey(publicKey) : null;
    if (!key) {
      throw new Error(`ADMIN_PASSKEYS[${i}] needs a "publicKey": an ES256 or RS256 key, SPKI in base64url.`);
    }
    return { id, name: typeof name === 'string' && name ? name : `passkey ${i + 1}`, publicKey: publicKey as string, key };
  });
}

/** Where the panel runs, from configuration and never from the Host header. */
export function getAdminSite(): { origin: string; rpId: string } {
  const { origin, hostname } = new URL(getBaseUrl());
  return { origin, rpId: hostname };
}
