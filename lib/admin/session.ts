/**
 * lib/admin/session.ts
 *
 * What the panel hands to the browser, all of it signed with ADMIN_SESSION_SECRET and none of it
 * stored: the session, the challenge a passkey has to sign, and the confirmation of one
 * destructive action. Each carries a `kind` and is only accepted as that kind.
 *
 * Nothing stored means a session cannot be ended from the server one by one: it lasts an hour,
 * it dies when its passkey leaves ADMIN_PASSKEYS, and rotating the secret ends them all.
 */

import { SignJWT, jwtVerify, errors as joseErrors, type JWTPayload } from 'jose';
import crypto from 'node:crypto';
import { getAdminPasskeys, getAdminSecret, getAdminSite, type AdminPasskey } from './config.ts';

export const SESSION_TTL_SECONDS = 60 * 60;
export const CHALLENGE_TTL_SECONDS = 2 * 60;

/**
 * `__Host-` makes the browser refuse the cookie unless it is Secure, for Path=/ and without Domain,
 * so no other subdomain of the same site can plant one.
 */
export const SESSION_COOKIE = '__Host-share-admin';
export const CHALLENGE_COOKIE = '__Host-share-admin-challenge';

export type AdminSession = { id: string; passkey: AdminPasskey };

/**
 * What a challenge confirms: `action`, within session `sid`, on the share (or the set of them) in the
 * `state` the owner was shown. That changes with every write to a share, so what was signed for one
 * version of it does nothing to the next, nor to something published later under the same name.
 */
export type ConfirmationScope = { action: string; sid: string; state: string };

/** What a challenge is for: logging in (null), or confirming one action. */
export type ChallengePurpose = ConfirmationScope | null;

type Kind = 'session' | 'challenge' | 'confirmation';
const ALG = 'HS256';

async function sign(kind: Kind, claims: Record<string, unknown>, expiresAt: number): Promise<string> {
  const secret = getAdminSecret();
  if (!secret) throw new Error('ADMIN_SESSION_SECRET is not set.');
  const { origin } = getAdminSite();
  return new SignJWT({ ...claims, kind })
    .setProtectedHeader({ alg: ALG })
    .setIssuer(origin)
    .setAudience(`${origin}/admin`)
    .setExpirationTime(expiresAt)
    .sign(secret);
}

const inSeconds = (ttl: number) => Math.floor(Date.now() / 1000) + ttl;

async function verify(kind: Kind, token: string | null): Promise<JWTPayload | null> {
  const secret = getAdminSecret();
  if (!secret || !token) return null;
  const { origin } = getAdminSite();
  try {
    const { payload } = await jwtVerify(token, secret, {
      issuer: origin,
      audience: `${origin}/admin`,
      algorithms: [ALG],
      requiredClaims: ['exp'],
    });
    return payload.kind === kind ? payload : null;
  } catch (err) {
    if (err instanceof joseErrors.JOSEError) return null;
    throw err;
  }
}

function readCookie(request: Request, name: string): string | null {
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    // Spaces only: `trim()` also drops characters that make it another name to the browser, one
    // without the `__Host-` guarantees.
    const pair = part.replace(/^ +/, '');
    if (pair.startsWith(`${name}=`)) return pair.slice(name.length + 1);
  }
  return null;
}

function cookie(name: string, value: string, maxAge: number): string {
  return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

export const clearCookie = (name: string) => cookie(name, '', 0);

export async function createSessionCookie(passkey: AdminPasskey): Promise<string> {
  const sid = crypto.randomBytes(16).toString('base64url');
  return cookie(SESSION_COOKIE, await sign('session', { sid, pk: passkey.id }, inSeconds(SESSION_TTL_SECONDS)), SESSION_TTL_SECONDS);
}

export async function readSession(request: Request): Promise<AdminSession | null> {
  const payload = await verify('session', readCookie(request, SESSION_COOKIE));
  if (!payload) return null;
  const passkey = getAdminPasskeys().find((p) => p.id === payload.pk);
  return passkey ? { id: String(payload.sid), passkey } : null;
}

export async function createChallenge(purpose: ChallengePurpose): Promise<{ challenge: string; setCookie: string }> {
  const challenge = crypto.randomBytes(32).toString('base64url');
  const token = await sign('challenge', { challenge, ...(purpose ?? {}) }, inSeconds(CHALLENGE_TTL_SECONDS));
  return { challenge, setCookie: cookie(CHALLENGE_COOKIE, token, CHALLENGE_TTL_SECONDS) };
}

const readScope = (payload: JWTPayload): ConfirmationScope => ({
  action: String(payload.action),
  sid: String(payload.sid),
  state: String(payload.state),
});

export type PendingChallenge = { challenge: string; purpose: ChallengePurpose; expiresAt: number };

export async function readChallenge(request: Request): Promise<PendingChallenge | null> {
  const payload = await verify('challenge', readCookie(request, CHALLENGE_COOKIE));
  if (!payload) return null;
  return {
    challenge: String(payload.challenge),
    purpose: payload.action === undefined ? null : readScope(payload),
    expiresAt: Number(payload.exp),
  };
}

/** Lives as long as the challenge it answers, so signing late or twice buys no extra time. */
export function createConfirmation(scope: ConfirmationScope, passkey: AdminPasskey, expiresAt: number): Promise<string> {
  return sign('confirmation', { ...scope, pk: passkey.id }, expiresAt);
}

/** The passkey that confirmed exactly `scope`, or null. */
export async function readConfirmation(token: string | null, scope: ConfirmationScope): Promise<AdminPasskey | null> {
  const payload = await verify('confirmation', token);
  if (!payload) return null;
  const given = readScope(payload);
  if (given.sid !== scope.sid || given.action !== scope.action || given.state !== scope.state) return null;
  return getAdminPasskeys().find((p) => p.id === payload.pk) ?? null;
}
