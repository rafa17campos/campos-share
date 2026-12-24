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
export const CONFIRMATION_TTL_SECONDS = 2 * 60;

/**
 * `__Host-` makes the browser refuse the cookie unless it is Secure, for Path=/ and without Domain,
 * so no other subdomain of the same site can plant one.
 */
export const SESSION_COOKIE = '__Host-share-admin';
export const CHALLENGE_COOKIE = '__Host-share-admin-challenge';

export type AdminSession = { id: string; passkey: AdminPasskey };

/** What a challenge is for: logging in, or confirming `action` within session `sid`. */
export type ChallengePurpose = { action: string; sid: string } | null;

type Kind = 'session' | 'challenge' | 'confirmation';
const ALG = 'HS256';

async function sign(kind: Kind, claims: Record<string, unknown>, ttlSeconds: number): Promise<string> {
  const secret = getAdminSecret();
  if (!secret) throw new Error('ADMIN_SESSION_SECRET is not set.');
  const { origin } = getAdminSite();
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ ...claims, kind })
    .setProtectedHeader({ alg: ALG })
    .setIssuer(origin)
    .setAudience(`${origin}/admin`)
    .setIssuedAt(now)
    .setExpirationTime(now + ttlSeconds)
    .sign(secret);
}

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
    const at = part.indexOf('=');
    if (at > 0 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return null;
}

function cookie(name: string, value: string, maxAge: number): string {
  return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

export const clearCookie = (name: string) => cookie(name, '', 0);

export async function createSessionCookie(passkey: AdminPasskey): Promise<string> {
  const sid = crypto.randomBytes(16).toString('base64url');
  return cookie(SESSION_COOKIE, await sign('session', { sid, pk: passkey.id }, SESSION_TTL_SECONDS), SESSION_TTL_SECONDS);
}

export async function readSession(request: Request): Promise<AdminSession | null> {
  const payload = await verify('session', readCookie(request, SESSION_COOKIE));
  if (!payload) return null;
  const passkey = getAdminPasskeys().find((p) => p.id === payload.pk);
  return passkey ? { id: String(payload.sid), passkey } : null;
}

export async function createChallenge(purpose: ChallengePurpose): Promise<{ challenge: string; setCookie: string }> {
  const challenge = crypto.randomBytes(32).toString('base64url');
  const token = await sign('challenge', { challenge, ...(purpose ?? {}) }, CHALLENGE_TTL_SECONDS);
  return { challenge, setCookie: cookie(CHALLENGE_COOKIE, token, CHALLENGE_TTL_SECONDS) };
}

export async function readChallenge(request: Request): Promise<{ challenge: string; purpose: ChallengePurpose } | null> {
  const payload = await verify('challenge', readCookie(request, CHALLENGE_COOKIE));
  if (!payload) return null;
  const purpose =
    payload.action === undefined ? null : { action: String(payload.action), sid: String(payload.sid) };
  return { challenge: String(payload.challenge), purpose };
}

export function createConfirmation(purpose: { action: string; sid: string }): Promise<string> {
  return sign('confirmation', purpose, CONFIRMATION_TTL_SECONDS);
}

export async function isConfirmed(token: string | null, session: AdminSession, action: string): Promise<boolean> {
  const payload = await verify('confirmation', token);
  return payload !== null && payload.sid === session.id && payload.action === action;
}
