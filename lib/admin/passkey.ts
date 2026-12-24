/**
 * lib/admin/passkey.ts
 *
 * Checks a passkey signature (a WebAuthn assertion) with Node's own crypto, following the steps of
 * https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion that apply here. User verification
 * (fingerprint, face or PIN) is always required.
 *
 * The signature counter is not checked: that needs somewhere to keep the last value and this
 * service has no database. It only helps to notice a cloned hardware key; synced passkeys send 0.
 */

import { createHash, verify } from 'node:crypto';
import type { AdminPasskey } from './config.ts';

export type Assertion = {
  id: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
};

const USER_PRESENT = 0x01;
const USER_VERIFIED = 0x04;
const MAX_FIELD_LENGTH = 8192;

const sha256 = (data: Buffer | string) => createHash('sha256').update(data).digest();

export function readAssertion(raw: unknown): Assertion | null {
  const { id, clientDataJSON, authenticatorData, signature } = (raw ?? {}) as Record<string, unknown>;
  for (const field of [id, clientDataJSON, authenticatorData, signature]) {
    if (typeof field !== 'string' || field.length === 0 || field.length > MAX_FIELD_LENGTH) return null;
  }
  return { id, clientDataJSON, authenticatorData, signature } as Assertion;
}

/** The configured passkey that signed `expected.challenge` on this site, or null when anything is off. */
export function verifyAssertion(
  assertion: Assertion,
  expected: { challenge: string; origin: string; rpId: string },
  passkeys: AdminPasskey[]
): AdminPasskey | null {
  const passkey = passkeys.find((p) => p.id === assertion.id);
  if (!passkey) return null;

  const clientDataBytes = Buffer.from(assertion.clientDataJSON, 'base64url');
  let clientData: Record<string, unknown>;
  try {
    clientData = JSON.parse(clientDataBytes.toString('utf8'));
  } catch {
    return null;
  }
  if (clientData?.type !== 'webauthn.get') return null;
  if (clientData.challenge !== expected.challenge) return null;
  if (clientData.origin !== expected.origin) return null;
  if (clientData.crossOrigin === true) return null;

  const authData = Buffer.from(assertion.authenticatorData, 'base64url');
  if (authData.length < 37 || !authData.subarray(0, 32).equals(sha256(expected.rpId))) return null;
  const flags = authData[32];
  if (!(flags & USER_PRESENT) || !(flags & USER_VERIFIED)) return null;

  const signed = Buffer.concat([authData, sha256(clientDataBytes)]);
  return verify('sha256', signed, passkey.key, Buffer.from(assertion.signature, 'base64url')) ? passkey : null;
}
