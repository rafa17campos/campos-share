// What the three pages of the panel share: building DOM, talking to the server, passkeys.
// Text from the server or from a file only ever becomes a text node, never HTML.

import { t } from './messages.js';

/** An element. `on…` props are listeners, `true`/`false` set or skip an attribute, null children are skipped. */
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? '' : String(value));
  }
  node.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

/** A failure already worded for the person looking at the page. */
export class Problem extends Error {}

/** What to tell the person about any failure; the unexpected ones go to the console as well. */
export function wordingOf(err) {
  if (err instanceof Problem) return err.message;
  console.error(err);
  return t.failed;
}

export async function api(method, path, body, headers = {}) {
  let res;
  try {
    res = await fetch(`/admin/api/${path}`, {
      method,
      headers: { ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Problem(t.unreachable);
  }
  const answer = await res.json().catch(() => null);
  if (res.ok) return answer;
  const wording = t.errors[answer?.code] ?? t.failed;
  // The one code that covers many reasons: the server's own words, in English, say which.
  throw new Problem(answer?.code === 'invalid' ? `${wording} (${answer.error})` : wording);
}

export const encode = (buffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replaceAll('=', '');

export const decode = (text) =>
  Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));

/**
 * Signs with a passkey and returns what the server grants: a session when `action` is absent, a
 * confirmation of that one action otherwise, on the share (or the set of them) in the `state` it was
 * read with. The fields are read one by one because password managers that stand in for the browser
 * do not all implement `toJSON()`.
 */
export async function usePasskey(action, state) {
  const { challenge, rpId, allow } = await api('POST', 'passkey/options', action ? { action, state } : {});
  let credential;
  try {
    credential = await navigator.credentials.get({
      publicKey: {
        challenge: decode(challenge),
        rpId,
        userVerification: 'required',
        allowCredentials: allow.map((id) => ({ type: 'public-key', id: decode(id) })),
      },
    });
  } catch {
    credential = null; // closed, timed out or no passkey for this site
  }
  if (!credential) throw new Problem(t.refused);
  const { clientDataJSON, authenticatorData, signature } = credential.response;
  return api('POST', 'passkey/verify', {
    id: encode(credential.rawId),
    clientDataJSON: encode(clientDataJSON),
    authenticatorData: encode(authenticatorData),
    signature: encode(signature),
  });
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
