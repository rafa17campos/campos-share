// Creates a passkey and prints the environment variable that lets it in. Nothing is sent anywhere:
// the key is public, and only the owner can put it in the deployment's configuration.

import { copyText, el, encode, decode } from './common.js';
import { t } from './messages.js';

const { host, passkeys } = document.body.dataset;
/** The passkeys already in the variable, and every one created since this page was opened. */
const configured = JSON.parse(passkeys);

const name = el('input', { id: 'name', required: true, maxlength: 40, autocomplete: 'off' });
const status = el('p', { class: 'error', role: 'alert' });
const result = el('div');

async function create(event) {
  event.preventDefault();
  status.textContent = '';
  try {
    const credential = await navigator.credentials.create({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rp: { id: host, name: host },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'admin', displayName: name.value },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        excludeCredentials: configured.map((p) => ({ type: 'public-key', id: decode(p.id) })),
        attestation: 'none',
      },
    });
    const publicKey = credential?.response.getPublicKey();
    if (!publicKey) throw new Error('no public key');
    configured.push({ id: encode(credential.rawId), name: name.value.trim(), publicKey: encode(publicKey) });
    show(JSON.stringify(configured));
  } catch {
    status.textContent = t.setupFailed;
  }
}

function show(value) {
  const copy = el('button', { type: 'button' }, t.setupCopy);
  copy.addEventListener('click', async () => {
    copy.textContent = (await copyText(value)) ? '✓' : t.copyFailed;
  });
  result.replaceChildren(el('p', {}, t.setupDone), el('p', {}, el('code', {}, 'ADMIN_PASSKEYS')), el('pre', {}, value), copy);
}

document.body.append(
  el(
    'main',
    { class: 'card wide' },
    el('h1', {}, t.setupTitle),
    el('p', {}, t.setupIntro),
    el(
      'form',
      { onsubmit: create },
      el('label', { for: 'name' }, t.setupName),
      name,
      el('div', { class: 'actions' }, el('button', { class: 'primary' }, t.setupAdd))
    ),
    status,
    result
  )
);
name.focus();
