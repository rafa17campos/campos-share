import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

process.env.SHARE_API_TOKEN = 'secret-test-token-xyz789';
process.env.SHARE_COOKIE_SECRET = 'cookie-secret-test-abc123';
process.env.SHARE_BASE_URL = 'https://share.example.invalid';
process.env.SHARE_MAX_FILE_MB = '7';
process.env.MCP_OAUTH_SECRET = 'test-oauth-signing-secret-with-enough-length-0123456789';
process.env.MCP_LOGIN_PASSPHRASE_HASH = 'scrypt$N=32768$r=8$p=1$aa$bb';

import { SignJWT } from 'jose';
import * as adminRoute from '../app/admin/[[...path]]/route.ts';
import { adminLoginLimiter } from '../lib/admin/handlers.ts';
import { GET as handleListShares } from '../app/api/shares/route.ts';
import { signAccessToken, verifyAccessToken } from '../lib/oauth/tokens.ts';
import { appendAssets, createShare, isRejection } from '../lib/shares.ts';
import { MemoryStorage, UPLOAD_ENDPOINT, VercelBlobStorage, setStorageForTesting } from '../lib/storage.ts';

const BASE = 'https://share.example.invalid';
const SECRET = 'test-admin-session-secret-with-enough-length-0123456789';
const SESSION = '__Host-share-admin';
const CHALLENGE = '__Host-share-admin-challenge';
const { info } = console;
const logged = [];
console.info = (line) => logged.push(line);
test.after(() => (console.info = info));

/* ------------------------------------------------------------------------------------------ */
/* A passkey and a browser                                                                      */
/* ------------------------------------------------------------------------------------------ */

function newPasskey(name, type = 'ec') {
  const { publicKey, privateKey } =
    type === 'ec'
      ? crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
      : crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const id = crypto.randomBytes(32).toString('base64url');
  const spki = publicKey.export({ format: 'der', type: 'spki' }).toString('base64url');
  return { id, privateKey, entry: { id, name, publicKey: spki } };
}

const owner = newPasskey('laptop');
const phone = newPasskey('phone', 'rsa');
const stranger = newPasskey('stranger');

/** What an authenticator answers to `challenge`; `change` spoils one part of it. */
function signWith(passkey, challenge, change = {}) {
  const clientData = Buffer.from(
    JSON.stringify({ type: 'webauthn.get', challenge, origin: BASE, crossOrigin: false, ...change.clientData })
  );
  const authData = Buffer.concat([
    crypto.createHash('sha256').update(change.rpId ?? 'share.example.invalid').digest(),
    Buffer.from([change.flags ?? 0x05]),
    Buffer.alloc(4),
  ]);
  const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientData).digest()]);
  return {
    id: change.id ?? passkey.id,
    clientDataJSON: clientData.toString('base64url'),
    authenticatorData: authData.toString('base64url'),
    signature: crypto.sign('sha256', signed, passkey.privateKey).toString('base64url'),
  };
}

function configure(passkeys = [owner, phone]) {
  process.env.ADMIN_SESSION_SECRET = SECRET;
  process.env.ADMIN_PASSKEYS = JSON.stringify(passkeys.map((p) => p.entry));
  adminLoginLimiter.reset();
  logged.length = 0;
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  return storage;
}

/** Keeps cookies and sends what the panel's own page would, unless told otherwise. */
class Browser {
  cookies = new Map();

  async send(method, path, body, headers = {}) {
    const res = await adminRoute[method](
      new Request(`${BASE}${path}`, {
        method,
        headers: {
          ...(method === 'GET' ? {} : { origin: BASE, 'sec-fetch-site': 'same-origin' }),
          cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '),
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
          ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      })
    );
    for (const line of res.headers.getSetCookie()) {
      const [, name, value] = line.match(/^([^=]+)=([^;]*)/);
      if (/Max-Age=0/.test(line)) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    return res;
  }

  /** Signs a login, or `action` on the share in `state` (as it is now unless given). */
  async prove(passkey, action, change, state) {
    const body = action ? { action, state: state ?? (await this.read(action.split(/[:/]/)[1])).state ?? '' } : {};
    const options = await this.send('POST', '/admin/api/passkey/options', body);
    const { challenge } = await options.json();
    return this.send('POST', '/admin/api/passkey/verify', signWith(passkey, challenge, change));
  }

  /** A share as the panel reads it before showing a dialog about it. */
  async read(slug) {
    return (await this.send('GET', `/admin/api/shares/${slug}`)).json();
  }

  async versionOf(slug) {
    return (await this.read(slug)).pageVersion;
  }

  async confirm(action, passkey = owner) {
    const { confirmation } = await (await this.prove(passkey, action)).json();
    return { 'x-admin-confirmation': confirmation };
  }
}

async function loggedIn(passkey = owner) {
  const browser = new Browser();
  assert.equal((await browser.prove(passkey)).status, 200);
  return browser;
}

async function seedPage(storage, slug = 'pagina', extra = {}) {
  const result = await createShare(storage, slug, { title: 'Página', lang: 'es', kind: 'uploaded', html: '<p>uno</p>', ...extra });
  assert.ok(!isRejection(result));
}

async function seedFolder(storage, slug = 'carpeta', names = ['a.txt', 'b.txt']) {
  for (const name of names) await storage.putAsset(slug, name, name, 'text/plain');
  const result = await createShare(storage, slug, {
    title: 'Carpeta',
    lang: 'es',
    kind: 'generated',
    assets: names.map((name) => ({ name, contentType: 'text/plain' })),
  });
  assert.ok(!isRejection(result));
}

const pageText = async (storage, slug) => new Response((await storage.getAsset(slug, '__page.html')).stream).text();

/* ------------------------------------------------------------------------------------------ */
/* Off unless configured                                                                        */
/* ------------------------------------------------------------------------------------------ */

test('without its secret the panel does not exist', async () => {
  configure();
  delete process.env.ADMIN_SESSION_SECRET;
  for (const [method, path] of [['GET', '/admin'], ['GET', '/admin/setup'], ['GET', '/admin/api/shares'], ['POST', '/admin/api/passkey/options']]) {
    const res = await new Browser().send(method, path, method === 'POST' ? {} : undefined);
    assert.equal(res.status, 404, `${method} ${path}`);
    assert.equal(await res.text(), 'Not Found');
  }
});

test('with a secret and no passkey only the setup page answers', async () => {
  configure();
  delete process.env.ADMIN_PASSKEYS;
  assert.equal((await new Browser().send('GET', '/admin/setup')).status, 200);
  assert.equal((await new Browser().send('GET', '/admin')).status, 404);
  assert.equal((await new Browser().send('POST', '/admin/api/passkey/options', {})).status, 404);
});

test('once there is a passkey the setup page needs a session', async () => {
  configure();
  const res = await new Browser().send('GET', '/admin/setup');
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/admin');
  const page = await (await loggedIn()).send('GET', '/admin/setup');
  assert.equal(page.status, 200);
  assert.match(await page.text(), new RegExp(owner.id), 'the variable is printed with the passkeys already in it');
});

test('a weak, reused or malformed configuration is an error, not an open or silent panel', async () => {
  configure();
  process.env.ADMIN_SESSION_SECRET = 'short';
  await assert.rejects(new Browser().send('GET', '/admin'), /at least 32/);
  for (const name of ['BLOB_READ_WRITE_TOKEN', 'MCP_LOGIN_PASSPHRASE_HASH', 'MCP_OAUTH_SECRET', 'MCP_STATIC_TOKEN', 'SHARE_API_TOKEN', 'SHARE_COOKIE_SECRET']) {
    const before = process.env[name];
    process.env[name] = process.env.ADMIN_SESSION_SECRET = `${name}-used-twice-and-long-enough-to-pass`;
    await assert.rejects(new Browser().send('GET', '/admin'), new RegExp(`must not reuse ${name}`));
    if (before === undefined) delete process.env[name];
    else process.env[name] = before;
  }
  process.env.ADMIN_SESSION_SECRET = SECRET;
  // The public half of a throwaway 1024-bit RSA key, too short to be accepted.
  const weak =
    'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDUFK9BK5DajFVM_DkL8ggjASlAZn7WHwrMKUYe_PPA1HZa-szLqePxnGcQSJ8AO_fWqC7GI_w-T3O1Y4c_bENcKl1xyLRwKUDs_644rSWydgCo0ZKuHR7mkld3i2mLhLNKnX6wuS4nOFFNqwUvSGv_yEYrd2xnaiijvLfOn8Ul5QIDAQAB';
  const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey.export({ format: 'der', type: 'spki' });
  for (const bad of [JSON.stringify([{ id: owner.id, publicKey: p384.toString('base64url') }]), '{', '{}', '[{}]', '[{"id":"abcdefghijklmnop","publicKey":"AAAA"}]', JSON.stringify([{ id: owner.id, publicKey: weak }])]) {
    process.env.ADMIN_PASSKEYS = bad;
    await assert.rejects(new Browser().send('GET', '/admin'), /ADMIN_PASSKEYS/, bad);
  }
});

/* ------------------------------------------------------------------------------------------ */
/* Login                                                                                        */
/* ------------------------------------------------------------------------------------------ */

test('a configured passkey logs in, ES256 or RS256', async () => {
  configure();
  for (const passkey of [owner, phone]) {
    const browser = new Browser();
    assert.match(await (await browser.send('GET', '/admin')).text(), /login\.js/);
    const res = await browser.prove(passkey);
    assert.equal(res.status, 200);
    const session = res.headers.getSetCookie().find((c) => c.startsWith(`${SESSION}=`) && !/Max-Age=0/.test(c));
    for (const attribute of ['Path=/', 'HttpOnly', 'Secure', 'SameSite=Strict', 'Max-Age=3600']) assert.ok(session.includes(attribute), attribute);
    assert.doesNotMatch(session, /Domain/i);
    assert.match(await (await browser.send('GET', '/admin')).text(), /panel\.js/);
    assert.equal((await browser.send('GET', '/admin/api/shares')).status, 200);
  }
});

test('the panel is told the configured file limit', async () => {
  configure([owner]);
  assert.match(await (await (await loggedIn()).send('GET', '/admin')).text(), /data-max-file-mb="7"/);
});

test('a signature that is not exactly right does not log in', async () => {
  configure();
  const cases = {
    'unknown passkey': [stranger, {}],
    'known id signed by another key': [stranger, { id: owner.id }],
    'another site': [owner, { clientData: { origin: 'https://evil.example' } }],
    'a sibling subdomain': [owner, { clientData: { origin: 'https://other.example.invalid' } }],
    'inside a frame of another site': [owner, { clientData: { crossOrigin: true } }],
    'another relying party': [owner, { rpId: 'example.invalid' }],
    'no user verification': [owner, { flags: 0x01 }],
    'no user presence': [owner, { flags: 0x04 }],
    'a registration, not a login': [owner, { clientData: { type: 'webauthn.create' } }],
    'another challenge': [owner, { clientData: { challenge: 'AAAA' } }],
  };
  for (const [what, [passkey, change]] of Object.entries(cases)) {
    const browser = new Browser();
    const res = await browser.prove(passkey, undefined, change);
    assert.equal(res.status, 401, what);
    assert.ok(!browser.cookies.has(SESSION), what);
  }
});

test('a login needs the challenge this browser was given, and spends it', async () => {
  configure();
  const browser = new Browser();
  const { challenge } = await (await browser.send('POST', '/admin/api/passkey/options', {})).json();
  const signed = signWith(owner, challenge);
  assert.equal((await new Browser().send('POST', '/admin/api/passkey/verify', signed)).status, 401, 'another browser');
  assert.equal((await browser.send('POST', '/admin/api/passkey/verify', signed)).status, 200);
  assert.ok(!browser.cookies.has(CHALLENGE));
  assert.equal((await browser.send('POST', '/admin/api/passkey/verify', signed)).status, 401, 'again');
});

test('the login says nothing about which passkeys exist', async () => {
  configure();
  const browser = new Browser();
  const options = await (await browser.send('POST', '/admin/api/passkey/options', {})).json();
  assert.deepEqual(options.allow, []);
  assert.doesNotMatch(await (await browser.send('GET', '/admin')).text(), new RegExp(owner.id));
});

test('login attempts are counted per address', async () => {
  configure();
  let last;
  for (let i = 0; i < 31; i++) {
    last = await new Browser().send('POST', '/admin/api/passkey/verify', {}, { 'x-forwarded-for': '203.0.113.9' });
  }
  assert.equal(last.status, 429);
  assert.equal((await new Browser().send('POST', '/admin/api/passkey/verify', {}, { 'x-forwarded-for': '203.0.113.10' })).status, 401);
});

/* ------------------------------------------------------------------------------------------ */
/* Sessions, and the other doors                                                                */
/* ------------------------------------------------------------------------------------------ */

test('nothing past the login answers without a session', async () => {
  const storage = configure();
  await seedPage(storage);
  await seedFolder(storage);
  for (const [method, path, body] of [
    ['GET', '/admin/api/shares'],
    ['POST', '/admin/api/shares', { slug: 'x' }],
    ['POST', '/admin/api/uploads', { slug: 'x', files: [] }],
    ['PUT', '/admin/api/shares/pagina', { title: 'T' }],
    ['DELETE', '/admin/api/shares/pagina'],
    ['POST', '/admin/api/shares/carpeta/assets', { assets: [] }],
    ['PUT', '/admin/api/shares/carpeta/assets/a.txt', {}],
    ['DELETE', '/admin/api/shares/carpeta/assets/a.txt'],
    ['POST', '/admin/api/logout', {}],
    ['POST', '/admin/api/passkey/options', { action: 'delete-share:pagina', state: '' }],
    ['GET', '/admin/api/shares/pagina'],
    ['GET', '/admin/api/expired'],
    ['DELETE', '/admin/api/expired'],
    ['GET', '/admin/api/whatever'],
  ]) {
    assert.equal((await new Browser().send(method, path, body)).status, 401, `${method} ${path}`);
  }
  assert.equal((await storage.listAllShares()).length, 2);
});

test('the credentials of the API and of the MCP server do not open the panel, nor the other way round', async () => {
  configure();
  const access = await signAccessToken({ client_id: 'c', sub: 'owner', scope: ['files:read', 'files:write', 'files:delete'] });
  assert.ok(await verifyAccessToken(access), 'the token is good where it belongs');
  for (const token of [process.env.SHARE_API_TOKEN, access]) {
    const browser = new Browser();
    browser.cookies.set(SESSION, token);
    assert.equal((await browser.send('GET', '/admin/api/shares', undefined, { authorization: `Bearer ${token}` })).status, 401);
  }
  const session = (await loggedIn()).cookies.get(SESSION);
  const headers = { authorization: `Bearer ${session}`, cookie: `${SESSION}=${session}` };
  assert.equal((await handleListShares(new Request(`${BASE}/api/shares`, { headers }))).status, 401);
  assert.equal(await verifyAccessToken(session), null);
});

test('a session ends with its hour, with its passkey and with the secret', async (t) => {
  configure();
  const browser = await loggedIn(phone);
  const status = async () => (await browser.send('GET', '/admin/api/shares')).status;
  assert.equal(await status(), 200);

  process.env.ADMIN_PASSKEYS = JSON.stringify([owner.entry]);
  assert.equal(await status(), 401, 'its passkey was removed');
  configure();
  assert.equal(await status(), 200);
  process.env.ADMIN_SESSION_SECRET = `${SECRET}-rotated`;
  assert.equal(await status(), 401, 'the secret was rotated');
  configure();

  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 61 * 60 * 1000 });
  assert.equal(await status(), 401, 'an hour later');
});

test('a challenge or a confirmation is not a session', async () => {
  configure();
  const browser = await loggedIn();
  const headers = await browser.confirm('delete-share:pagina');
  await browser.send('POST', '/admin/api/passkey/options', {});
  for (const token of [headers['x-admin-confirmation'], browser.cookies.get(CHALLENGE)]) {
    const other = new Browser();
    other.cookies.set(SESSION, token);
    assert.equal((await other.send('GET', '/admin/api/shares')).status, 401);
  }
  const forged = await new SignJWT({ kind: 'session', sid: 'x', pk: owner.id })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuer(BASE)
    .setAudience(`${BASE}/admin`)
    .setExpirationTime('1h')
    .sign(new TextEncoder().encode('another-secret-of-more-than-32-characters'));
  const other = new Browser();
  other.cookies.set(SESSION, forged);
  assert.equal((await other.send('GET', '/admin/api/shares')).status, 401);
});

test('a write from any other page is refused, session or not', async () => {
  const storage = configure();
  const browser = await loggedIn();
  const body = { slug: 'x', title: 'T', lang: 'es', kind: 'uploaded', html: '<p>x</p>' };
  for (const headers of [
    { origin: 'https://evil.example' },
    { origin: 'https://other.example.invalid', 'sec-fetch-site': 'same-site' },
    { origin: 'null' }, // an uploaded page, sandboxed
    { origin: BASE, 'sec-fetch-site': 'cross-site' },
    { origin: BASE, 'sec-fetch-site': 'same-site' },
    { origin: '' }, // none at all
  ]) {
    for (const [method, path, sent] of [
      ['POST', '/admin/api/shares', body],
      ['PUT', '/admin/api/shares/pagina', body],
      ['DELETE', '/admin/api/shares/pagina'],
      ['POST', '/admin/api/passkey/options', {}],
      ['POST', '/admin/api/logout', {}],
    ]) {
      const res = await browser.send(method, path, sent, headers);
      assert.equal(res.status, 403, `${method} ${path} ${JSON.stringify(headers)}`);
      // The gate itself, not the missing confirmation further in.
      assert.equal((await res.json()).code, 'forbidden');
    }
  }
  assert.ok(browser.cookies.has(SESSION));
  assert.equal((await storage.listAllShares()).length, 0);
});

test('logging out forgets the session', async () => {
  configure();
  const browser = await loggedIn();
  assert.equal((await browser.send('POST', '/admin/api/logout', {})).status, 200);
  assert.equal((await browser.send('GET', '/admin/api/shares')).status, 401);
});

/* ------------------------------------------------------------------------------------------ */
/* Shares                                                                                       */
/* ------------------------------------------------------------------------------------------ */

test('the list has every share with its size, and never a password hash', async () => {
  const storage = configure();
  await seedPage(storage, 'pagina', { password: 'una contraseña', expiresAt: '2020-01-01T00:00:00Z' });
  await seedFolder(storage);
  storage.headAsset = async () => assert.fail('the list must not ask for one file per share');
  const text = await (await (await loggedIn()).send('GET', '/admin/api/shares')).text();
  assert.doesNotMatch(text, /passwordHash|scrypt/);
  const list = JSON.parse(text);
  const page = list.find((s) => s.slug === 'pagina');
  assert.equal(page.sizeBytes, 10);
  assert.equal(page.isExpired, true);
  assert.equal(page.isPasswordProtected, true);
  const folder = list.find((s) => s.slug === 'carpeta');
  assert.equal(folder.sizeBytes, 10);
  assert.deepEqual(folder.assets.map((a) => a.url), [`${BASE}/carpeta/a.txt`, `${BASE}/carpeta/b.txt`]);
});

test('publishing a page, and a folder with files added later, needs only the session', async () => {
  const storage = configure();
  const browser = await loggedIn();
  const page = await browser.send('POST', '/admin/api/shares', { slug: 'nueva', title: 'Nueva', lang: 'es', kind: 'uploaded', html: '<p>hola</p>' });
  assert.equal(page.status, 201);
  assert.equal(await pageText(storage, 'nueva'), '<p>hola</p>');

  const file = { name: 'c.txt', contentType: 'text/plain', sizeBytes: 1 };
  const { tokens } = await (await browser.send('POST', '/admin/api/uploads', { slug: 'fotos', files: [file] })).json();
  assert.equal(tokens[0].name, 'c.txt');
  await storage.putAsset('fotos', 'c.txt', 'c', 'text/plain');
  assert.equal((await browser.send('POST', '/admin/api/shares', { slug: 'fotos', title: 'F', lang: 'es', kind: 'generated', assets: [file] })).status, 201);
  await storage.putAsset('fotos', 'd.txt', 'd', 'text/plain');
  const added = await (await browser.send('POST', '/admin/api/shares/fotos/assets', { assets: [{ name: 'd.txt', contentType: 'text/plain' }] })).json();
  assert.deepEqual(added.assets.map((a) => a.name), ['c.txt', 'd.txt']);
});

test('adding cannot be used to overwrite: a taken slug or name is a conflict', async () => {
  const storage = configure();
  await seedPage(storage);
  await seedFolder(storage);
  const browser = await loggedIn();
  assert.equal((await browser.send('POST', '/admin/api/shares', { slug: 'pagina', title: 'T', lang: 'es', kind: 'uploaded', html: 'x' })).status, 409);
  const files = [{ name: 'a.txt', contentType: 'text/plain', sizeBytes: 1 }];
  assert.equal((await browser.send('POST', '/admin/api/uploads', { slug: 'carpeta', files })).status, 409);
  assert.equal((await browser.send('POST', '/admin/api/shares/carpeta/assets', { assets: files })).status, 409);
});

test('deleting, overwriting and replacing need a passkey signature for exactly that', async () => {
  const storage = configure();
  await seedPage(storage);
  await seedPage(storage, 'otra');
  await seedFolder(storage);
  const browser = await loggedIn();
  const newPage = { title: 'Dos', lang: 'es', html: '<p>dos</p>', version: await browser.versionOf('pagina') };
  const overwrite = { slug: 'carpeta', files: [{ name: 'a.txt', contentType: 'text/plain', sizeBytes: 3, overwrite: true }] };
  const steps = [
    ['PUT', '/admin/api/shares/pagina', newPage, 'replace-page:pagina'],
    ['POST', '/admin/api/uploads', overwrite, 'overwrite-file:carpeta/a.txt'],
    ['DELETE', '/admin/api/shares/carpeta/assets/a.txt', undefined, 'delete-file:carpeta/a.txt'],
    ['DELETE', '/admin/api/shares/pagina', undefined, 'delete-share:pagina'],
  ];
  const wrong = await browser.confirm('delete-share:otra');
  const elsewhere = await loggedIn();
  for (const [method, path, body, action] of steps) {
    assert.equal((await browser.send(method, path, body)).status, 403, `${action} unconfirmed`);
    assert.equal((await browser.send(method, path, body, wrong)).status, 403, `${action} with the confirmation of another action`);
    const borrowed = await elsewhere.confirm(action);
    assert.equal((await browser.send(method, path, body, borrowed)).status, 403, `${action} with the confirmation of another session`);
  }
  assert.equal(await pageText(storage, 'pagina'), '<p>uno</p>');
  assert.equal((await storage.listAllShares()).length, 3);

  for (const [method, path, body, action] of steps) {
    assert.equal((await browser.send(method, path, body, await browser.confirm(action))).status, 200, action);
    if (action === 'replace-page:pagina') assert.equal(await pageText(storage, 'pagina'), '<p>dos</p>');
  }
  assert.deepEqual((await storage.listAllShares()).map((m) => m.slug).sort(), ['carpeta', 'otra']);
  assert.deepEqual((await storage.getMeta('carpeta')).assets.map((a) => a.name), ['b.txt']);
});

test('a confirmation is not granted to an unknown passkey and does not outlive two minutes', async (t) => {
  const storage = configure();
  await seedPage(storage);
  const browser = await loggedIn();
  assert.equal((await browser.prove(stranger, 'delete-share:pagina')).status, 401);
  const headers = await browser.confirm('delete-share:pagina');
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 3 * 60 * 1000 });
  assert.equal((await browser.send('DELETE', '/admin/api/shares/pagina', undefined, headers)).status, 403);
  assert.ok(await storage.getMeta('pagina'));
});

test('one confirmation covers one overwritten file', async () => {
  const storage = configure();
  await seedFolder(storage);
  const browser = await loggedIn();
  const files = ['a.txt', 'b.txt'].map((name) => ({ name, contentType: 'text/plain', sizeBytes: 1, overwrite: true }));
  const res = await browser.send('POST', '/admin/api/uploads', { slug: 'carpeta', files }, await browser.confirm('overwrite-file:carpeta/a.txt'));
  assert.equal(res.status, 400);
});

test('a file replaced in place keeps its content type, whatever the request says', async () => {
  const storage = configure();
  await seedFolder(storage);
  const browser = await loggedIn();
  await storage.putAsset('carpeta', 'a.txt', '<script>', 'text/html');
  const res = await browser.send('PUT', '/admin/api/shares/carpeta/assets/a.txt', { contentType: 'text/html', originalName: 'x' });
  const asset = (await res.json()).assets.find((a) => a.name === 'a.txt');
  assert.equal(asset.contentType, 'text/plain');
  assert.equal(asset.originalName, 'a.txt');
  assert.equal(asset.sizeBytes, 8);
});

test('replacing a page keeps its password unless told otherwise, and cannot turn a folder into a page', async () => {
  const storage = configure();
  await seedPage(storage, 'pagina', { password: 'una contraseña' });
  await seedFolder(storage);
  const browser = await loggedIn();
  const replace = async (slug, extra = {}) =>
    browser.send(
      'PUT',
      `/admin/api/shares/${slug}`,
      { html: '<p>x</p>', version: (await browser.versionOf(slug)) ?? 'none', ...extra },
      await browser.confirm(`replace-page:${slug}`)
    );
  assert.equal((await replace('pagina')).status, 200);
  assert.ok((await storage.getMeta('pagina')).passwordHash);
  assert.equal((await replace('pagina', { password: null })).status, 200);
  assert.equal((await storage.getMeta('pagina')).passwordHash, null);
  const folder = await replace('carpeta', { kind: 'uploaded' });
  assert.equal(folder.status, 409);
  assert.equal((await folder.json()).code, 'wrong-kind');
  assert.equal((await storage.getMeta('carpeta')).kind, 'generated');
});

test('replacing a page changes only what was sent, on the record as it is now', async () => {
  const storage = configure();
  const expiresAt = '2099-01-01T00:00:00.000Z';
  await seedPage(storage, 'pagina', { description: 'Una', lang: 'pt' });
  const browser = await loggedIn();
  const version = await browser.versionOf('pagina');
  // Another client sets an expiry and a title after the panel read the share.
  const current = await storage.readMeta('pagina');
  await storage.saveMeta('pagina', { ...current.meta, title: 'Cambiado', expiresAt }, { ifMatch: current.etag });

  const send = async (body) => browser.send('PUT', '/admin/api/shares/pagina', body, await browser.confirm('replace-page:pagina'));
  assert.equal((await send({ html: '<p>dos</p>' })).status, 400, 'a version is required');
  assert.equal((await send({ html: '<p>dos</p>', version })).status, 200);
  const { title, description, lang, ...meta } = await storage.getMeta('pagina');
  assert.deepEqual([title, description, lang, meta.expiresAt], ['Cambiado', 'Una', 'pt', expiresAt]);

  assert.equal((await send({ html: '<p>dos</p>', version: await browser.versionOf('pagina'), title: 'Otro', description: null, lang: 'es' })).status, 200);
  const edited = await storage.getMeta('pagina');
  assert.deepEqual([edited.title, edited.description, edited.lang, edited.expiresAt], ['Otro', undefined, 'es', expiresAt], 'what was sent is saved');

  const stale = await send({ html: '<p>tres</p>', version });
  assert.equal(stale.status, 412, 'the page is not the one that was read');
  assert.equal((await stale.json()).code, 'stale');
  assert.equal(await pageText(storage, 'pagina'), '<p>dos</p>');
});

test('replacing an expired page does not bring it back without a new date', async () => {
  const storage = configure();
  await seedPage(storage, 'pagina', { expiresAt: '2020-01-01T00:00:00Z' });
  const browser = await loggedIn();
  const version = await browser.versionOf('pagina');
  const send = async (extra) =>
    browser.send('PUT', '/admin/api/shares/pagina', { html: '<p>dos</p>', version, ...extra }, await browser.confirm('replace-page:pagina'));
  const refused = await send({});
  assert.equal(refused.status, 409);
  assert.equal((await refused.json()).code, 'expired');
  assert.equal((await send({ expiresAt: null })).status, 200);
});

test('a confirmation dies with the share as it was: used once, and not on what is published later', async () => {
  const storage = configure();
  await seedPage(storage);
  const browser = await loggedIn();
  const headers = await browser.confirm('delete-share:pagina');
  assert.equal((await browser.send('DELETE', '/admin/api/shares/pagina', undefined, headers)).status, 200);
  await new Promise((r) => setTimeout(r, 2)); // published a moment later
  await seedPage(storage);
  const again = await browser.send('DELETE', '/admin/api/shares/pagina', undefined, headers);
  assert.equal(again.status, 403);
  assert.equal((await again.json()).code, 'unconfirmed');

  const replace = await browser.confirm('replace-page:pagina');
  const send = async (html) => browser.send('PUT', '/admin/api/shares/pagina', { html, version: await browser.versionOf('pagina') }, replace);
  assert.equal((await send('<p>dos</p>')).status, 200);
  assert.equal((await send('<p>tres</p>')).status, 403);
});

test('a page written while another replacement checks its version is not overwritten', async () => {
  const storage = configure();
  await seedPage(storage);
  const browser = await loggedIn();
  const version = await browser.versionOf('pagina');
  const headers = await browser.confirm('replace-page:pagina');
  const { headAsset } = storage;
  storage.headAsset = async (...args) => {
    storage.headAsset = headAsset;
    const head = await headAsset.apply(storage, args);
    await storage.putAsset('pagina', '__page.html', '<p>de otro</p>', 'text/html');
    return head;
  };
  assert.equal((await browser.send('PUT', '/admin/api/shares/pagina', { html: '<p>dos</p>', version }, headers)).status, 412);
  assert.equal(await pageText(storage, 'pagina'), '<p>de otro</p>');
});

test('what gets signed is the share the owner was shown, not whatever is there by then', async () => {
  const storage = configure();
  await seedFolder(storage, 'carpeta', ['a.txt']);
  const browser = await loggedIn();
  const { state } = await browser.read('carpeta');
  await storage.putAsset('carpeta', 'b.txt', 'b', 'text/plain');
  assert.ok(!isRejection(await appendAssets(storage, 'carpeta', [{ name: 'b.txt', contentType: 'text/plain' }])));
  const refused = await browser.send('POST', '/admin/api/passkey/options', { action: 'delete-share:carpeta', state });
  assert.equal(refused.status, 409);
  assert.equal((await refused.json()).code, 'stale');
  assert.equal((await browser.send('POST', '/admin/api/passkey/options', { action: 'delete-share:carpeta' })).status, 400, 'a state is required');

  // Deleted and published again under the same name.
  const before = (await browser.read('carpeta')).state;
  await storage.deleteShare('carpeta');
  await seedPage(storage, 'carpeta');
  assert.equal((await browser.send('POST', '/admin/api/passkey/options', { action: 'delete-share:carpeta', state: before })).status, 409);
});

test('deleting what has expired takes one signature, for exactly the shares that were listed', async () => {
  const storage = configure();
  const past = '2020-01-01T00:00:00Z';
  await seedPage(storage, 'vieja', { expiresAt: past });
  await seedPage(storage, 'antigua', { expiresAt: past });
  await seedPage(storage, 'futura', { expiresAt: '2099-01-01T00:00:00Z' });
  await seedPage(storage, 'eterna');
  const browser = await loggedIn();
  const expired = async () => (await browser.send('GET', '/admin/api/expired')).json();
  const options = (state) => browser.send('POST', '/admin/api/passkey/options', { action: 'delete-expired', state });
  const remove = (headers) => browser.send('DELETE', '/admin/api/expired', undefined, headers);
  const slugs = async () => (await storage.listAllShares()).map((m) => m.slug).sort();

  const first = await expired();
  assert.deepEqual(first.shares.map((s) => s.slug).sort(), ['antigua', 'vieja']);
  assert.doesNotMatch(JSON.stringify(first), /passwordHash/);
  assert.equal((await remove()).status, 403, 'unconfirmed');
  assert.equal((await remove(await browser.confirm('delete-share:vieja'))).status, 403, 'with the confirmation of another action');

  // Another one expires while the dialog is open: neither signed for nor, once signed, deleted.
  const sign = async (state) => {
    const { confirmation } = await (await browser.prove(owner, 'delete-expired', undefined, state)).json();
    return { 'x-admin-confirmation': confirmation };
  };
  const signed = await sign(first.state);
  await seedPage(storage, 'tercera', { expiresAt: past });
  assert.equal((await options(first.state)).status, 409);
  assert.equal((await remove(signed)).status, 403);
  assert.equal((await slugs()).length, 5);

  logged.length = 0;
  const now = await expired();
  const res = await remove(await sign(now.state));
  assert.deepEqual(await res.json(), { deleted: 3, left: 0 });
  assert.deepEqual(await slugs(), ['eterna', 'futura']);
  assert.deepEqual(logged.map((line) => JSON.parse(line).admin).sort(), ['delete-expired', 'delete-share:antigua', 'delete-share:tercera', 'delete-share:vieja']);
  assert.deepEqual((await expired()).shares, []);
});

/** Two expired shares, oldest first, and the headers that delete what is expired by then. */
async function expiredAndSigned(passkey = owner) {
  const storage = configure();
  for (const slug of ['uno', 'dos']) await seedPage(storage, slug, { expiresAt: '2020-01-01T00:00:00Z' });
  const browser = await loggedIn();
  const { state, shares } = await (await browser.send('GET', '/admin/api/expired')).json();
  const { confirmation } = await (await browser.prove(passkey, 'delete-expired', undefined, state)).json();
  logged.length = 0;
  return {
    storage,
    browser,
    state,
    slugs: shares.map((s) => s.slug),
    remove: () => browser.send('DELETE', '/admin/api/expired', undefined, { 'x-admin-confirmation': confirmation }),
  };
}

test('an expired share that changes before or while the others are deleted stays', async () => {
  for (const change of [{ expiresAt: null }, { title: 'Otra' }]) {
    const { storage, slugs, remove } = await expiredAndSigned();
    const [first, second] = slugs;
    const { deleteShare } = storage;
    storage.deleteShare = async (slug) => {
      if (slug === first) await storage.saveMeta(second, { ...(await storage.getMeta(second)), ...change });
      return deleteShare.call(storage, slug);
    };
    assert.deepEqual(await (await remove()).json(), { deleted: 1, left: 1 });
    assert.ok(await storage.getMeta(second));
  }

  const { storage, browser, state, slugs, remove } = await expiredAndSigned();
  await storage.saveMeta(slugs[0], { ...(await storage.getMeta(slugs[0])), title: 'Otra' });
  assert.equal((await browser.send('POST', '/admin/api/passkey/options', { action: 'delete-expired', state })).status, 409);
  assert.equal((await remove()).status, 403);
  assert.equal((await storage.listAllShares()).length, 2);
});

test('a share that expires once the signature is checked is not deleted with the others', async () => {
  const { storage, remove } = await expiredAndSigned();
  const { listAllShares } = storage;
  storage.listAllShares = async (...args) => {
    storage.listAllShares = listAllShares;
    const listed = await listAllShares.apply(storage, args);
    await seedPage(storage, 'intrusa', { expiresAt: '2020-01-01T00:00:00Z' });
    return listed;
  };
  assert.deepEqual(await (await remove()).json(), { deleted: 2, left: 0 });
  assert.deepEqual((await storage.listAllShares()).map((m) => m.slug), ['intrusa']);
});

test('an expired share that cannot be deleted does not keep the others, and the log tells them apart', async (t) => {
  const { storage, slugs, remove } = await expiredAndSigned(phone);
  const [first, second] = slugs;
  const { deleteShare } = storage;
  storage.deleteShare = async (slug) => {
    if (slug === first) throw new Error('store down');
    return deleteShare.call(storage, slug);
  };
  const errors = t.mock.method(console, 'error', () => {});
  assert.deepEqual(await (await remove()).json(), { deleted: 1, left: 1 });
  assert.equal(errors.mock.callCount(), 1);
  assert.deepEqual((await storage.listAllShares()).map((m) => m.slug), [first]);
  assert.deepEqual(logged.map((line) => JSON.parse(line)), [
    { admin: `delete-share:${first}`, passkey: 'phone', status: 500 },
    { admin: `delete-share:${second}`, passkey: 'phone', status: 200 },
    { admin: 'delete-expired', passkey: 'phone', status: 200 },
  ]);
});

test('a file that is gone cannot be overwritten, which would leave bytes that block its name', async () => {
  const storage = configure();
  await seedFolder(storage);
  const browser = await loggedIn();
  const body = { slug: 'carpeta', files: [{ name: 'z.txt', contentType: 'text/plain', sizeBytes: 1, overwrite: true }] };
  assert.equal((await browser.send('POST', '/admin/api/uploads', body, await browser.confirm('overwrite-file:carpeta/z.txt'))).status, 404);
});

test('a confirmation ends with its challenge, however late it was signed', async (t) => {
  const storage = configure();
  await seedPage(storage);
  const browser = await loggedIn();
  const { state } = await browser.read('pagina');
  const { challenge } = await (await browser.send('POST', '/admin/api/passkey/options', { action: 'delete-share:pagina', state })).json();
  const start = Date.now();
  t.mock.timers.enable({ apis: ['Date'], now: start + 110 * 1000 });
  const { confirmation } = await (await browser.send('POST', '/admin/api/passkey/verify', signWith(owner, challenge))).json();
  t.mock.timers.setTime(start + 125 * 1000);
  const res = await browser.send('DELETE', '/admin/api/shares/pagina', undefined, { 'x-admin-confirmation': confirmation });
  assert.equal(res.status, 403);
});

test('only a signed confirmation confirms: neither the challenge nor the session will do', async () => {
  const storage = configure();
  await seedPage(storage);
  const browser = await loggedIn();
  const { state } = await browser.read('pagina');
  await browser.send('POST', '/admin/api/passkey/options', { action: 'delete-share:pagina', state });
  for (const token of [browser.cookies.get(CHALLENGE), browser.cookies.get(SESSION)]) {
    const res = await browser.send('DELETE', '/admin/api/shares/pagina', undefined, { 'x-admin-confirmation': token });
    assert.equal(res.status, 403);
  }
  assert.ok(await storage.getMeta('pagina'));
});

test('the last file of a folder is not deleted as if it were just a file', async () => {
  const storage = configure();
  await seedFolder(storage, 'carpeta', ['a.txt']);
  const browser = await loggedIn();
  const res = await browser.send('DELETE', '/admin/api/shares/carpeta/assets/a.txt', undefined, await browser.confirm('delete-file:carpeta/a.txt'));
  assert.equal(res.status, 409);
  assert.equal((await res.json()).code, 'last-file');
  assert.ok(await storage.getMeta('carpeta'));
});

test('files for a new share are refused when the share already exists', async () => {
  const storage = configure();
  await seedFolder(storage);
  const browser = await loggedIn();
  const body = { slug: 'carpeta', files: [{ name: 'z.txt', contentType: 'text/plain', sizeBytes: 1 }] };
  const refused = await browser.send('POST', '/admin/api/uploads', { ...body, newShare: true });
  assert.equal(refused.status, 409);
  assert.equal((await refused.json()).code, 'slug-taken');
  assert.equal((await browser.send('POST', '/admin/api/uploads', body)).status, 200, 'adding to it is another thing');
});

test('one share is read as it is now, and only if it exists', async () => {
  const storage = configure();
  await seedPage(storage, 'pagina', { password: 'una contraseña' });
  await seedFolder(storage);
  const browser = await loggedIn();
  const text = await (await browser.send('GET', '/admin/api/shares/pagina')).text();
  assert.doesNotMatch(text, /passwordHash|scrypt/);
  assert.ok(JSON.parse(text).pageVersion);
  assert.equal((await appendAssets(storage, 'carpeta', [])).status, 400);
  assert.equal((await (await browser.send('GET', '/admin/api/shares/carpeta')).json()).pageVersion, null);
  for (const slug of ['nada', '..%2Fx', 'admin']) assert.equal((await browser.send('GET', `/admin/api/shares/${slug}`)).status, 404, slug);
});

test('a share called admin from before the panel can still be deleted', async () => {
  const storage = configure();
  await seedPage(storage);
  const { rev, ...meta } = await storage.getMeta('pagina');
  await storage.saveMeta('admin', { ...meta, slug: 'admin' });
  const browser = await loggedIn();
  assert.equal((await browser.send('DELETE', '/admin/api/shares/admin', undefined, await browser.confirm('delete-share:admin'))).status, 200);
  assert.equal(await storage.getMeta('admin'), null);
});

test('every login and write is logged with its passkey and how it ended, and never with content', async () => {
  const storage = configure();
  await seedFolder(storage);
  const browser = await loggedIn();
  const page = { slug: 'nueva', title: 'Título privado', lang: 'es', kind: 'uploaded', html: '<p>secreto</p>', password: 'contraseña privada' };
  await browser.send('POST', '/admin/api/shares', page);
  await browser.send('POST', '/admin/api/shares', page);
  await browser.send('DELETE', '/admin/api/shares/nueva');
  await browser.send('DELETE', '/admin/api/shares/nueva', undefined, await browser.confirm('delete-share:nueva', phone));
  await browser.send('POST', '/admin/api/uploads', { slug: 'carpeta', files: [{ name: 'c.txt', contentType: 'text/plain', sizeBytes: 1 }] });
  await storage.putAsset('carpeta', 'c.txt', 'c', 'text/plain');
  await browser.send('POST', '/admin/api/shares/carpeta/assets', { assets: [{ name: 'c.txt', contentType: 'text/plain' }] });
  await browser.send('PUT', '/admin/api/shares/carpeta/assets/c.txt', {});
  await browser.prove(stranger);
  assert.deepEqual(logged.map((line) => Object.values(JSON.parse(line))), [
    ['login', 'laptop', 200],
    ['create-share:nueva', 'laptop', 201],
    ['create-share:nueva', 'laptop', 409],
    ['delete-share:nueva', 'laptop', 403], // no signature: what a stolen session would leave behind
    ['delete-share:nueva', 'phone', 200], // whoever signed it, not whoever logged in
    ['upload-files:carpeta', 'laptop', 200],
    ['add-files:carpeta', 'laptop', 200],
    ['sync-file:carpeta/c.txt', 'laptop', 200],
    ['passkey', 'laptop', 401],
  ]);
  assert.doesNotMatch(logged.join(), /privad|secreto/);
});

test('a write that breaks is logged as well', async () => {
  const storage = configure();
  const browser = await loggedIn();
  storage.saveMeta = async () => {
    throw new Error('the store is down');
  };
  await assert.rejects(browser.send('POST', '/admin/api/shares', { slug: 'nueva', title: 'T', lang: 'es', kind: 'uploaded', html: 'x' }));
  assert.deepEqual(JSON.parse(logged.at(-1)), { admin: 'create-share:nueva', passkey: 'laptop', status: 500 });
});

test('a cookie whose name only looks like ours is not ours', async () => {
  configure();
  const token = (await loggedIn()).cookies.get(SESSION);
  const status = async (cookie) => (await new Browser().send('GET', '/admin/api/shares', undefined, { cookie })).status;
  assert.equal(await status(`a=1; ${SESSION}=${token}`), 200);
  for (const name of [` ${SESSION}`, `${SESSION} `, `x${SESSION}`]) assert.equal(await status(`a=1; ${name}=${token}`), 401, JSON.stringify(name));
});

/* ------------------------------------------------------------------------------------------ */
/* The pages                                                                                    */
/* ------------------------------------------------------------------------------------------ */

test('the pages run only their own scripts, cannot be framed and are never cached', async () => {
  configure();
  const browser = await loggedIn();
  const nonces = new Set();
  for (const path of ['/admin', '/admin', '/admin/setup']) {
    const res = await browser.send('GET', path);
    const csp = res.headers.get('content-security-policy');
    const [, nonce] = csp.match(/script-src 'nonce-([^']+)'(?:;|$)/);
    nonces.add(nonce);
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.doesNotMatch(csp, /unsafe|script-src[^;]*'self'/);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cross-origin-opener-policy'), 'same-origin');
    assert.match(res.headers.get('x-robots-tag'), /noindex/);
    const [, scriptNonce] = (await res.text()).match(/<script type="module" src="\/admin\/[a-z]+\.js" nonce="([^"]+)"/);
    assert.equal(scriptNonce, nonce);
  }
  assert.equal(nonces.size, 3);
});

test('the pages may upload to where the store really sends them', async (t) => {
  configure();
  const requests = [];
  t.mock.method(globalThis, 'fetch', async (input, init) => {
    requests.push(new URL(input).pathname);
    const { pathname, operations, validUntil } = JSON.parse(init.body);
    const claims = { storeId: 'store123', ownerId: 'o', pathname, operations, validUntil, iat: Date.now() };
    const delegationToken = `${Buffer.from(JSON.stringify(claims)).toString('base64url')}.sig`;
    return Response.json({ delegationToken, clientSigningToken: 'signing-key' });
  });
  const files = [{ name: 'a.txt', contentType: 'text/plain', sizeBytes: 1 }];
  const { tokens } = await new VercelBlobStorage('vercel_blob_rw_store123_secret').createUploadTokens('carpeta', files);
  assert.equal(requests.length, 1);
  assert.ok(tokens[0].uploadUrl.startsWith(UPLOAD_ENDPOINT), tokens[0].uploadUrl);
  const csp = (await (await loggedIn()).send('GET', '/admin')).headers.get('content-security-policy');
  assert.ok(csp.match(/connect-src ([^;]+)/)[1].split(' ').includes(UPLOAD_ENDPOINT));
});

test('no answer under /admin may be cached, errors included', async () => {
  configure();
  const browser = await loggedIn();
  for (const [method, path, body] of [['GET', '/admin/nada'], ['GET', '/admin/api/shares'], ['POST', '/admin/api/shares', { slug: '!' }], ['GET', '/admin/%E0%A4%A']]) {
    assert.equal((await browser.send(method, path, body)).headers.get('cache-control'), 'no-store', path);
  }
});

test('nothing can be published on top of the panel', async () => {
  const storage = configure();
  const result = await createShare(storage, 'admin', { title: 'T', lang: 'es', kind: 'uploaded', html: 'x' });
  assert.equal(result.status, 400);
});
