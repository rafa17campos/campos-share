import test from 'node:test';
import assert from 'node:assert/strict';

process.env.SHARE_API_TOKEN = 'secret-test-token-xyz789';
process.env.SHARE_COOKIE_SECRET = 'cookie-secret-test-abc123';
process.env.SHARE_BASE_URL = 'https://share.example.invalid';
process.env.MCP_OAUTH_SECRET = 'test-oauth-signing-secret-with-enough-length-0123456789';
process.env.MCP_LOGIN_PASSPHRASE_HASH = 'scrypt$N=32768$r=8$p=1$aa$bb';

import { SignJWT } from 'jose';
import { MemoryStorage, setStorageForTesting } from '../lib/storage.ts';
import { renderMarkdown, safeHref } from '../lib/text.ts';
import { GET as handleViewShare } from '../app/[slug]/route.ts';
import { DELETE as handleDeleteAsset } from '../app/api/shares/[slug]/assets/[...name]/route.ts';
import { GET as handleStreamAsset } from '../app/[slug]/[...filename]/route.ts';
import { POST as handleUnlockShare } from '../app/[slug]/unlock/route.ts';
import { unlockLimiter } from '../lib/mcp/ratelimit.ts';
import {
  signAccessToken,
  signCode,
  signRefreshToken,
  verifyAccessToken,
  verifyCode,
  verifyRefreshToken,
} from '../lib/oauth/tokens.ts';
import {
  appendAssets,
  createShare,
  isValidAssetName,
  issueUploadUrls,
  listShares,
  replaceAssetContent,
  replaceShare,
  syncAssetFromStorage,
  toShareDetail,
} from '../lib/shares.ts';
import { isValidContentType, servingOf } from '../lib/contentType.ts';

const BASE = 'https://share.example.invalid';

test('markdown links and images cannot carry a script scheme', () => {
  for (const bad of [
    'javascript:alert(1)',
    'JAVASCRIPT:alert(1)',
    ' javascript:alert(1)',
    'java\tscript:alert(1)',
    'java\nscript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    // Character references the browser decodes inside the attribute.
    'java&#x73;cript:alert(1)',
    'java&#X73;cript:alert(1)',
    '&#106;avascript:alert(1)',
    '&#106avascript:alert(1)',
    'javascript&colon;alert(1)',
    'java&Tab;script:alert(1)',
    '&#0000106;avascript:alert(1)',
  ]) {
    assert.equal(safeHref(bad), '#', JSON.stringify(bad));
  }
  for (const good of ['https://example.com/a?b#c', 'http://x.y', 'mailto:a@b.c', 'tel:+34600000000', '/otra', 'otra/pagina', '#ancla', '?q=1', 'foto.png']) {
    assert.equal(safeHref(good), good);
  }
  for (const md of ['[a](java&#x73;cript:alert(1))', '[a](&#106;avascript:alert(1))', '[a](javascript&colon;alert(1))', '<javascript:alert(1)>', '[a](<javascript:alert(1)>)']) {
    const out = renderMarkdown(md);
    assert.match(out, /href="#"/, `${md} -> ${out}`);
  }
  assert.match(renderMarkdown('[q](https://ok.example/?a=1&b=2)'), /href="https:\/\/ok\.example\/\?a=1&amp;b=2"|href="https:\/\/ok\.example\/\?a=1&b=2"/, 'a query string keeps its &');
  const html = renderMarkdown(
    '[a](javascript:alert(1)) ![b](javascript:alert(2)) [c][ref] <https://ok.example> [d](https://ok.example)\n\n[ref]: data:text/html,x'
  );
  assert.doesNotMatch(html, /javascript:|data:text/i, html);
  assert.match(html, /href="https:\/\/ok\.example"/);
  assert.match(html, /href="#"/);
});

test('a name with an ampersand can be linked, and no other reference gets through', () => {
  const srcOf = (md) => renderMarkdown(md, '/n/').match(/src="([^"]*)"/)[1];
  for (const md of ['![a](a&b.png)', '![a](a&amp;b.png)', '![a](a&#38;b.png)']) assert.match(srcOf(md), /^\/n\/a&(amp|#38);b\.png$/, md);
  assert.equal(srcOf('![a](a&copy.png)'), '/n/a&amp;copy.png', 'not a reference once written out');
  assert.equal(srcOf('![a](<Tom & Jerry.png>)'), '/n/Tom%20&amp;%20Jerry.png');
  for (const bad of ['javascript&colon;alert(1)', 'java&Tab;script:alert(1)', 'a&copy;b.png', 'javascript&amp;colon;alert(1)', 'java&amp;#x73;cript:alert(1)', '&amp;#106;avascript:alert(1)']) {
    assert.equal(safeHref(bad), '#', bad);
  }
});

test('relative links and images of a note start from its own folder in the share', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  const note = [
    '![a](foto.png) [b](./sub/otra.md) [c](../raiz.pdf) ![d](con%20espacio.png)',
    '[e](/otra) [f](#ancla) [g](?q=1) [h](https://ok.example/x) [i](mailto:a@b.c) [j](//ok.example/y)',
    '[k](&#x2f;&#x2f;ok.example/z) [l](http&#58;//ok.example) [m](java&#x73;cript:alert(1))',
  ].join('\n\n');
  await seed(storage, 'notas', [['viaje/día uno/nota.md', note, 'text/markdown'], ['nota.md', '![a](foto.png)', 'text/markdown']]);
  const html = await (await handleViewShare(new Request(`${BASE}/notas`), { params: Promise.resolve({ slug: 'notas' }) })).text();
  const folder = `${BASE}/notas/viaje/d%C3%ADa%20uno/`;
  for (const src of [`${folder}foto.png`, `${folder}con%20espacio.png`, `${BASE}/notas/foto.png`]) assert.ok(html.includes(`src="${src}"`), src);
  const kept = ['/otra', '#ancla', '?q=1', 'https://ok.example/x', 'mailto:a@b.c', '//ok.example/y', '&#x2f;&#x2f;ok.example/z', 'http&#58;//ok.example', '#'];
  for (const href of [`${folder}./sub/otra.md`, `${folder}../raiz.pdf`, ...kept]) assert.ok(html.includes(`href="${href}"`), href);
});

async function seed(storage, slug, assets) {
  const recorded = [];
  for (const [name, body, type] of assets) {
    await storage.putAsset(slug, name, Buffer.from(body), type);
    recorded.push({ name, originalName: name, contentType: type, sizeBytes: Buffer.byteLength(body) });
  }
  await storage.saveMeta(slug, { slug, title: 'T', lang: 'es', createdAt: new Date().toISOString(), kind: 'generated', assets: recorded });
}

test('a folder page allows no script; script-capable files are sandboxed, others are not', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  await seed(storage, 'mixta', [
    ['nota.md', '[x](javascript:alert(1))', 'text/markdown'],
    ['pagina.html', '<script>fetch("/otra")</script>', 'text/html; charset=utf-8'],
    ['dibujo.svg', '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', 'image/svg+xml'],
    ['datos.xml', '<a/>', 'application/xml'],
    ['foto.png', 'png', 'image/png'],
    ['doc.pdf', '%PDF', 'application/pdf'],
  ]);

  const page = await handleViewShare(new Request(`${BASE}/mixta`), { params: Promise.resolve({ slug: 'mixta' }) });
  assert.match(page.headers.get('content-security-policy'), /script-src 'none'/);
  assert.doesNotMatch(await page.text(), /javascript:/);

  const csp = async (name) =>
    (await handleStreamAsset(new Request(`${BASE}/mixta/${name}`), { params: Promise.resolve({ slug: 'mixta', filename: [name] }) })).headers.get(
      'content-security-policy'
    );
  assert.equal(await csp('pagina.html'), 'sandbox allow-scripts allow-forms allow-modals');
  assert.equal(await csp('dibujo.svg'), 'sandbox allow-scripts allow-forms allow-modals');
  assert.equal(await csp('datos.xml'), 'sandbox allow-scripts allow-forms allow-modals');
  assert.equal(await csp('foto.png'), null);
  assert.equal(await csp('doc.pdf'), null, 'a sandbox would stop the browser PDF viewer');
});

test('the password prompt allows no script', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  await createShare(storage, 'cerrada', { title: 'C', lang: 'es', kind: 'uploaded', html: '<p>x</p>', password: 'clave-larga-1' });
  const res = await handleViewShare(new Request(`${BASE}/cerrada`), { params: Promise.resolve({ slug: 'cerrada' }) });
  assert.match(res.headers.get('content-security-policy'), /script-src 'none'/);
  assert.match(res.headers.get('content-security-policy'), /form-action 'self'/);
});

test('password guesses are limited per address and share, existing or not', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  unlockLimiter.reset();
  await createShare(storage, 'cofre', { title: 'C', lang: 'es', kind: 'uploaded', html: '<p>x</p>', password: 'clave-correcta-9' });
  const attempt = (slug, password, ip = '203.0.113.5') =>
    handleUnlockShare(
      new Request(`${BASE}/${slug}/unlock`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-forwarded-for': ip },
        body: new URLSearchParams({ password }).toString(),
      }),
      { params: Promise.resolve({ slug }) }
    );

  for (let i = 0; i < 10; i++) assert.equal((await attempt('cofre', `mala-${i}`)).status, 303);
  const limited = await attempt('cofre', 'clave-correcta-9');
  assert.equal(limited.status, 429, 'even the right password waits once over the limit');
  assert.ok(Number(limited.headers.get('retry-after')) > 0);
  assert.equal(limited.headers.get('set-cookie'), null);

  const other = await attempt('cofre', 'clave-correcta-9', '203.0.113.6');
  assert.equal(other.status, 303);
  assert.ok(other.headers.get('set-cookie'), 'another address is unaffected');

  for (let i = 0; i < 10; i++) await attempt('no-existe', 'x');
  assert.equal((await attempt('no-existe', 'x')).status, 429, 'a slug that does not exist answers the same');

  // With no address to key on, one shared bucket would let anyone lock the share for everyone.
  unlockLimiter.reset();
  const anonymous = () =>
    handleUnlockShare(
      new Request(`${BASE}/cofre/unlock`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ password: 'mala' }).toString(),
      }),
      { params: Promise.resolve({ slug: 'cofre' }) }
    );
  for (let i = 0; i < 12; i++) assert.equal((await anonymous()).status, 303);
  unlockLimiter.reset();
});

test('changing the login passphrase ends every OAuth grant made with the old one', async () => {
  const input = { client_id: 'dcr.test', sub: 'owner', scope: ['files:read'] };
  const access = await signAccessToken(input);
  const refresh = await signRefreshToken(input);
  const code = await signCode({
    client_id: 'dcr.test',
    client_name: 'Test',
    redirect_uri: 'https://client.example/cb',
    scope: ['files:read'],
    code_challenge: 'x'.repeat(43),
    resource: `${BASE}/mcp`,
    sub: 'owner',
  });
  assert.ok(await verifyAccessToken(access));
  assert.ok(await verifyRefreshToken(refresh));
  assert.ok(await verifyCode(code));

  const original = process.env.MCP_LOGIN_PASSPHRASE_HASH;
  process.env.MCP_LOGIN_PASSPHRASE_HASH = 'scrypt$N=32768$r=8$p=1$cc$dd';
  try {
    assert.equal(await verifyAccessToken(access), null);
    assert.equal(await verifyRefreshToken(refresh), null);
    assert.equal(await verifyCode(code), null, 'a code minted a moment before the change cannot be exchanged');
    assert.ok(await verifyAccessToken(await signAccessToken(input)), 'grants made after the change work');
  } finally {
    process.env.MCP_LOGIN_PASSPHRASE_HASH = original;
  }

  // A token signed before grants carried the fingerprint is refused too.
  const now = Math.floor(Date.now() / 1000);
  const legacy = await new SignJWT({ client_id: 'dcr.test', sub: 'owner', scope: 'files:read', kind: 'access' })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuer(BASE)
    .setAudience(`${BASE}/mcp`)
    .setIssuedAt(now)
    .setExpirationTime(now + 600)
    .sign(new TextEncoder().encode(process.env.MCP_OAUTH_SECRET));
  assert.equal(await verifyAccessToken(legacy), null);
});

test('listing by prefix reads only the records under it', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  for (const slug of ['viaje-a', 'viaje-b', 'otro']) {
    await storage.saveMeta(slug, { slug, title: slug, lang: 'es', createdAt: new Date().toISOString(), kind: 'generated', assets: [] });
  }
  assert.deepEqual((await listShares(storage, 'viaje')).map((m) => m.slug).sort(), ['viaje-a', 'viaje-b']);
  assert.equal((await listShares(storage)).length, 3);
});

test('the sandbox for untrusted content allows forms and modals, never its own origin back', async () => {
  const { UNTRUSTED_CONTENT_POLICY } = await import('../lib/sandbox.ts');
  const flags = UNTRUSTED_CONTENT_POLICY.split(/\s+/);
  assert.equal(flags[0], 'sandbox');
  assert.deepEqual(flags.slice(1).sort(), ['allow-forms', 'allow-modals', 'allow-scripts']);
  for (const never of ['allow-same-origin', 'allow-top-navigation', 'allow-popups-to-escape-sandbox']) {
    assert.ok(!flags.includes(never), never);
  }
});

/* ------------------------------------------------------------------------------------------ */
/* Files that pretend to be something else, and two callers creating the same share             */
/* ------------------------------------------------------------------------------------------ */

const SANDBOX = 'sandbox allow-scripts allow-forms allow-modals';
const LISTS = ['image/png, text/html', 'image/png,text/html', 'image/png;x=1, text/html', 'image/png;x="a, text/html;"', 'text/html,'];

test('a content type that is not a single type is refused by every way of adding or changing a file', async () => {
  for (const contentType of [...LISTS, 'png', 'image/', '/png', 'image/png\r\nx: y', `image/${'a'.repeat(300)}`]) {
    const storage = new MemoryStorage();
    await storage.putAsset('carpeta', 'a.png', 'x', 'image/png');
    await storage.putAsset('carpeta', 'b.png', 'x', contentType);
    const file = { name: 'b.png', contentType, sizeBytes: 1 };
    const folder = { title: 'C', lang: 'es', kind: 'generated' };
    assert.equal((await createShare(storage, 'carpeta', { ...folder, assets: [file] })).status, 400, contentType);
    assert.ok((await createShare(storage, 'carpeta', { ...folder, assets: [{ name: 'a.png', contentType: 'image/png' }] })).created);
    assert.equal((await issueUploadUrls(storage, 'carpeta', [file])).status, 400, contentType);
    assert.equal((await appendAssets(storage, 'carpeta', [file])).status, 400, contentType);
    assert.equal((await replaceShare(storage, 'carpeta', { ...folder, assets: [file] })).status, 400, contentType);
    assert.equal((await replaceAssetContent(storage, 'carpeta', 'a.png', 'y', contentType)).status, 400, contentType);
    assert.equal((await syncAssetFromStorage(storage, 'carpeta', 'a.png', { contentType })).status, 400, contentType);
    assert.equal((await storage.getMeta('carpeta')).assets[0].contentType, 'image/png');
  }
  for (const good of ['text/plain; charset=utf-8', 'text/plain;charset="utf-8"', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'image/svg+xml']) {
    assert.ok(isValidContentType(good), good);
  }
});

test('a record that already holds such a type is served as a sandboxed download', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  await seed(storage, 'vieja', LISTS.map((type, i) => [`${i}.png`, '<script>1</script>', type]));
  for (const i of LISTS.keys()) {
    const res = await handleStreamAsset(new Request(`${BASE}/vieja/${i}.png`), { params: Promise.resolve({ slug: 'vieja', filename: [`${i}.png`] }) });
    assert.equal(res.headers.get('content-type'), 'application/octet-stream');
    assert.equal(res.headers.get('content-security-policy'), SANDBOX);
  }
});

test('only types known to be harmless are served outside the sandbox', () => {
  for (const type of ['image/png', 'IMAGE/JPEG', 'application/pdf', 'audio/mpeg', 'video/mp4; codecs=avc1']) {
    assert.equal(servingOf(type).sandboxed, false, type);
  }
  for (const type of ['text/html', 'image/svg+xml', 'application/xslt+xml', 'video/x+xml', 'text/plain', 'application/unheard-of', 'multipart/x-mixed-replace']) {
    assert.equal(servingOf(type).sandboxed, true, type);
  }
});

test('a file name cannot climb out of its share or be cut short once it is in a URL', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  for (const name of ['%2E%2E/otra/%5F%5Fmeta.json', '../otra/a.txt', 'a%2Fb.txt', 'a?b.txt', 'a#b.txt', './a.txt', 'a//b.txt', 'a\\b.txt', 'a\nb.txt', '\ud800.txt', 'a.txt ']) {
    await storage.putAsset('carpeta', name, 'x', 'text/plain');
    const asset = { name, contentType: 'text/plain' };
    assert.equal((await createShare(storage, 'carpeta', { title: 'C', lang: 'es', kind: 'generated', assets: [asset] })).status, 400, name);
    await seed(storage, 'vieja', [[name, 'x', 'text/plain']]);
    const res = await handleStreamAsset(new Request(`${BASE}/vieja/x`), { params: Promise.resolve({ slug: 'vieja', filename: [name] }) });
    assert.equal(res.status, 404, name);
    // Recorded before the rule, it can still be removed.
    const gone = await handleDeleteAsset(new Request(`${BASE}/x`, { method: 'DELETE', headers: { authorization: `Bearer ${process.env.SHARE_API_TOKEN}` } }), {
      params: Promise.resolve({ slug: 'vieja', name: name.split('/') }),
    });
    assert.equal(gone.status, 200, name);
    assert.equal(await storage.getMeta('vieja'), null);
  }
  for (const name of ['Informe final (v2).pdf', 'año.txt', 'fotos/1.png', ' informe.pdf']) assert.ok(isValidAssetName(name), name);
});

test('malformed or repeated files are a rejection, not a crash', async () => {
  const storage = new MemoryStorage();
  await storage.putAsset('carpeta', 'a.txt', 'x', 'text/plain');
  const file = { name: 'a.txt', contentType: 'text/plain' };
  const folder = { title: 'C', lang: 'es', kind: 'generated' };
  for (const assets of [[null], ['a.txt'], [{ ...file, originalName: { x: 1 } }], [file, file]]) {
    assert.equal((await createShare(storage, 'carpeta', { ...folder, assets })).status, 400, JSON.stringify(assets));
  }
});

test('of two callers creating the same share, one gets a conflict and changes nothing', async () => {
  // The slow one has checked that the slug is free and is still looking at its files.
  class Slow extends MemoryStorage {
    async headAsset(slug, name) {
      if (name === 'x.txt') await new Promise((resolve) => setTimeout(resolve, 20));
      return super.headAsset(slug, name);
    }
  }
  const storage = new Slow();
  await storage.putAsset('informe', 'x.txt', 'x', 'text/plain');
  const slow = createShare(storage, 'informe', { title: 'Lenta', lang: 'es', kind: 'generated', assets: [{ name: 'x.txt', contentType: 'text/plain' }] });
  assert.ok((await createShare(storage, 'informe', { title: 'Rápida', lang: 'es', kind: 'uploaded', html: '<p>uno</p>' })).created);
  assert.equal((await slow).status, 409);
  assert.equal((await storage.getMeta('informe')).title, 'Rápida');

  const pages = await Promise.all(
    ['uno', 'dos', 'tres'].map((title) => createShare(storage, 'pagina', { title, lang: 'es', kind: 'uploaded', html: title }))
  );
  const winner = pages.filter((p) => p.created);
  assert.equal(winner.length, 1);
  const html = await new Response((await storage.getAsset('pagina', '__page.html')).stream).text();
  assert.equal(html, winner[0].meta.title, 'the page is the one of the record');
});

test('a page that cannot be stored leaves no share behind', async () => {
  class Broken extends MemoryStorage {
    async putAsset() {
      throw new Error('store down');
    }
  }
  const storage = new Broken();
  await assert.rejects(createShare(storage, 'pagina', { title: 'T', lang: 'es', kind: 'uploaded', html: 'x' }), /store down/);
  assert.equal(await storage.getMeta('pagina'), null);
});

test('a page being stored never lands on one that is newer', async () => {
  // While the first publication is between its record and its page, `meanwhile` runs.
  class Interrupted extends MemoryStorage {
    async putAsset(...args) {
      const { meanwhile } = this;
      this.meanwhile = undefined;
      await meanwhile?.();
      if (this.broken) throw new Error('store down');
      return super.putAsset(...args);
    }
  }
  const page = (title) => ({ title, lang: 'es', kind: 'uploaded', html: title });
  const htmlOf = async (storage) => new Response((await storage.getAsset('pagina', '__page.html')).stream).text();

  for (const broken of [false, true]) {
    const storage = new Interrupted();
    storage.meanwhile = async () => {
      await storage.deleteShare('pagina');
      assert.ok((await createShare(storage, 'pagina', { ...page('segunda'), password: 'una contraseña' })).created);
      storage.broken = broken;
    };
    const first = createShare(storage, 'pagina', page('primera'));
    if (broken) await assert.rejects(first, /store down/);
    else await first;
    assert.equal((await storage.getMeta('pagina')).title, 'segunda', `broken: ${broken}`);
    assert.equal(await htmlOf(storage), 'segunda', `broken: ${broken}`);
  }

  // A page without a record is nobody's: it does not block the name.
  const storage = new MemoryStorage();
  await storage.putAsset('pagina', '__page.html', 'resto', 'text/html');
  assert.ok((await createShare(storage, 'pagina', page('nueva'))).created);
  assert.equal(await htmlOf(storage), 'nueva');
});

test('a content type that could not be sent as a header is refused', () => {
  for (const type of ['image/png;\n a=b', 'image/png;\u2028a=b', 'image/png; a="中"', 'image/png; a="\x7f"']) assert.equal(isValidContentType(type), false, JSON.stringify(type));
  for (const type of ['text/plain;', 'text/plain ; charset=utf-8', 'multipart/mixed; boundary="a b"']) {
    assert.ok(isValidContentType(type), type);
    new Response('', { headers: { 'content-type': servingOf(type).contentType } });
  }
});

test('a publication never ends up serving the page of an older one, nor none', async () => {
  const page = (title) => ({ title, lang: 'es', kind: 'uploaded', html: `<p>${title}</p>` });
  const stateOf = async (storage) => {
    const asset = await storage.getAsset('pagina', '__page.html');
    return [(await storage.getMeta('pagina'))?.title, asset && (await new Response(asset.stream).text())];
  };
  // Runs `before` once, right before the page called `title` is written.
  const around = (title, before) => {
    const storage = new MemoryStorage();
    const { putAsset } = storage;
    storage.putAsset = async (...args) => {
      if (before && args[2] === `<p>${title}</p>`) {
        const run = before;
        before = undefined;
        await run(storage, putAsset.bind(storage));
      }
      return putAsset.apply(storage, args);
    };
    return storage;
  };

  // The page of a share deleted meanwhile arrives late, after the second one claimed the name.
  let storage = around('segunda', (_, put) => put('pagina', '__page.html', '<p>privada</p>', 'text/html'));
  assert.equal((await createShare(storage, 'pagina', page('segunda'))).status, 409);
  assert.equal(await storage.getMeta('pagina'), null, 'the older page is not left published');

  // A replacement writes its page first, and its record at the very moment the claim is taken back.
  storage = around('primera', async (s, put) => {
    await put('pagina', '__page.html', '<p>reemplazo</p>', 'text/html');
    const { readMeta } = s;
    let reads = 0;
    s.readMeta = async (slug) => {
      const read = await readMeta.call(s, slug);
      // The first read finds the claim standing, the second is the take-back's own.
      if ((reads += 1) === 2) await s.saveMeta(slug, { ...read.meta, title: 'reemplazo' }, { ifMatch: read.etag });
      return read;
    };
  });
  assert.equal((await createShare(storage, 'pagina', page('primera'))).status, 409);
  assert.deepEqual(await stateOf(storage), ['reemplazo', '<p>reemplazo</p>']);

  // Somebody replaces the share before its first page is written: their page stays.
  storage = around('primera', (s, put) => {
    s.putAsset = put;
    return replaceShare(s, 'pagina', page('reemplazo'));
  });
  assert.ok((await createShare(storage, 'pagina', page('primera'))).created);
  assert.deepEqual(await stateOf(storage), ['reemplazo', '<p>reemplazo</p>']);

  // A deletion still going on takes away the leftover page this one was going to write over.
  storage = around('nueva', (s) => s.deleteBlobs(['pagina/__page.html']));
  await storage.putAsset('pagina', '__page.html', 'resto', 'text/html');
  assert.ok((await createShare(storage, 'pagina', page('nueva'))).created);
  assert.deepEqual(await stateOf(storage), ['nueva', '<p>nueva</p>']);
});

test('a record with a name that has no URL breaks neither the listing nor its page', async () => {
  const storage = new MemoryStorage();
  await seed(storage, 'rota', [['\ud800.txt', 'x', 'text/plain']]);
  assert.equal(toShareDetail(await storage.getMeta('rota')).assets.length, 1);
  setStorageForTesting(storage);
  const page = await handleViewShare(new Request(`${BASE}/rota`), { params: Promise.resolve({ slug: 'rota' }) });
  assert.equal(page.status, 200);
});
