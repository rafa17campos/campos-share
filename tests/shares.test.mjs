import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

process.env.SHARE_API_TOKEN = 'secret-test-token-xyz789';
process.env.SHARE_COOKIE_SECRET = 'cookie-secret-test-abc123';
process.env.SHARE_BASE_URL = 'https://share.example.invalid';

import { AssetConflictError, MemoryStorage, MetaConflictError, setStorageForTesting } from '../lib/storage.ts';
import { createUnlockCookieValue, hashPassword, unlockBinding, verifyPassword } from '../lib/auth.ts';
import { appendAssets, contentVersion, createShare, issueUploadUrls, removeAsset, replaceAssetContent, replaceShare, sweepOrphans, syncAssetFromStorage } from '../lib/shares.ts';
import { POST as handleAddAssets } from '../app/api/shares/[slug]/assets/route.ts';
import { GET as handleViewShare } from '../app/[slug]/route.ts';
import { GET as handleStreamAsset } from '../app/[slug]/[...filename]/route.ts';
import { POST as handleUnlockShare } from '../app/[slug]/unlock/route.ts';
import { GET as handleGetOrphans, DELETE as handleDeleteOrphans } from '../app/api/shares/orphans/route.ts';
import { PUT as handleSyncAsset, DELETE as handleRemoveAsset } from '../app/api/shares/[slug]/assets/[...name]/route.ts';

const TOKEN = process.env.SHARE_API_TOKEN;

async function seed(storage, slug, files) {
  const assets = [];
  for (const [name, content, contentType] of files) {
    const written = await storage.putAsset(slug, name, Buffer.from(content), contentType);
    assets.push({ name, originalName: name, contentType, sizeBytes: Buffer.byteLength(content), etag: written.etag });
  }
  await storage.saveMeta(slug, {
    slug,
    title: `Folder ${slug}`,
    description: 'desc',
    lang: 'es',
    createdAt: '2026-09-15T10:00:00.000Z',
    kind: 'generated',
    assets,
  });
}

function apiRequest(path, method, body, token = TOKEN) {
  const headers = new Headers();
  if (token) headers.set('authorization', `Bearer ${token}`);
  if (body !== undefined) headers.set('content-type', 'application/json');
  return new Request(`https://share.example.invalid${path}`, {
    method,
    headers,
    body: body === undefined ? null : JSON.stringify(body),
  });
}

/** Reads the body once and asserts the status with it, so a failure shows what came back. */
async function okJson(res) {
  const body = await res.json();
  assert.equal(res.status, 200, JSON.stringify(body));
  return body;
}

const params = (slug, name) => ({ params: Promise.resolve(name === undefined ? { slug } : { slug, name: name.split('/') }) });

/* ------------------------------------------------------------------------------------------ */
/* Conditional writes                                                                          */
/* ------------------------------------------------------------------------------------------ */

test('saveMeta with ifMatch refuses a record that changed since it was read', async () => {
  const storage = new MemoryStorage();
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
  const first = await storage.readMeta('docs');
  await storage.saveMeta('docs', { ...first.meta, title: 'changed elsewhere' });
  await assert.rejects(
    () => storage.saveMeta('docs', { ...first.meta, title: 'stale' }, { ifMatch: first.etag }),
    (err) => err instanceof MetaConflictError
  );
  const fresh = await storage.readMeta('docs');
  await storage.saveMeta('docs', { ...fresh.meta, title: 'current' }, { ifMatch: fresh.etag });
  assert.equal((await storage.getMeta('docs')).title, 'current');
});

test('two files added concurrently both end up in the record', async () => {
  const storage = new MemoryStorage();
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
  await storage.putAsset('docs', 'b.txt', Buffer.from('bb'), 'text/plain');
  await storage.putAsset('docs', 'c.txt', Buffer.from('ccc'), 'text/plain');

  // Interleave: the first mutation reads the record, then a second write lands before it saves.
  let intruded = false;
  const original = storage.headAsset.bind(storage);
  storage.headAsset = async (slug, name) => {
    if (!intruded && name === 'b.txt') {
      intruded = true;
      const other = await appendAssets(storage, 'docs', [{ name: 'c.txt', contentType: 'text/plain' }]);
      assert.equal('error' in other, false, JSON.stringify(other));
    }
    return original(slug, name);
  };

  const result = await appendAssets(storage, 'docs', [{ name: 'b.txt', contentType: 'text/plain' }]);
  assert.equal('error' in result, false, JSON.stringify(result));
  assert.deepEqual(
    (await storage.getMeta('docs')).assets.map((a) => a.name).sort(),
    ['a.txt', 'b.txt', 'c.txt']
  );
  assert.equal(intruded, true);
});

test('removing a file while another caller adds one keeps the added file', async () => {
  const storage = new MemoryStorage();
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain'], ['b.txt', 'b', 'text/plain']]);
  await storage.putAsset('docs', 'c.txt', Buffer.from('c'), 'text/plain');

  let intruded = false;
  const original = storage.readMeta.bind(storage);
  storage.readMeta = async (slug) => {
    const read = await original(slug);
    if (!intruded) {
      intruded = true;
      await appendAssets(storage, 'docs', [{ name: 'c.txt', contentType: 'text/plain' }]);
    }
    return read;
  };

  const result = await removeAsset(storage, 'docs', 'a.txt');
  assert.equal('error' in result, false, JSON.stringify(result));
  assert.equal(result.shareDeleted, false);
  assert.deepEqual(result.meta.assets.map((a) => a.name).sort(), ['b.txt', 'c.txt']);
  assert.equal(await storage.headAsset('docs', 'a.txt'), null, 'the removed blob is pruned');
  assert.ok(await storage.headAsset('docs', 'c.txt'), 'the concurrently added blob survives');
});

test('replaceShare writes the record before it prunes, so a lost race deletes nothing', async () => {
  const storage = new MemoryStorage();
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain'], ['b.txt', 'b', 'text/plain']]);
  const result = await replaceShare(storage, 'docs', {
    title: 'Folder docs',
    lang: 'es',
    kind: 'generated',
    assets: [{ name: 'b.txt', contentType: 'text/plain' }],
  });
  assert.equal('error' in result, false, JSON.stringify(result));
  assert.equal(await storage.headAsset('docs', 'a.txt'), null);
  assert.deepEqual((await storage.getMeta('docs')).assets.map((a) => a.name), ['b.txt']);
});

test('replaceAssetContent and syncAssetFromStorage refresh one file and leave the rest alone', async () => {
  const storage = new MemoryStorage();
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain'], ['b.txt', 'b', 'text/plain']]);
  const before = (await storage.getMeta('docs')).assets;

  const replaced = await replaceAssetContent(storage, 'docs', 'a.txt', Buffer.from('AAAA'), 'text/markdown');
  assert.equal('error' in replaced, false);
  const a = replaced.meta.assets.find((x) => x.name === 'a.txt');
  assert.equal(a.sizeBytes, 4);
  assert.equal(a.contentType, 'text/markdown');
  assert.notEqual(a.etag, before[0].etag);
  assert.ok(a.updatedAt);
  assert.deepEqual(replaced.meta.assets.find((x) => x.name === 'b.txt'), before[1]);

  await storage.putAsset('docs', 'b.txt', Buffer.from('bbbbbb'), 'text/plain');
  const synced = await syncAssetFromStorage(storage, 'docs', 'b.txt', { originalName: 'B (final).txt' });
  assert.equal(synced.changed, true);
  const b = synced.meta.assets.find((x) => x.name === 'b.txt');
  assert.equal(b.sizeBytes, 6);
  assert.equal(b.originalName, 'B (final).txt');
  assert.ok(b.updatedAt);

  const again = await syncAssetFromStorage(storage, 'docs', 'b.txt');
  assert.equal(again.changed, false);

  const missing = await syncAssetFromStorage(storage, 'docs', 'zzz.txt');
  assert.equal(missing.status, 404);
  const page = await replaceAssetContent(storage, 'nope', 'a.txt', Buffer.from('x'), 'text/plain');
  assert.equal(page.status, 404);
});

/* ------------------------------------------------------------------------------------------ */
/* Per-file API                                                                                */
/* ------------------------------------------------------------------------------------------ */

test('POST /api/shares/{slug}/assets appends uploaded files and answers the full record', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
  await storage.putAsset('docs', 'b.pdf', Buffer.from('%PDF'), 'application/pdf');

  const unauth = await handleAddAssets(apiRequest('/api/shares/docs/assets', 'POST', { assets: [] }, null), params('docs'));
  assert.equal(unauth.status, 401);

  const ok = await handleAddAssets(
    apiRequest('/api/shares/docs/assets', 'POST', { assets: [{ name: 'b.pdf', originalName: 'Informe.pdf', contentType: 'application/pdf' }] }),
    params('docs')
  );
  const body = await okJson(ok);
  assert.equal(body.slug, 'docs');
  assert.equal(body.title, 'Folder docs');
  assert.equal(body.lang, 'es');
  assert.equal(body.assetCount, 2);
  assert.deepEqual(body.assets.map((x) => x.name), ['a.txt', 'b.pdf']);
  const added = body.assets[1];
  assert.equal(added.originalName, 'Informe.pdf');
  assert.equal(added.sizeBytes, 4);
  assert.ok(added.etag);
  assert.equal(added.url, 'https://share.example.invalid/docs/b.pdf');
  assert.equal(body.passwordHash, undefined);

  const dup = await handleAddAssets(
    apiRequest('/api/shares/docs/assets', 'POST', { assets: [{ name: 'a.txt', contentType: 'text/plain' }] }),
    params('docs')
  );
  assert.equal(dup.status, 409);

  const notUploaded = await handleAddAssets(
    apiRequest('/api/shares/docs/assets', 'POST', { assets: [{ name: 'ghost.txt', contentType: 'text/plain' }] }),
    params('docs')
  );
  assert.equal(notUploaded.status, 400);
  assert.match((await notUploaded.json()).error, /does not exist in storage/);

  const reserved = await handleAddAssets(
    apiRequest('/api/shares/docs/assets', 'POST', { assets: [{ name: '__meta.json', contentType: 'text/plain' }] }),
    params('docs')
  );
  assert.equal(reserved.status, 400);

  const unknown = await handleAddAssets(
    apiRequest('/api/shares/nope/assets', 'POST', { assets: [{ name: 'a.txt', contentType: 'text/plain' }] }),
    params('nope')
  );
  assert.equal(unknown.status, 404);

  const badBody = await handleAddAssets(apiRequest('/api/shares/docs/assets', 'POST', { assets: 'x' }), params('docs'));
  assert.equal(badBody.status, 400);

  await storage.putAsset('landing', '__page.html', '<h1>x</h1>', 'text/html');
  await storage.saveMeta('landing', { slug: 'landing', title: 'L', lang: 'en', createdAt: '2026-09-15T10:00:00.000Z', kind: 'uploaded', assets: [] });
  await storage.putAsset('landing', 'x.txt', Buffer.from('x'), 'text/plain');
  const page = await handleAddAssets(
    apiRequest('/api/shares/landing/assets', 'POST', { assets: [{ name: 'x.txt', contentType: 'text/plain' }] }),
    params('landing')
  );
  assert.equal(page.status, 409);
});

test('a declared sha256 is validated, stored, echoed and dropped when the bytes change without one', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
  await storage.putAsset('docs', 'b.txt', Buffer.from('bb'), 'text/plain');
  const digest = crypto.createHash('sha256').update('bb').digest('hex');

  const bad = await handleAddAssets(
    apiRequest('/api/shares/docs/assets', 'POST', { assets: [{ name: 'b.txt', contentType: 'text/plain', sha256: 'nope' }] }),
    params('docs')
  );
  assert.equal(bad.status, 400);

  const added = await okJson(
    await handleAddAssets(
      apiRequest('/api/shares/docs/assets', 'POST', { assets: [{ name: 'b.txt', contentType: 'text/plain', sha256: digest.toUpperCase() }] }),
      params('docs')
    )
  );
  assert.equal(added.assets[1].sha256, digest, 'stored lowercase and echoed');

  // The bytes change through a presigned overwrite; a refresh that restates the digest keeps one,
  // a refresh that does not leaves the record without a digest rather than with a wrong one.
  await storage.putAsset('docs', 'b.txt', Buffer.from('ccc'), 'text/plain');
  const silent = await okJson(await handleSyncAsset(apiRequest('/api/shares/docs/assets/b.txt', 'PUT', {}), params('docs', 'b.txt')));
  assert.equal(silent.assets[1].sha256, undefined);
  const newDigest = crypto.createHash('sha256').update('ccc').digest('hex');
  const declared = await okJson(
    await handleSyncAsset(apiRequest('/api/shares/docs/assets/b.txt', 'PUT', { sha256: newDigest }), params('docs', 'b.txt'))
  );
  assert.equal(declared.assets[1].sha256, newDigest);

  // In-place replacement through the service computes it itself.
  const replaced = await replaceAssetContent(storage, 'docs', 'a.txt', Buffer.from('AAAA'), 'text/plain');
  assert.equal(replaced.meta.assets[0].sha256, crypto.createHash('sha256').update('AAAA').digest('hex'));

  // The whole-record write accepts it as well.
  const whole = await replaceShare(storage, 'docs', {
    title: 'Folder docs',
    lang: 'es',
    kind: 'generated',
    assets: [{ name: 'a.txt', contentType: 'text/plain', sha256: crypto.createHash('sha256').update('AAAA').digest('hex') }],
  });
  assert.equal(whole.meta.assets[0].sha256, crypto.createHash('sha256').update('AAAA').digest('hex'));
});

test('PUT /api/shares/{slug}/assets/{name} refreshes a replaced file, idempotently', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain'], ['sub/deep.txt', 'd', 'text/plain']]);
  const before = (await storage.getMeta('docs')).assets[0];

  const same = await handleSyncAsset(apiRequest('/api/shares/docs/assets/a.txt', 'PUT', {}), params('docs', 'a.txt'));
  const sameBody = await okJson(same);
  assert.equal((sameBody).assets[0].etag, before.etag);

  await storage.putAsset('docs', 'a.txt', Buffer.from('new content'), 'text/plain');
  const refreshed = await handleSyncAsset(
    apiRequest('/api/shares/docs/assets/a.txt', 'PUT', { contentType: 'text/markdown', originalName: 'A.md' }),
    params('docs', 'a.txt')
  );
  const refreshedBody = await okJson(refreshed);
  const asset = refreshedBody.assets[0];
  assert.equal(asset.sizeBytes, 11);
  assert.equal(asset.contentType, 'text/markdown');
  assert.equal(asset.originalName, 'A.md');
  assert.notEqual(asset.etag, before.etag);
  assert.ok(asset.updatedAt);

  const noBody = await handleSyncAsset(apiRequest('/api/shares/docs/assets/sub/deep.txt', 'PUT'), params('docs', 'sub/deep.txt'));
  await okJson(noBody);

  const badType = await handleSyncAsset(apiRequest('/api/shares/docs/assets/a.txt', 'PUT', { contentType: '' }), params('docs', 'a.txt'));
  assert.equal(badType.status, 400);

  const missing = await handleSyncAsset(apiRequest('/api/shares/docs/assets/zzz.txt', 'PUT', {}), params('docs', 'zzz.txt'));
  assert.equal(missing.status, 404);
  const unknown = await handleSyncAsset(apiRequest('/api/shares/nope/assets/a.txt', 'PUT', {}), params('nope', 'a.txt'));
  assert.equal(unknown.status, 404);
  const unauth = await handleSyncAsset(apiRequest('/api/shares/docs/assets/a.txt', 'PUT', {}, null), params('docs', 'a.txt'));
  assert.equal(unauth.status, 401);
});

test('DELETE /api/shares/{slug}/assets/{name} removes one file and unpublishes on the last', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain'], ['b.txt', 'b', 'text/plain']]);

  const first = await handleRemoveAsset(apiRequest('/api/shares/docs/assets/a.txt', 'DELETE'), params('docs', 'a.txt'));
  const body = await okJson(first);
  assert.equal(body.unpublished, false);
  assert.deepEqual(body.share.assets.map((x) => x.name), ['b.txt']);
  assert.equal(await storage.headAsset('docs', 'a.txt'), null);

  const again = await handleRemoveAsset(apiRequest('/api/shares/docs/assets/a.txt', 'DELETE'), params('docs', 'a.txt'));
  assert.equal(again.status, 404);

  const last = await handleRemoveAsset(apiRequest('/api/shares/docs/assets/b.txt', 'DELETE'), params('docs', 'b.txt'));
  assert.equal(last.status, 200);
  const lastBody = await last.json();
  assert.equal(lastBody.unpublished, true);
  assert.equal(lastBody.share, null);
  assert.equal(await storage.getMeta('docs'), null);
  assert.equal(await storage.headAsset('docs', 'b.txt'), null);

  const unknown = await handleRemoveAsset(apiRequest('/api/shares/docs/assets/b.txt', 'DELETE'), params('docs', 'b.txt'));
  assert.equal(unknown.status, 404);
  const unauth = await handleRemoveAsset(apiRequest('/api/shares/docs/assets/b.txt', 'DELETE', undefined, null), params('docs', 'b.txt'));
  assert.equal(unauth.status, 401);
});

/* ------------------------------------------------------------------------------------------ */
/* Replacing a page and its protection                                                         */
/* ------------------------------------------------------------------------------------------ */

const SOON = '2099-01-01T00:00:00.000Z';
const LATER = '2099-06-01T00:00:00.000Z';
const pageBody = (html, extra = {}) => ({ title: 'T', lang: 'es', kind: 'uploaded', html, ...extra });

/** A storage that notes what the record said every time a page was about to be stored. */
class Watched extends MemoryStorage {
  seen = [];
  async putAsset(...args) {
    if (args[1] === '__page.html') {
      this.seen.push(await this.getMeta(args[0]));
      await this.beforePage?.();
    }
    return super.putAsset(...args);
  }
}

async function watchedPage(extra) {
  const storage = new Watched();
  assert.ok((await createShare(storage, 'pagina', pageBody('<p>old</p>', extra))).created);
  storage.seen = [];
  return storage;
}

test('a page is never stored under less protection than it is given, nor the old one left with less than it had', async () => {
  // Setting a password and an expiry: both are in the record before the page is.
  let storage = await watchedPage();
  let result = await replaceShare(storage, 'pagina', pageBody('<p>new</p>', { password: 'a new password', expiresAt: SOON }));
  assert.equal(storage.seen.length, 1);
  assert.ok(await verifyPassword('a new password', storage.seen[0].passwordHash));
  assert.equal(storage.seen[0].expiresAt, SOON);
  assert.equal(result.meta.passwordHash, storage.seen[0].passwordHash);

  // Removing both: the old ones still hold while the page is stored, and are gone afterwards.
  storage = await watchedPage({ password: 'the old password', expiresAt: SOON });
  result = await replaceShare(storage, 'pagina', pageBody('<p>new</p>', { password: null, expiresAt: null }));
  assert.ok(await verifyPassword('the old password', storage.seen[0].passwordHash));
  assert.equal(storage.seen[0].expiresAt, SOON);
  assert.equal(result.meta.passwordHash, null);
  assert.equal(result.meta.expiresAt, null);

  // One of each: the new password goes first, the later expiry last.
  storage = await watchedPage({ expiresAt: SOON });
  result = await replaceShare(storage, 'pagina', pageBody('<p>new</p>', { password: 'a new password', expiresAt: LATER }));
  assert.ok(await verifyPassword('a new password', storage.seen[0].passwordHash));
  assert.equal(storage.seen[0].expiresAt, SOON);
  const stored = await storage.getMeta('pagina');
  assert.equal(stored.expiresAt, LATER);
  assert.ok(await verifyPassword('a new password', stored.passwordHash));

  // A replacement that says nothing about them writes the record once.
  storage = await watchedPage({ password: 'the old password', expiresAt: SOON });
  let saves = 0;
  const { saveMeta } = storage;
  storage.saveMeta = (...args) => ((saves += 1), saveMeta.apply(storage, args));
  await replaceShare(storage, 'pagina', pageBody('<p>new</p>'));
  assert.equal(saves, 1);
});

test('a refused replacement leaves the protection of the page as it was', async () => {
  const body = pageBody('<p>mine</p>', { password: 'a new password', expiresAt: SOON });
  const htmlOf = async (storage) => new Response((await storage.getAsset('pagina', '__page.html')).stream).text();
  const versionOf = async (storage) => (await storage.headAsset('pagina', '__page.html')).etag;

  // Already stale: nothing is written at all.
  let storage = await watchedPage();
  const before = await storage.readMeta('pagina');
  assert.equal((await replaceShare(storage, 'pagina', body, { ifVersion: 'older' })).status, 412);
  assert.equal((await storage.readMeta('pagina')).etag, before.etag);

  // The page changes right before it is replaced, once the record is already protected.
  storage = await watchedPage({ expiresAt: LATER });
  storage.beforePage = () => MemoryStorage.prototype.putAsset.call(storage, 'pagina', '__page.html', '<p>theirs</p>', 'text/html');
  assert.equal((await replaceShare(storage, 'pagina', body, { ifVersion: await versionOf(storage) })).status, 412);
  let now = await storage.getMeta('pagina');
  assert.equal(now.passwordHash, null);
  assert.equal(now.expiresAt, LATER);
  assert.equal(await htmlOf(storage), '<p>theirs</p>');

  // The same, by a replacement that also kept the password it found in the record.
  const onlyPassword = pageBody('<p>mine</p>', { password: 'a new password' });
  storage = await watchedPage();
  storage.beforePage = async () => {
    storage.beforePage = undefined;
    assert.equal((await replaceShare(storage, 'pagina', pageBody('<p>theirs</p>', { title: 'Theirs' }))).meta.title, 'Theirs');
  };
  assert.equal((await replaceShare(storage, 'pagina', onlyPassword, { ifVersion: await versionOf(storage) })).status, 412);
  now = await storage.getMeta('pagina');
  assert.equal(now.title, 'Theirs');
  assert.equal(now.passwordHash, null);
});

/** A page replaced by `mine`, refused because `theirs` happens whole right before its page is stored. */
async function refusedBy(storage, mine, theirs) {
  storage.beforePage = async () => {
    storage.beforePage = undefined;
    await theirs();
  };
  const ifVersion = (await storage.headAsset('pagina', '__page.html')).etag;
  return replaceShare(storage, 'pagina', mine, { ifVersion });
}

test('a refused replacement does not undo the protection somebody else set meanwhile', async () => {
  const storage = await watchedPage({ password: 'the old password', expiresAt: LATER });
  const mine = pageBody('<p>mine</p>', { password: 'a new password', expiresAt: '2098-01-01T00:00:00.000Z' });
  const refused = await refusedBy(storage, mine, () => replaceShare(storage, 'pagina', pageBody('<p>theirs</p>', { password: 'their password', expiresAt: SOON })));
  assert.equal(refused.code, 'stale');
  const now = await storage.getMeta('pagina');
  assert.ok(await verifyPassword('their password', now.passwordHash));
  assert.equal(now.expiresAt, SOON);
});

test('a refused replacement says so when something of it may have stayed', async () => {
  // Their page kept the expiry it found, which cannot be told from one they asked for.
  let storage = await watchedPage();
  const mine = pageBody('<p>mine</p>', { password: 'a new password', expiresAt: SOON });
  let refused = await refusedBy(storage, mine, () => replaceShare(storage, 'pagina', pageBody('<p>theirs</p>')));
  assert.equal(refused.code, 'partly-replaced');
  assert.doesNotMatch(refused.error, /nothing was written/);
  let now = await storage.getMeta('pagina');
  assert.deepEqual([now.passwordHash, now.expiresAt], [null, SOON]);

  // An expiry that was already there did not stay: it never changed.
  storage = await watchedPage({ expiresAt: SOON });
  refused = await refusedBy(storage, mine, () => replaceShare(storage, 'pagina', pageBody('<p>theirs</p>')));
  assert.equal(refused.code, 'stale');

  // The protection cannot be taken back.
  storage = await watchedPage();
  refused = await refusedBy(storage, mine, async () => {
    await MemoryStorage.prototype.putAsset.call(storage, 'pagina', '__page.html', '<p>theirs</p>', 'text/html');
    storage.saveMeta = () => Promise.reject(new Error('store down'));
  });
  assert.equal(refused.code, 'partly-replaced');
  now = await storage.getMeta('pagina');
  assert.ok(await verifyPassword('a new password', now.passwordHash));
});

test('a replacement refused after its own page was stored leaves the password on it', async () => {
  const storage = await watchedPage();
  storage.beforePage = async () => {
    const { meta, etag } = await storage.readMeta('pagina');
    await storage.saveMeta('pagina', { ...meta, expiresAt: '2020-01-01T00:00:00.000Z' }, { ifMatch: etag });
  };
  const refused = await replaceShare(storage, 'pagina', pageBody('<p>mine</p>', { password: 'a new password' }));
  assert.deepEqual([refused.status, refused.code], [409, 'partly-replaced']);
  assert.equal(new TextDecoder().decode(storage.blobs.get('pagina/__page.html').data), '<p>mine</p>');
  assert.ok(await verifyPassword('a new password', (await storage.getMeta('pagina')).passwordHash));
});

/** `meanwhile` happens whole once the record is saved, before what it dropped is deleted. */
const afterSave = (storage, meanwhile) => interrupt(storage, 'saveMeta', meanwhile, { after: true });
const stored = (storage, path) => storage.blobs.has(path) && new TextDecoder().decode(storage.blobs.get(path).data);

test('a file dropped from a share is not taken from who publishes its name again', async () => {
  const removals = {
    removeAsset: (storage) => removeAsset(storage, 'docs', 'b.txt'),
    replaceShare: (storage) => replaceShare(storage, 'docs', folderOf('a.txt')),
  };
  for (const [how, remove] of Object.entries(removals)) {
    for (const bytes of ['the same', 'others']) {
      const storage = new MemoryStorage();
      await seed(storage, 'docs', [['a.txt', 'a', 'text/plain'], ['b.txt', 'the same', 'text/plain']]);
      afterSave(storage, async () => {
        await storage.putAsset('docs', 'b.txt', bytes, 'text/plain');
        assert.ok('meta' in (await appendAssets(storage, 'docs', [text('b.txt')])));
      });
      assert.deepEqual((await remove(storage)).meta?.assets.map((a) => a.name), ['a.txt']);
      assert.equal((await storage.getMeta('docs')).assets.length, 2);
      assert.equal(stored(storage, 'docs/b.txt'), bytes, `${how}, ${bytes}`);

      // One uploaded and not recorded yet stays as well, if it is another.
      if (bytes === 'the same') continue;
      await storage.putAsset('docs', 'b.txt', 'the same', 'text/plain');
      afterSave(storage, () => storage.putAsset('docs', 'b.txt', bytes, 'text/plain'));
      await remove(storage);
      assert.equal(stored(storage, 'docs/b.txt'), bytes, how);
    }
  }
});

test('a file dropped after losing the record once is deleted as it was the second time', async () => {
  for (const remove of [(storage) => removeAsset(storage, 'docs', 'b.txt'), (storage) => replaceShare(storage, 'docs', folderOf('a.txt'))]) {
    const storage = new MemoryStorage();
    await seed(storage, 'docs', [['a.txt', 'a', 'text/plain'], ['b.txt', 'b', 'text/plain']]);
    interrupt(storage, 'saveMeta', () => replaceAssetContent(storage, 'docs', 'b.txt', 'newer', 'text/plain'));
    assert.equal((await remove(storage)).meta?.assets.length, 1);
    assert.ok(!storage.blobs.has('docs/b.txt'));
  }
});

test('what a replacement drops is looked up at once, with the record read once more, and may be gone', async () => {
  const storage = new MemoryStorage();
  // The last one was recorded before such names were refused.
  const names = [...Array.from({ length: 20 }, (_, i) => `${i}.txt`), '__old.txt'];
  await seed(storage, 'docs', ['a.txt', ...names].map((name) => [name, name, 'text/plain']));
  storage.blobs.delete('docs/3.txt');
  const { headAsset, getMeta } = storage;
  let busy = 0;
  let most = 0;
  let heads = 0;
  let reads = 0;
  storage.headAsset = async (...args) => {
    heads += 1;
    most = Math.max(most, (busy += 1));
    await new Promise((resolve) => setTimeout(resolve, 1));
    busy -= 1;
    return headAsset.apply(storage, args);
  };
  storage.getMeta = (...args) => ((reads += 1), getMeta.apply(storage, args));
  assert.equal((await replaceShare(storage, 'docs', folderOf('a.txt'))).meta?.assets.length, 1);
  assert.deepEqual([...storage.blobs.keys()].sort(), ['docs/__meta.json', 'docs/a.txt']);
  assert.deepEqual([heads, most, reads], [names.length + 1, names.length, 1]);

  storage.blobs.set('docs/b.txt', storage.blobs.get('docs/a.txt'));
  await appendAssets(storage, 'docs', [text('b.txt')]);
  storage.blobs.delete('docs/b.txt');
  assert.equal((await removeAsset(storage, 'docs', 'b.txt')).meta?.assets.length, 1);
});

test('a page that becomes a folder does not take the one that somebody makes of it meanwhile', async () => {
  for (const html of ['<p>x</p>', '<p>newer</p>']) {
    const storage = new MemoryStorage();
    await createShare(storage, 'docs', pageBody('<p>x</p>', { database: true }));
    await storage.putAsset('docs', 'a.txt', 'a', 'text/plain');
    afterSave(storage, async () => assert.ok('meta' in (await replaceShare(storage, 'docs', pageBody(html, { database: true })))));
    assert.equal((await replaceShare(storage, 'docs', folderOf('a.txt'))).meta?.kind, 'generated');
    assert.equal((await storage.getMeta('docs')).kind, 'uploaded');
    assert.equal(stored(storage, 'docs/__page.html'), html);
    assert.ok(storage.blobs.has('docs/__db.json'));
  }
});

test('a page that becomes a folder leaves neither its document nor its data', async () => {
  const storage = new MemoryStorage();
  await createShare(storage, 'docs', pageBody('<p>x</p>', { database: true }));
  assert.ok(storage.blobs.has('docs/__page.html') && storage.blobs.has('docs/__db.json'));
  await storage.putAsset('docs', 'a.txt', 'a', 'text/plain');
  assert.equal((await replaceShare(storage, 'docs', folderOf('a.txt'))).meta.kind, 'generated');
  assert.deepEqual([...storage.blobs.keys()].sort(), ['docs/__meta.json', 'docs/a.txt']);
});

test('a refused replacement that tightened twice goes back to the original password', async () => {
  const storage = await watchedPage({ password: 'the old password', expiresAt: LATER });
  const mine = pageBody('<p>mine</p>', { password: 'a new password', expiresAt: SOON });
  const ifVersion = (await storage.headAsset('pagina', '__page.html')).etag;
  let stores = 0;
  storage.beforePage = async () => {
    stores += 1;
    if (stores === 1) {
      // Somebody moves the expiry away again and keeps the password they find, which is ours.
      const { meta, etag } = await storage.readMeta('pagina');
      await storage.saveMeta('pagina', { ...meta, expiresAt: LATER }, { ifMatch: etag });
    } else {
      await MemoryStorage.prototype.putAsset.call(storage, 'pagina', '__page.html', '<p>theirs</p>', 'text/html');
    }
  };
  assert.equal((await replaceShare(storage, 'pagina', mine, { ifVersion })).code, 'stale');
  assert.equal(stores, 2);
  const now = await storage.getMeta('pagina');
  assert.ok(await verifyPassword('the old password', now.passwordHash));
  assert.equal(now.expiresAt, LATER);
});

test('a page is not opened by a replacement whose own page is no longer there', async (t) => {
  t.mock.method(console, 'error', () => {});
  // The one that opens stores its page, the private one is stored over it, and only then does the
  // first one go on to open the record. The private one may die right after storing its page.
  for (const kind of ['uploaded', 'generated']) {
    for (const dies of [true, false]) {
      const storage = new MemoryStorage();
      if (kind === 'uploaded') await createShare(storage, 'pagina', pageBody('<p>old</p>'));
      else await seed(storage, 'pagina', [['a.txt', 'a', 'text/plain']]);
      const { putAsset, saveMeta } = storage;
      const order = [];
      let opening;
      let privateStored;
      const privateIsStored = new Promise((resolve) => (privateStored = resolve));
      storage.putAsset = async (...args) => {
        const mine = args[2] === '<p>private</p>';
        if (order.length === 0) {
          order.push('private is about to store');
          await new Promise((openStored) => {
            opening = replaceShare(storage, 'pagina', pageBody('<p>open</p>', { password: null }));
            storage.openStored = openStored;
          });
          const written = await putAsset.apply(storage, args);
          order.push('private stored');
          privateStored();
          if (dies) throw new Error('died');
          return written;
        }
        const written = await putAsset.apply(storage, args);
        if (!mine && !order.includes('open stored')) {
          order.push('open stored');
          storage.openStored();
          await privateIsStored;
        }
        return written;
      };
      // At no save may the record be open while the private page is the one it serves.
      storage.saveMeta = async (...args) => {
        const saved = await saveMeta.apply(storage, args);
        const html = new TextDecoder().decode(storage.blobs.get('pagina/__page.html')?.data);
        assert.ok(args[1].kind !== 'uploaded' || args[1].passwordHash || html !== '<p>private</p>', 'the private page was opened');
        return saved;
      };
      const protecting = replaceShare(storage, 'pagina', pageBody('<p>private</p>', { password: 'a new password' }));
      assert.equal((await protecting).code, dies ? 'partly-replaced' : undefined);
      const opened = await opening;
      assert.ok(!('error' in opened), JSON.stringify(opened));
      assert.deepEqual(order, ['private is about to store', 'open stored', 'private stored']);
      const html = new TextDecoder().decode(storage.blobs.get('pagina/__page.html').data);
      assert.equal(html === '<p>private</p>', Boolean((await storage.getMeta('pagina')).passwordHash), `${kind} ${dies}`);
    }
  }
});

test('of two replacements that turn a folder into a page at once, the private page is never the open one', async () => {
  // The one that opens has looked at its own page and is about to save when the private one is stored.
  const storage = new MemoryStorage();
  await seed(storage, 'pagina', [['a.txt', 'a', 'text/plain']]);
  const { saveMeta, putAsset } = storage;
  let protecting;
  storage.saveMeta = async (...args) => {
    if (!protecting && args[1].kind === 'uploaded') {
      // It stops right after storing its page, so nobody puts right what this save leaves.
      await new Promise((resolve) => {
        storage.putAsset = async (...put) => {
          const written = await putAsset.apply(storage, put);
          if (put[2] === '<p>private</p>') {
            resolve();
            await new Promise(() => {});
          }
          return written;
        };
        protecting = replaceShare(storage, 'pagina', pageBody('<p>private</p>', { password: 'a new password' }));
      });
    }
    return saveMeta.apply(storage, args);
  };
  assert.equal((await replaceShare(storage, 'pagina', pageBody('<p>open</p>'))).meta.kind, 'uploaded');
  const html = new TextDecoder().decode(storage.blobs.get('pagina/__page.html').data);
  const { passwordHash } = await storage.getMeta('pagina');
  assert.ok(html === '<p>open</p>' || passwordHash, `${html} ${passwordHash}`);
});

test('a replacement that protects the page holds against one that opens it meanwhile', async () => {
  const storage = await watchedPage();
  storage.beforePage = async () => {
    storage.beforePage = undefined;
    await replaceShare(storage, 'pagina', pageBody('<p>open</p>', { password: null }));
  };
  const result = await replaceShare(storage, 'pagina', pageBody('<p>private</p>', { password: 'a new password' }));
  assert.ok(await verifyPassword('a new password', result.meta.passwordHash));
  assert.equal((await storage.getMeta('pagina')).passwordHash, result.meta.passwordHash);
});

test('a visit under way while a page gets a password does not receive the new page', async () => {
  const visit = (headers) => handleViewShare(new Request('https://share.example.invalid/pagina', { headers }), { params: Promise.resolve({ slug: 'pagina' }) });
  const storage = await watchedPage();
  setStorageForTesting(storage);
  let reads = 0;
  const { getMeta } = storage;
  storage.getMeta = (slug) => ((reads += 1), getMeta.call(storage, slug));
  assert.match(await (await visit()).text(), /<p>old<\/p>/);
  assert.equal(reads, 2);

  interrupt(storage, 'getAsset', () => replaceShare(storage, 'pagina', pageBody('<p>private</p>', { password: 'a new password' })));
  const during = await (await visit()).text();
  assert.doesNotMatch(during, /private/);
  assert.match(during, /type="password"/);

  // Nor does one who knows the password the page had until then.
  const cookie = `share_unlock_pagina=${encodeURIComponent(createUnlockCookieValue('pagina', unlockBinding(await storage.getMeta('pagina'))))}`;
  reads = 0;
  assert.match(await (await visit({ cookie })).text(), /<p>private<\/p>/);
  assert.equal(reads, 2);
  interrupt(storage, 'getAsset', () => replaceShare(storage, 'pagina', pageBody('<p>for others</p>', { password: 'another password' })));
  const unlocked = await (await visit({ cookie })).text();
  assert.doesNotMatch(unlocked, /for others/);
  assert.match(unlocked, /type="password"/);

  // One that never stops changing is not served on a guess.
  await replaceShare(storage, 'pagina', pageBody('<p>open</p>', { password: null }));
  const { getAsset } = storage;
  storage.getAsset = async (...args) => {
    const { meta } = await storage.readMeta('pagina');
    await storage.saveMeta('pagina', meta);
    return getAsset.apply(storage, args);
  };
  assert.equal((await visit()).status, 503);
});

test('a page that could not be stored is left with the stricter protection, and the answer says so', async (t) => {
  const storage = await watchedPage();
  storage.beforePage = () => {
    throw new Error('store down');
  };
  const errors = t.mock.method(console, 'error', () => {});
  const failed = await replaceShare(storage, 'pagina', pageBody('<p>new</p>', { password: 'a new password' }));
  assert.deepEqual([failed.status, failed.code], [500, 'partly-replaced']);
  assert.match(failed.error, /password.*Send both again/);
  assert.match(errors.mock.calls[0].arguments.join(' '), /store down/);
  assert.ok(await verifyPassword('a new password', (await storage.getMeta('pagina')).passwordHash));

  // Without anything to protect it with, it is a failure like any other.
  await assert.rejects(replaceShare(storage, 'pagina', pageBody('<p>new</p>')), /store down/);
});

test('a replacement that keeps losing the record says that its password may have stayed', async (t) => {
  t.mock.method(console, 'error', () => {});
  const storage = await watchedPage();
  // Somebody else writes the record, keeping the password they find, every time the page is stored.
  storage.beforePage = async () => {
    const { meta, etag } = await storage.readMeta('pagina');
    await storage.saveMeta('pagina', meta, { ifMatch: etag });
  };
  const failed = await replaceShare(storage, 'pagina', pageBody('<p>new</p>', { password: 'a new password' }));
  assert.deepEqual([failed.status, failed.code], [500, 'partly-replaced']);
  assert.ok(await verifyPassword('a new password', (await storage.getMeta('pagina')).passwordHash));
});

test('a tightening whose answer got lost is taken back, or owned up to, as any other', async (t) => {
  t.mock.method(console, 'error', () => {});
  const mine = pageBody('<p>mine</p>', { password: 'a new password' });
  /** The next save happens, and whoever asked for it gets `error` instead of its answer. */
  const loseAnswer = (storage, error) => {
    const { saveMeta } = storage;
    storage.saveMeta = async (...args) => {
      storage.saveMeta = saveMeta;
      await saveMeta.apply(storage, args);
      throw error;
    };
  };

  // Taken for a conflict, it starts over; the page has changed by then, so it is refused.
  for (const [extra, code] of [[{}, 'stale'], [{ expiresAt: SOON }, 'partly-replaced']]) {
    const storage = await watchedPage();
    const ifVersion = (await storage.headAsset('pagina', '__page.html')).etag;
    loseAnswer(storage, new MetaConflictError('pagina'));
    interrupt(storage, 'readMeta', () => storage.putAsset('pagina', '__page.html', '<p>theirs</p>', 'text/html'), { when: () => storage.saveMeta === MemoryStorage.prototype.saveMeta });
    const refused = await replaceShare(storage, 'pagina', { ...mine, ...extra }, { ifVersion });
    assert.equal(refused.code, code);
    assert.equal((await storage.getMeta('pagina')).passwordHash, null);
  }

  // Any other error ends it there.
  const storage = await watchedPage();
  loseAnswer(storage, new Error('store down'));
  assert.equal((await replaceShare(storage, 'pagina', mine)).code, 'partly-replaced');
  assert.ok(await verifyPassword('a new password', (await storage.getMeta('pagina')).passwordHash));
});

/* ------------------------------------------------------------------------------------------ */
/* Reading part of a file                                                                      */
/* ------------------------------------------------------------------------------------------ */

const fileRequest = (path, headers, method = 'GET') => {
  const [slug, ...filename] = path.split('/');
  return handleStreamAsset(new Request(`https://share.example.invalid/${path}`, { method, headers }), { params: Promise.resolve({ slug, filename }) });
};

test('a file can be read by ranges', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  await seed(storage, 'docs', [['clip.mp4', '0123456789', 'video/mp4']]);
  const ask = async (headers) => {
    const res = await fileRequest('docs/clip.mp4', headers);
    return [res.status, res.headers.get('content-range'), await res.text()];
  };
  const whole = await fileRequest('docs/clip.mp4', {});
  assert.equal(whole.headers.get('accept-ranges'), 'bytes');
  const etag = whole.headers.get('etag');

  assert.deepEqual(await ask({ range: 'bytes=2-4' }), [206, 'bytes 2-4/10', '234']);
  assert.deepEqual(await ask({ range: 'bytes=7-' }), [206, 'bytes 7-9/10', '789']);
  assert.deepEqual(await ask({ range: 'bytes=7-99' }), [206, 'bytes 7-9/10', '789']);
  assert.deepEqual(await ask({ range: 'bytes=-3' }), [206, 'bytes 7-9/10', '789']);
  assert.deepEqual(await ask({ range: 'bytes=10-' }), [416, 'bytes */10', '']);
  // Several ranges, a backwards one and other units get the whole file.
  for (const range of ['bytes=0-1,4-5', 'bytes=4-2', 'bytes=-', 'items=0-1']) {
    assert.deepEqual(await ask({ range }), [200, null, '0123456789'], range);
  }
  // If-Range: the part only of the very file the caller has the rest of.
  assert.deepEqual(await ask({ range: 'bytes=2-4', 'if-range': etag }), [206, 'bytes 2-4/10', '234']);
  for (const other of ['"another"', `W/${etag}`, 'Wed, 21 Oct 2026 07:28:00 GMT']) {
    assert.deepEqual(await ask({ range: 'bytes=2-4', 'if-range': other }), [200, null, '0123456789'], other);
    assert.deepEqual(await ask({ range: 'bytes=50-', 'if-range': other }), [200, null, '0123456789'], other);
  }
  assert.deepEqual(await ask({ range: 'bytes=2-4', 'if-none-match': etag }), [304, null, '']);

  // HEAD describes the whole file.
  const head = await fileRequest('docs/clip.mp4', { range: 'bytes=2-4' }, 'HEAD');
  assert.equal(head.status, 200);
  assert.equal(head.headers.get('content-length'), '10');
});

test('only files without a password can be fetched from other origins', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  await seed(storage, 'docs', [['datos.json', '{}', 'application/json']]);
  const allowed = async (headers) => {
    const res = await fileRequest('docs/datos.json', headers);
    const exposed = res.headers.get('access-control-expose-headers');
    assert.equal(exposed, res.headers.has('access-control-allow-origin') ? 'Accept-Ranges, Content-Range, ETag' : null);
    return [res.status, res.headers.get('access-control-allow-origin')];
  };
  assert.deepEqual(await allowed({}), [200, '*']);
  assert.deepEqual(await allowed({ range: 'bytes=0-0' }), [206, '*']);
  const meta = await storage.getMeta('docs');
  await storage.saveMeta('docs', { ...meta, expiresAt: SOON });
  assert.deepEqual(await allowed({}), [200, '*']);
  await storage.saveMeta('docs', { ...meta, expiresAt: '2020-01-01T00:00:00.000Z' });
  assert.deepEqual(await allowed({}), [404, null]);

  const protectedMeta = { ...meta, passwordHash: await hashPassword('a long password') };
  await storage.saveMeta('docs', protectedMeta);
  assert.deepEqual(await allowed({}), [401, null]);
  const cookie = `share_unlock_docs=${encodeURIComponent(createUnlockCookieValue('docs', unlockBinding(protectedMeta)))}`;
  assert.deepEqual(await allowed({ cookie }), [200, null]);
});

test('part of a file is as protected as the whole of it', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  await seed(storage, 'docs', [['nota.html', '<p>0123456789</p>', 'text/html']]);
  const range = { range: 'bytes=0-3' };
  const same = async (headers, statuses) => {
    const [whole, part, none] = [await fileRequest('docs/nota.html', headers), await fileRequest('docs/nota.html', { ...headers, ...range }), await fileRequest('docs/nota.html', { ...headers, range: 'bytes=99-' })];
    assert.deepEqual([whole.status, part.status, none.status], statuses);
    for (const name of ['cache-control', 'content-security-policy', 'content-type', 'x-content-type-options', 'x-robots-tag']) {
      assert.equal(part.headers.get(name), whole.headers.get(name), name);
      assert.equal(none.headers.get(name), whole.headers.get(name), name);
    }
    return part;
  };
  assert.match((await same({}, [200, 206, 416])).headers.get('content-security-policy'), /^sandbox /);

  const meta = await storage.getMeta('docs');
  await storage.saveMeta('docs', { ...meta, expiresAt: SOON });
  assert.match((await same({}, [200, 206, 416])).headers.get('cache-control'), /^private/);

  await storage.saveMeta('docs', { ...meta, passwordHash: await hashPassword('a long password') });
  await same({}, [401, 401, 401]);
  await same({ cookie: 'share_unlock_docs=%E0%A4%A' }, [401, 401, 401]);
  const unlock = await handleUnlockShare(
    new Request('https://share.example.invalid/docs/unlock', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password: 'a long password' }) }),
    { params: Promise.resolve({ slug: 'docs' }) }
  );
  const cookie = unlock.headers.get('set-cookie').split(';')[0];
  assert.match((await same({ cookie }, [200, 206, 416])).headers.get('cache-control'), /^private, no-cache/);

  await storage.saveMeta('docs', { ...meta, expiresAt: '2020-01-01T00:00:00.000Z' });
  await same({}, [404, 404, 404]);
});

/* ------------------------------------------------------------------------------------------ */
/* Sweeping what was never published                                                           */
/* ------------------------------------------------------------------------------------------ */

const DAY = 24 * 60 * 60 * 1000;
const age = (storage, path, ms) => (storage.blobs.get(path).uploadedAt = new Date(Date.now() - ms));
const put = (storage, path, ms, data = path) => {
  storage.blobs.set(path, { data: new TextEncoder().encode(data), contentType: 'text/plain', uploadedAt: new Date() });
  age(storage, path, ms);
};

/** Makes the storage keep the date of a file that is stored again with the same bytes. */
function keepDates(storage) {
  const { putAsset } = storage;
  storage.putAsset = async (...args) => {
    const path = `${args[0]}/${args[1]}`;
    const before = storage.blobs.get(path);
    const written = await putAsset.apply(storage, args);
    const after = storage.blobs.get(path);
    if (before && Buffer.from(before.data).equals(after.data)) after.uploadedAt = before.uploadedAt;
    return written;
  };
}

test('the sweep takes an upload never published only when all of it is old', async () => {
  const storage = new MemoryStorage();
  put(storage, 'abandonada/a.txt', 3 * DAY);
  put(storage, 'abandonada/sub/b.txt', 2 * DAY);
  put(storage, 'abandonada/__page.html', 2 * DAY);
  put(storage, 'en-curso/a.txt', 3 * DAY);
  put(storage, 'en-curso/b.txt', DAY / 2);
  assert.deepEqual(await sweepOrphans(storage), { prefixes: ['abandonada'], files: [] });
  assert.deepEqual([...storage.blobs.keys()], ['en-curso/a.txt', 'en-curso/b.txt']);
});

test('the sweep takes from a share only old files that its record does not name', async () => {
  const storage = new MemoryStorage();
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain'], ['sub/b.txt', 'b', 'text/plain']]);
  for (const path of ['docs/__meta.json', 'docs/a.txt', 'docs/sub/b.txt']) age(storage, path, 9 * DAY);
  put(storage, 'docs/left.txt', 2 * DAY);
  put(storage, 'docs/sub/left.txt', 2 * DAY);
  put(storage, 'docs/recent.txt', DAY / 2);
  await createShare(storage, 'pagina', pageBody('<p>x</p>', { database: true }));
  for (const name of ['__meta.json', '__page.html', '__db.json']) age(storage, `pagina/${name}`, 9 * DAY);
  put(storage, 'pagina/left.txt', 2 * DAY);

  assert.deepEqual(await sweepOrphans(storage), { prefixes: [], files: ['docs/left.txt', 'docs/sub/left.txt', 'pagina/left.txt'] });
  assert.deepEqual([...storage.blobs.keys()].sort(), ['docs/__meta.json', 'docs/a.txt', 'docs/recent.txt', 'docs/sub/b.txt', 'pagina/__db.json', 'pagina/__meta.json', 'pagina/__page.html']);
  assert.deepEqual(await sweepOrphans(storage), { prefixes: [], files: [] });
});

const NOTHING = { prefixes: [], files: [] };
const text = (name) => ({ name, contentType: 'text/plain' });
const folderOf = (...names) => ({ title: 'T', lang: 'es', kind: 'generated', assets: names.map(text) });

/** Runs `meanwhile` once, right before (or after) the first call of `method` that `when` picks. */
function interrupt(storage, method, meanwhile, { when = () => true, after = false } = {}) {
  const original = storage[method];
  storage[method] = async (...args) => {
    if (!when(...args)) return original.apply(storage, args);
    storage[method] = original;
    if (!after) await meanwhile();
    const result = await original.apply(storage, args);
    if (after) await meanwhile();
    return result;
  };
}

test('the sweep takes what an earlier page left in a folder', async () => {
  const storage = new MemoryStorage();
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
  for (const name of ['__page.html', '__db.json']) put(storage, `docs/${name}`, 2 * DAY);
  put(storage, 'docs/a.txt', 2 * DAY);
  age(storage, 'docs/__meta.json', 2 * DAY);
  await seed(storage, 'otra', [['a.txt', 'a', 'text/plain']]);
  put(storage, 'otra/__page.html', DAY / 2);
  assert.deepEqual(await sweepOrphans(storage), { prefixes: [], files: ['docs/__page.html', 'docs/__db.json'] });
  assert.deepEqual([...storage.blobs.keys()].sort(), ['docs/__meta.json', 'docs/a.txt', 'otra/__meta.json', 'otra/__page.html', 'otra/a.txt']);
});

test('a new folder starts without what an earlier page left', async () => {
  const storage = new MemoryStorage();
  for (const name of ['__page.html', '__db.json', 'a.txt']) put(storage, `docs/${name}`, 0);
  assert.ok((await createShare(storage, 'docs', folderOf('a.txt'))).created);
  assert.deepEqual([...storage.blobs.keys()].sort(), ['docs/__meta.json', 'docs/a.txt']);
});

test('a file too old to be told from an abandoned one is not published, unless the record already names it', async () => {
  const storage = new MemoryStorage();
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
  age(storage, 'docs/a.txt', 30 * DAY);
  put(storage, 'docs/late.txt', DAY - 5 * 60 * 1000);
  put(storage, 'docs/in-time.txt', DAY - 15 * 60 * 1000);
  put(storage, 'nueva/late.txt', DAY - 5 * 60 * 1000);
  const before = await storage.readMeta('docs');
  for (const refused of [
    await appendAssets(storage, 'docs', [text('late.txt')]),
    await replaceShare(storage, 'docs', folderOf('a.txt', 'late.txt')),
    await createShare(storage, 'nueva', folderOf('late.txt')),
  ]) {
    assert.equal(refused.status, 400);
    assert.match(refused.error, /late\.txt" was uploaded too long ago.*Try again in ten minutes/);
  }
  assert.equal((await storage.readMeta('docs')).etag, before.etag);
  assert.equal(await storage.getMeta('nueva'), null);

  assert.equal((await appendAssets(storage, 'docs', [text('in-time.txt')])).meta.assets.length, 2);
  assert.equal((await replaceShare(storage, 'docs', folderOf('a.txt', 'in-time.txt'))).meta.assets.length, 2);
  await storage.putAsset('docs', 'late.txt', 'docs/late.txt', 'text/plain');
  assert.equal((await appendAssets(storage, 'docs', [text('late.txt')])).meta.assets.length, 3, 'uploaded again with the same bytes');
});

test('a file uploaded and forgotten does not keep its name', async () => {
  const publications = {
    append: (storage) => appendAssets(storage, 'docs', [text('b.txt')]),
    replace: (storage) => replaceShare(storage, 'docs', folderOf('a.txt', 'b.txt')),
    create: (storage) => createShare(storage, 'docs', folderOf('b.txt')),
  };
  for (const [how, publish] of Object.entries(publications)) {
    for (const renews of [true, false]) {
      for (const again of ['the same', 'others']) {
        const label = `${how}, ${again}, ${renews ? 'renewed' : 'not renewed'}`;
        const storage = new MemoryStorage();
        if (!renews) keepDates(storage);
        if (how !== 'create') await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
        put(storage, 'docs/b.txt', 2 * DAY, 'the same');
        const refused = await publish(storage);
        assert.match(refused.error, /too long ago.*deleted: upload it again/, label);
        assert.ok(!storage.blobs.has('docs/b.txt'), label);
        await storage.putAsset('docs', 'b.txt', again, 'text/plain');
        assert.ok((await publish(storage)).meta?.assets.some((a) => a.name === 'b.txt'), label);
      }
    }
  }
});

test('a sweep never takes a file that is being published', async () => {
  const servable = async (storage, slug) => {
    for (const { name } of (await storage.getMeta(slug))?.assets ?? []) assert.ok(storage.blobs.has(`${slug}/${name}`), `${slug}/${name}`);
  };
  // The sweep runs whole between the moment a publication finds its file and the moment it saves.
  const publications = {
    append: (storage) => appendAssets(storage, 'docs', [text('b.txt')]),
    replace: (storage) => replaceShare(storage, 'docs', folderOf('a.txt', 'b.txt')),
    create: (storage) => createShare(storage, 'nueva', folderOf('b.txt')),
  };
  for (const [how, publish] of Object.entries(publications)) {
    for (const ms of [DAY - 15 * 60 * 1000, DAY - 5 * 60 * 1000, 2 * DAY]) {
      const storage = new MemoryStorage();
      await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
      for (const slug of ['docs', 'nueva']) put(storage, `${slug}/b.txt`, ms);
      const { saveMeta } = storage;
      let swept;
      storage.saveMeta = async (...args) => {
        swept ??= await sweepOrphans(storage);
        return saveMeta.apply(storage, args);
      };
      await publish(storage);
      await servable(storage, 'docs');
      await servable(storage, 'nueva');
      assert.ok(swept === undefined || ms < DAY, `${how} ${ms}`);
    }
  }

  // The same bytes are uploaded again and published, at each point of the sweep before it deletes.
  for (const method of ['listFiles', 'getMeta', 'headAsset']) {
    for (const hasRecord of [true, false]) {
      const storage = new MemoryStorage();
      if (hasRecord) await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
      put(storage, 'docs/b.txt', 2 * DAY);
      interrupt(storage, method, async () => {
        await storage.putAsset('docs', 'b.txt', 'docs/b.txt', 'text/plain');
        const published = hasRecord ? await appendAssets(storage, 'docs', [text('b.txt')]) : await createShare(storage, 'docs', folderOf('b.txt'));
        assert.ok(!('error' in published), JSON.stringify(published));
      }, { after: method === 'listFiles' });
      assert.deepEqual(await sweepOrphans(storage), NOTHING, `${method} ${hasRecord}`);
      await servable(storage, 'docs');
    }
  }
});

test('a page with the bytes of an old leftover survives a sweep that was about to delete that one', async () => {
  for (const [publish, last] of [[createShare, 'putAsset'], [replaceShare, 'putAsset'], [replaceShare, 'saveMeta']]) {
    const storage = new MemoryStorage();
    if (publish === replaceShare) await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
    put(storage, 'docs/__page.html', 2 * DAY, '<p>x</p>');
    // The sweep has decided to delete the leftover, and does it once the page is published this far.
    let published;
    let sweep;
    interrupt(storage, 'deleteAssetAt', () => new Promise((resume) => {
      interrupt(storage, last, async () => {
        resume();
        await sweep;
      }, { after: true });
      published = publish(storage, 'docs', pageBody('<p>x</p>'));
    }));
    sweep = sweepOrphans(storage);
    await sweep;
    assert.equal((await published).meta?.kind, 'uploaded');
    assert.equal(new TextDecoder().decode(storage.blobs.get('docs/__page.html')?.data), '<p>x</p>', `${publish.name} ${last}`);
  }
});

test('the sweep keeps the files of a record it cannot read, or that has just gone', async () => {
  const storage = new MemoryStorage();
  put(storage, 'rota/__meta.json', 2 * DAY, 'not json');
  put(storage, 'rota/a.txt', 2 * DAY);
  put(storage, 'ida/__meta.json', 2 * DAY, '{"assets":[]}');
  put(storage, 'ida/a.txt', 2 * DAY);
  interrupt(storage, 'listFiles', () => storage.blobs.delete('ida/__meta.json'), { after: true });
  assert.deepEqual(await sweepOrphans(storage), NOTHING);
  assert.ok(storage.blobs.has('rota/a.txt') && storage.blobs.has('ida/a.txt'));
});

test('the sweep reads a record once, and once more per file it deletes', async () => {
  const storage = new MemoryStorage();
  const names = Array.from({ length: 50 }, (_, i) => `${i}.txt`);
  await seed(storage, 'sana', names.map((name) => [name, name, 'text/plain']));
  await seed(storage, 'sucia', names.map((name) => [name, name, 'text/plain']));
  await seed(storage, 'nueva', [['a.txt', 'a', 'text/plain']]);
  for (const path of storage.blobs.keys()) if (!path.startsWith('nueva/')) age(storage, path, 9 * DAY);
  for (const name of ['x.txt', 'y.txt']) put(storage, `sucia/${name}`, 2 * DAY);
  const reads = [];
  const heads = [];
  const { getMeta, headAsset } = storage;
  storage.getMeta = (slug) => (reads.push(slug), getMeta.call(storage, slug));
  storage.headAsset = (slug, name) => (heads.push(`${slug}/${name}`), headAsset.call(storage, slug, name));
  assert.deepEqual(await sweepOrphans(storage), { prefixes: [], files: ['sucia/x.txt', 'sucia/y.txt'] });
  assert.deepEqual(reads, ['sana', 'sucia', 'sucia', 'sucia']);
  assert.deepEqual(heads, ['sucia/x.txt', 'sucia/y.txt']);
});

/* ------------------------------------------------------------------------------------------ */
/* Names that routes hide                                                                      */
/* ------------------------------------------------------------------------------------------ */

test('nothing new is published where a route hides it, and what already was can be managed', async () => {
  const storage = new MemoryStorage();
  setStorageForTesting(storage);
  const upload = (name, extra) => ({ name, contentType: 'text/plain', sizeBytes: 1, ...extra });
  const folder = (...names) => ({ title: 'T', lang: 'es', kind: 'generated', assets: names.map((name) => upload(name)) });
  for (const path of ['nueva/unlock', 'nueva/unlock.txt', 'nueva/sub/unlock']) put(storage, path, 0);

  // New ones are refused, whichever way they come.
  assert.equal((await issueUploadUrls(storage, 'orphans', [upload('a.txt')])).code, 'slug-invalid');
  assert.equal((await createShare(storage, 'orphans', pageBody('<p>x</p>'))).code, 'slug-invalid');
  assert.match((await issueUploadUrls(storage, 'nueva', [upload('unlock')])).error, /cannot be named/);
  assert.match((await createShare(storage, 'nueva', folder('unlock'))).error, /cannot be named/);
  assert.ok((await createShare(storage, 'nueva', folder('unlock.txt', 'sub/unlock'))).created);
  assert.match((await appendAssets(storage, 'nueva', [upload('unlock')])).error, /cannot be named/);
  assert.match((await replaceShare(storage, 'nueva', folder('unlock.txt', 'unlock'))).error, /cannot be named/);

  // A file already called that can be kept, overwritten and removed.
  await seed(storage, 'vieja', [['unlock', 'x', 'text/plain'], ['a.txt', 'a', 'text/plain']]);
  assert.ok('tokens' in (await issueUploadUrls(storage, 'vieja', [upload('unlock', { overwrite: true })])));
  assert.equal((await replaceShare(storage, 'vieja', folder('unlock', 'a.txt'))).meta.assets.length, 2);
  assert.equal((await removeAsset(storage, 'vieja', 'unlock')).meta.assets.length, 1);

  // So can a share already called "orphans", through the API too.
  await seed(storage, 'orphans', [['a.txt', 'a', 'text/plain']]);
  put(storage, 'orphans/b.txt', 0);
  assert.equal((await appendAssets(storage, 'orphans', [upload('b.txt')])).meta.assets.length, 2);
  assert.equal((await handleGetOrphans(apiRequest('/api/shares/orphans', 'GET', undefined, null))).status, 401);
  assert.equal((await okJson(await handleGetOrphans(apiRequest('/api/shares/orphans', 'GET')))).assets.length, 2);
  assert.equal((await handleDeleteOrphans(apiRequest('/api/shares/orphans', 'DELETE'))).status, 204);
  assert.equal(await storage.getMeta('orphans'), null);
});

/* ------------------------------------------------------------------------------------------ */
/* Two changes at once                                                                         */
/* ------------------------------------------------------------------------------------------ */

test('of two replacements of a file at once, the record describes the one that stayed', async () => {
  const storage = new MemoryStorage();
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
  const { putAsset } = storage;
  // The second replacement happens whole between the bytes of the first and its record.
  storage.putAsset = async (...args) => {
    storage.putAsset = putAsset;
    const written = await putAsset.apply(storage, args);
    await replaceAssetContent(storage, 'docs', 'a.txt', 'second', 'text/markdown');
    return written;
  };
  const first = await replaceAssetContent(storage, 'docs', 'a.txt', 'the first one', 'text/csv');
  const [recorded] = (await storage.getMeta('docs')).assets;
  const stored = await storage.headAsset('docs', 'a.txt');
  assert.deepEqual([recorded.etag, recorded.sizeBytes, recorded.contentType], [stored.etag, 6, 'text/markdown']);
  assert.notEqual(first.fileVersion, contentVersion(stored.etag), 'the first one is told its own version, now stale');
});

test('a sync that loses the record to another write looks at the file again', async () => {
  const storage = new MemoryStorage();
  await seed(storage, 'docs', [['a.txt', 'a', 'text/plain']]);
  await storage.putAsset('docs', 'a.txt', 'uploaded', 'text/plain');
  const { saveMeta } = storage;
  storage.saveMeta = async (...args) => {
    storage.saveMeta = saveMeta;
    await replaceAssetContent(storage, 'docs', 'a.txt', 'newer', 'text/plain');
    return saveMeta.apply(storage, args);
  };
  const synced = await syncAssetFromStorage(storage, 'docs', 'a.txt');
  assert.equal(synced.meta.assets[0].etag, (await storage.headAsset('docs', 'a.txt')).etag);
});

test('a conditional write of bytes that are already there resolves, one of other bytes does not', async () => {
  const storage = new MemoryStorage();
  const { etag } = await storage.putAsset('docs', 'a.txt', 'one', 'text/plain');
  const now = await storage.putAsset('docs', 'a.txt', 'two', 'text/plain');
  for (const condition of [{ ifMatch: etag }, { ifAbsent: true }]) {
    assert.equal((await storage.putAsset('docs', 'a.txt', 'two', 'text/plain', condition)).etag, now.etag);
    await assert.rejects(storage.putAsset('docs', 'a.txt', 'three', 'text/plain', condition), AssetConflictError);
  }
});
