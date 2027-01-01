import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import http from 'node:http';

process.env.SHARE_COOKIE_SECRET = 'cookie-secret-test-abc123';
process.env.SHARE_BASE_URL = 'https://share.example.invalid';
process.env.VERCEL_BLOB_API_URL = 'https://blob-api.test/api/blob';
process.env.VERCEL_BLOB_RETRIES = '0';

import { AssetConflictError, VercelBlobStorage, MetaConflictError, setStorageForTesting } from '../lib/storage.ts';
import { GET as handleStreamAsset } from '../app/[slug]/[...filename]/route.ts';
import { appendAssets, createShare, removeAsset, replaceShare, sweepOrphans } from '../lib/shares.ts';
import { PAGE_DB_ASSET_NAME, listDocuments, writeDocument, deleteDocument } from '../lib/pageDb.ts';

const STORE = 'store123';
const TOKEN = `vercel_blob_rw_${STORE}_secret`;
/** What the fake Blob should get wrong next. */
const faults = { loseNextPutAnswer: false, ignoreRange: false };

/**
 * Enough of Vercel Blob to run VercelBlobStorage against: the API (head, put with ifMatch and
 * allowOverwrite) and the private download host behind its CDN, served by a local HTTP server that
 * every SDK request is redirected to. The CDN behaves as the real one does in production: a download
 * above 1 KB is compressed unless identity was asked for, and then it has no usable Content-Length and
 * its ETag is the blob's made weak, which no conditional write accepts. ETags follow content (MD5, as
 * S3-style stores do), so repeated bytes repeat the ETag.
 */
async function fakeBlob() {
  const blobs = new Map();
  const counts = { head: 0, get: 0, put: 0, conflicts: 0 };
  const etagOf = (data) => `"${createHash('md5').update(data).digest('hex')}"`;
  const json = (res, status, body) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  };

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    const host = req.headers['x-orig-host'];
    const url = new URL(req.url, 'http://local');

    if (host === 'blob-api.test' && req.method === 'GET') {
      const pathname = url.searchParams.get('url');
      if (pathname === null) {
        // A listing, two blobs per page.
        const from = Number(url.searchParams.get('cursor') ?? 0);
        const all = [...blobs].filter(([name]) => name.startsWith(url.searchParams.get('prefix') ?? '')).map(([name, blob]) => ({ url: `https://${STORE}.private.blob.vercel-storage.com/${name}`, downloadUrl: '', pathname: name, size: blob.data.length, uploadedAt: new Date(blob.uploadedAt).toISOString(), etag: blob.etag }));
        return json(res, 200, { blobs: all.slice(from, from + 2), hasMore: from + 2 < all.length, cursor: String(from + 2) });
      }
      counts.head++;
      const blob = blobs.get(pathname);
      if (!blob) return json(res, 404, { error: { code: 'not_found', message: 'The requested blob does not exist' } });
      return json(res, 200, {
        url: `https://${STORE}.private.blob.vercel-storage.com/${pathname}`,
        downloadUrl: '',
        pathname,
        size: blob.data.length,
        contentType: blob.contentType,
        contentDisposition: '',
        cacheControl: '',
        uploadedAt: new Date(blob.uploadedAt).toISOString(),
        etag: blob.etag,
      });
    }
    if (host === 'blob-api.test' && req.method === 'POST' && url.pathname.endsWith('/delete')) {
      const { urls } = JSON.parse(body);
      const ifMatch = req.headers['x-if-match'];
      for (const target of urls) {
        const name = target.replace(/^https:\/\/[^/]+\//, '');
        if (ifMatch && blobs.get(name)?.etag !== ifMatch) return json(res, 412, { error: { code: 'precondition_failed', message: 'ETag mismatch' } });
        blobs.delete(name);
      }
      return json(res, 200, {});
    }
    if (host === 'blob-api.test' && req.method === 'PUT') {
      counts.put++;
      const pathname = url.searchParams.get('pathname');
      const current = blobs.get(pathname);
      const ifMatch = req.headers['x-if-match'];
      if (ifMatch && (!current || current.etag !== ifMatch)) {
        counts.conflicts++;
        return json(res, 412, { error: { code: 'precondition_failed', message: 'ETag mismatch' } });
      }
      if (current && req.headers['x-allow-overwrite'] !== '1') {
        return json(res, 400, { error: { code: 'bad_request', message: 'This blob already exists' } });
      }
      const blob = { data: body, contentType: req.headers['x-content-type'] || 'application/octet-stream', etag: etagOf(body), uploadedAt: Date.now() };
      blobs.set(pathname, blob);
      if (faults.loseNextPutAnswer) {
        faults.loseNextPutAnswer = false;
        // What the SDK's retry is told: the file is no longer the one it was going to replace.
        if (ifMatch) return json(res, 412, { error: { code: 'precondition_failed', message: 'ETag mismatch' } });
        return json(res, 400, { error: { code: 'bad_request', message: 'This blob already exists' } });
      }
      return json(res, 200, { url: '', downloadUrl: '', pathname, contentType: blob.contentType, contentDisposition: '', etag: blob.etag });
    }
    if (host === `${STORE}.private.blob.vercel-storage.com` && req.method === 'GET') {
      counts.get++;
      const blob = blobs.get(decodeURIComponent(url.pathname.slice(1)));
      if (!blob) {
        res.writeHead(404);
        return res.end('not found');
      }
      const big = blob.data.length > 1000;
      const identity = String(req.headers['accept-encoding'] ?? '').includes('identity');
      const headers = { etag: big && !identity ? `W/${blob.etag}` : blob.etag, 'content-type': blob.contentType };
      const range = !faults.ignoreRange && req.headers.range?.match(/^bytes=(\d*)-(\d*)$/);
      if (range) {
        const total = blob.data.length;
        const first = range[1] ? Number(range[1]) : Math.max(0, total - Number(range[2]));
        const last = range[1] && range[2] ? Math.min(Number(range[2]), total - 1) : total - 1;
        if (first > last) {
          res.writeHead(416, { 'content-range': `bytes */${total}` });
          return res.end();
        }
        const part = blob.data.subarray(first, last + 1);
        res.writeHead(206, { ...headers, 'content-length': String(part.length), 'content-range': `bytes ${first}-${last}/${total}` });
        return res.end(part);
      }
      if (big && !identity) headers['transfer-encoding'] = 'chunked';
      else headers['content-length'] = String(blob.data.length);
      res.writeHead(200, headers);
      return res.end(blob.data);
    }
    // Fail the test loudly without echoing the request back.
    console.error('fake Blob got an unexpected request', req.method, host, url.pathname);
    res.writeHead(500, { 'content-type': 'text/plain' });
    res.end('unexpected request');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const local = `http://127.0.0.1:${server.address().port}`;

  /** Sends every request to the local server, telling it which host it was meant for. */
  const redirect = (input, init) => {
    const url = new URL(input);
    const headers = new Headers(init?.headers);
    headers.set('x-orig-host', url.host);
    return realFetch(`${local}${url.pathname}${url.search}`, { ...init, headers });
  };
  const close = () => new Promise((resolve) => server.close(resolve).closeAllConnections());
  return { redirect, blobs, counts, close };
}

const realFetch = globalThis.fetch;
let current;
async function useFakeBlob() {
  current = await fakeBlob();
  globalThis.fetch = current.redirect;
  return current;
}
test.afterEach(async () => {
  globalThis.fetch = realFetch;
  await current?.close();
  current = undefined;
});

test('page database writes keep working against Blob once the store is served compressed', async () => {
  const fake = await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  await storage.saveMeta('lista', { slug: 'lista', title: 'L', lang: 'es', createdAt: new Date().toISOString(), kind: 'uploaded', assets: [], database: true });

  for (let i = 0; i < 15; i++) {
    const r = await writeDocument(storage, 'lista', 'items', 'add', undefined, { name: `cosa ${i}`, nota: 'x'.repeat(50) });
    assert.equal(r.created, true, `write ${i}: ${JSON.stringify(r)}`);
  }
  assert.ok(fake.blobs.get(`lista/${PAGE_DB_ASSET_NAME}`).data.length > 1000, 'past the size the CDN compresses');
  assert.equal(fake.counts.conflicts, 0, 'no write was refused for a stale ETag');
  assert.equal((await listDocuments(storage, 'lista', 'items')).length, 15);

  // A burst of simultaneous removals, as a page clearing its list does, all land.
  const docs = await listDocuments(storage, 'lista', 'items');
  const results = await Promise.all(docs.slice(0, 6).map((d) => deleteDocument(storage, 'lista', 'items', d.id)));
  assert.ok(results.every((r) => r.deleted === true), JSON.stringify(results));
  assert.equal((await listDocuments(storage, 'lista', 'items')).length, 9);
});

test('record writes keep working against Blob once the record is served compressed', async () => {
  const fake = await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  const assets = [];
  for (let i = 0; i < 8; i++) {
    const name = `archivo-con-un-nombre-largo-${i}.txt`;
    await storage.putAsset('carpeta', name, `contenido ${i}`, 'text/plain');
    assets.push({ name, originalName: name, contentType: 'text/plain', sizeBytes: 11 });
  }
  await storage.saveMeta('carpeta', { slug: 'carpeta', title: 'C', lang: 'es', createdAt: new Date().toISOString(), kind: 'generated', assets });
  assert.ok(fake.blobs.get('carpeta/__meta.json').data.length > 1000);

  await storage.putAsset('carpeta', 'nuevo.txt', 'hola', 'text/plain');
  const appended = await appendAssets(storage, 'carpeta', [{ name: 'nuevo.txt', contentType: 'text/plain' }]);
  assert.ok(!('error' in appended), JSON.stringify(appended));
  assert.equal((await storage.getMeta('carpeta')).assets.length, 9);
  assert.equal(fake.counts.conflicts, 0);
});

test('every record save writes new bytes, so its ETag never comes back', async () => {
  const fake = await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  const meta = { slug: 'mismo', title: 'M', lang: 'es', createdAt: '2026-11-10T00:00:00.000Z', kind: 'uploaded', assets: [] };
  await storage.saveMeta('mismo', meta);
  const first = fake.blobs.get('mismo/__meta.json').etag;
  await storage.saveMeta('mismo', meta);
  assert.notEqual(fake.blobs.get('mismo/__meta.json').etag, first, 'the same record saved twice gets a new ETag');

  // And a conditional save with the ETag from before the other save is refused.
  const stale = await storage.readMeta('mismo');
  await storage.saveMeta('mismo', meta);
  await assert.rejects(storage.saveMeta('mismo', meta, { ifMatch: stale.etag }), MetaConflictError);
});

test('assets are downloaded uncompressed, so their size and ETag are the blob\'s', async () => {
  const fake = await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  const body = 'línea de texto\n'.repeat(200);
  await storage.putAsset('docs', 'nota.md', body, 'text/markdown');
  const read = await storage.getAsset('docs', 'nota.md');
  assert.equal(read.size, Buffer.byteLength(body), 'Content-Length is the real size');
  assert.equal(await new Response(read.stream).text(), body);
});

test('a create-only save refuses a slug that has a record, and recognises its own after a retry', async () => {
  await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  const meta = { slug: 'uno', title: 'primero', lang: 'es', createdAt: '2026-12-24T00:00:00.000Z', kind: 'uploaded', assets: [] };
  await storage.saveMeta('uno', meta, { ifAbsent: true });
  await assert.rejects(storage.saveMeta('uno', { ...meta, title: 'segundo' }, { ifAbsent: true }), MetaConflictError);
  assert.equal((await storage.getMeta('uno')).title, 'primero');

  // The SDK retries: the first attempt was stored, its answer got lost, the second one says "exists".
  faults.loseNextPutAnswer = true;
  await storage.saveMeta('dos', { ...meta, slug: 'dos' }, { ifAbsent: true });
  assert.equal((await storage.getMeta('dos')).title, 'primero');
});

test('the size of every page comes from the listing, whatever its length', async () => {
  const fake = await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  for (const [i, slug] of ['uno', 'dos', 'tres'].entries()) {
    await storage.putAsset(slug, '__page.html', 'x'.repeat(i + 1), 'text/html');
    await storage.putAsset(slug, 'otro.txt', 'xxxxxxxx', 'text/plain');
  }
  assert.deepEqual([...(await storage.sizesOf('__page.html'))], [['uno', 1], ['dos', 2], ['tres', 3]]);
  assert.equal(fake.counts.head, 0, 'no request per page');
});

test('deleting a share deletes all of it and nothing of the ones that start like it', async () => {
  const fake = await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  for (const path of ['uno/a.txt', 'uno/b.txt', 'uno/c/d.txt', 'uno-dos/a.txt', 'dos/uno/a.txt']) {
    const [slug, ...name] = path.split('/');
    await storage.putAsset(slug, name.join('/'), 'x', 'text/plain');
  }
  await storage.deleteShare('uno');
  assert.deepEqual([...fake.blobs.keys()], ['uno-dos/a.txt', 'dos/uno/a.txt']);
});

test('a create-only file whose answer got lost is stored, not refused; another one is refused', async () => {
  await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  faults.loseNextPutAnswer = true;
  const { etag, size } = await storage.putAsset('docs', 'a.txt', 'uno', 'text/plain', { ifAbsent: true });
  assert.equal(size, 3);
  assert.equal(etag, (await storage.headAsset('docs', 'a.txt')).etag);
  await assert.rejects(storage.putAsset('docs', 'a.txt', 'dos', 'text/plain', { ifAbsent: true }), AssetConflictError);
});

test('a page whose answer got lost is published, over a leftover one too', async () => {
  const fake = await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  await storage.putAsset('pagina', '__page.html', 'resto', 'text/html');
  const { putAsset } = storage;
  storage.putAsset = async (...args) => {
    await putAsset.apply(storage, args);
    storage.putAsset = putAsset;
    return putAsset.apply(storage, args); // what the SDK's retry does: the ETag is no longer the leftover's
  };
  assert.ok((await createShare(storage, 'pagina', { title: 'T', lang: 'es', kind: 'uploaded', html: '<p>nueva</p>' })).created);
  assert.equal(String(fake.blobs.get('pagina/__page.html').data), '<p>nueva</p>');
});

test('a file is deleted only while it is the one that was stored', async () => {
  const fake = await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  const { etag } = await storage.putAsset('docs', 'a.txt', 'uno', 'text/plain');
  await storage.putAsset('docs', 'a.txt', 'dos', 'text/plain');
  await storage.deleteAssetAt('docs', 'a.txt', etag);
  assert.equal(String(fake.blobs.get('docs/a.txt').data), 'dos');
  await storage.deleteAssetAt('docs', 'a.txt', (await storage.headAsset('docs', 'a.txt')).etag);
  assert.ok(!fake.blobs.has('docs/a.txt'));
});

test('an upload URL allows the bare type, which is what the store compares', async (t) => {
  t.mock.method(globalThis, 'fetch', async (_url, init) => {
    const { pathname, operations, validUntil } = JSON.parse(init.body);
    const claims = { storeId: STORE, ownerId: 'o', pathname, operations, validUntil, iat: Date.now() };
    return Response.json({ delegationToken: `${Buffer.from(JSON.stringify(claims)).toString('base64url')}.sig`, clientSigningToken: 'k' });
  });
  const files = [{ name: 'a.txt', contentType: 'text/plain; charset=utf-8', sizeBytes: 1 }];
  const { tokens } = await new VercelBlobStorage(TOKEN).createUploadTokens('docs', files);
  assert.equal(new URL(tokens[0].uploadUrl).searchParams.get('vercel-blob-allowed-content-types'), 'text/plain');
});

test('a range of a file comes back as that part of it, and a store that ignores it sends it whole', async () => {
  await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  setStorageForTesting(storage);
  const body = Buffer.from(Array.from({ length: 3000 }, (_, i) => i % 251));
  await storage.putAsset('docs', 'clip.mp4', body, 'video/mp4');
  await storage.saveMeta('docs', { slug: 'docs', title: 'D', lang: 'es', createdAt: new Date().toISOString(), kind: 'generated', assets: [{ name: 'clip.mp4', originalName: 'clip.mp4', contentType: 'video/mp4', sizeBytes: 3000 }] });
  const ask = async (range, headers) => {
    const res = await handleStreamAsset(new Request('https://share.example.invalid/docs/clip.mp4', { headers: { range, ...headers } }), { params: Promise.resolve({ slug: 'docs', filename: ['clip.mp4'] }) });
    return [res.status, res.headers.get('content-range'), res.headers.get('content-length'), Buffer.from(await res.arrayBuffer())];
  };
  assert.deepEqual(await ask('bytes=1000-1999'), [206, 'bytes 1000-1999/3000', '1000', body.subarray(1000, 2000)]);
  assert.deepEqual(await ask('bytes=-10'), [206, 'bytes 2990-2999/3000', '10', body.subarray(2990)]);
  assert.deepEqual(await ask('bytes=3000-'), [416, 'bytes */3000', null, Buffer.alloc(0)]);
  const { etag } = await storage.headAsset('docs', 'clip.mp4');
  assert.deepEqual(await ask('bytes=1000-1999', { 'if-range': etag }), [206, 'bytes 1000-1999/3000', '1000', body.subarray(1000, 2000)]);
  for (const other of [`W/${etag}`, '"another"']) assert.deepEqual(await ask('bytes=1000-1999', { 'if-range': other }), [200, null, '3000', body], other);
  faults.ignoreRange = true;
  try {
    assert.deepEqual(await ask('bytes=1000-1999'), [200, null, '3000', body]);
  } finally {
    faults.ignoreRange = false;
  }
});

test('the sweep reads ages from the listing and deletes only the file it listed', async () => {
  const fake = await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  const day = 24 * 60 * 60 * 1000;
  for (const name of ['old.txt', 'named.txt', 'recent.txt', 'again.txt']) await storage.putAsset('docs', name, name, 'text/plain');
  for (const name of ['a.txt', 'b.txt', 'c.txt']) await storage.putAsset('nadie', name, name, 'text/plain');
  await storage.saveMeta('docs', { slug: 'docs', title: 'D', lang: 'es', createdAt: new Date().toISOString(), kind: 'generated', assets: [{ name: 'named.txt', originalName: 'named.txt', contentType: 'text/plain', sizeBytes: 9 }] });
  for (const [path, blob] of fake.blobs) if (path !== 'docs/recent.txt') blob.uploadedAt = Date.now() - 2 * day;
  const { listFiles } = storage;
  storage.listFiles = async () => {
    const files = await listFiles.call(storage);
    await storage.putAsset('docs', 'again.txt', 'again.txt', 'text/plain'); // the same bytes, so the same ETag
    return files;
  };
  assert.deepEqual(await sweepOrphans(storage), { prefixes: ['nadie'], files: ['docs/old.txt'] });
  assert.deepEqual([...fake.blobs.keys()].sort(), ['docs/__meta.json', 'docs/again.txt', 'docs/named.txt', 'docs/recent.txt']);
});

test('a conditional write whose answer got lost is done, not a conflict', async () => {
  const fake = await useFakeBlob();
  const storage = new VercelBlobStorage(TOKEN);
  const file = (name) => ({ name, contentType: 'text/plain' });
  for (const name of ['a.txt', 'b.txt']) await storage.putAsset('docs', name, name, 'text/plain');
  await createShare(storage, 'docs', { title: 'D', lang: 'es', kind: 'generated', assets: [file('a.txt')] });

  faults.loseNextPutAnswer = true;
  const appended = await appendAssets(storage, 'docs', [file('b.txt')]);
  assert.deepEqual(appended.meta?.assets.map((a) => a.name), ['a.txt', 'b.txt'], JSON.stringify(appended));
  faults.loseNextPutAnswer = true;
  const removed = await removeAsset(storage, 'docs', 'b.txt');
  assert.equal(removed.meta?.assets.length, 1, JSON.stringify(removed));
  assert.ok(!fake.blobs.has('docs/b.txt'));

  await createShare(storage, 'lista', { title: 'L', lang: 'es', kind: 'uploaded', html: '<p>x</p>', database: true });
  faults.loseNextPutAnswer = true;
  assert.equal((await writeDocument(storage, 'lista', 'items', 'add', undefined, 1)).created, true);
  assert.equal((await listDocuments(storage, 'lista', 'items')).length, 1);

  // The save after one whose answer got lost builds on it: the ETag found then is the record's.
  const conflicts = fake.counts.conflicts;
  faults.loseNextPutAnswer = true;
  const replaced = await replaceShare(storage, 'lista', { title: 'L', lang: 'es', kind: 'uploaded', html: '<p>y</p>', password: 'a new password' });
  assert.ok(replaced.meta?.passwordHash, JSON.stringify(replaced));
  assert.equal(fake.counts.conflicts, conflicts);

  // One that somebody else won is still a conflict.
  const { etag } = await storage.headAsset('docs', 'a.txt');
  await storage.putAsset('docs', 'a.txt', 'theirs', 'text/plain');
  await assert.rejects(storage.putAsset('docs', 'a.txt', 'mine', 'text/plain', { ifMatch: etag }), AssetConflictError);
});
