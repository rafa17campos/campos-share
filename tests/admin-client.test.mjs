// What the panel's scripts decide without a page: names, types, encodings and texts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { MIN_PASSWORD_LENGTH as PANEL_MIN_PASSWORD_LENGTH, NO_NEW_FILE as PANEL_NO_NEW_FILE, assetName, contentTypeOf, decodeHtml, slugify } from '../public/admin/files.js';
import { NO_NEW_FILE, isValidAssetName } from '../lib/shares.ts';
import { MIN_PASSWORD_LENGTH } from '../lib/shareInput.ts';

globalThis.document ??= { documentElement: {} }; // messages.js sets the page's language when it loads
const { MESSAGES } = await import('../public/admin/messages.js');
const { editedFields, passwordChange, upload } = await import('../public/admin/uploads.js');

const latin1 = (text) => Buffer.from(text, 'latin1');
const asBuffer = (bytes) => new Uint8Array(bytes).buffer;

test('names given to uploaded files are ones the service accepts, and never repeat', () => {
  const taken = new Set(['foto.jpg']);
  const names = ['Foto.JPG', 'foto.jpg', 'Año nuevo.txt', '.env', '¿?.pdf', 'sin extension', '../../x.png', 'a%2Fb.txt'].map((n) => assetName(n, taken));
  assert.deepEqual(names.slice(0, 3), ['foto-2.jpg', 'foto-3.jpg', 'ano-nuevo.txt']);
  assert.equal(new Set(names).size, names.length);
  for (const name of names) assert.ok(isValidAssetName(name), name);
  assert.deepEqual(['unlock', 'Unlock', 'unlock.txt'].map((n) => assetName(n, taken)), ['unlock-2', 'unlock-3', 'unlock.txt']);
  assert.equal(slugify('  ¡Ñandú & Cía! '), 'nandu-cia');
});

test('text is declared as UTF-8 only when it is', async () => {
  assert.equal(await contentTypeOf(new File(['año'], 'a.csv')), 'text/csv; charset=utf-8');
  assert.equal(await contentTypeOf(new File([latin1('año')], 'a.csv')), 'text/csv');
  assert.equal(await contentTypeOf(new File([latin1('año')], 'a.png', { type: 'image/png' })), 'image/png');
  assert.equal(await contentTypeOf(new File(['x'], 'raro.zzz')), 'application/octet-stream');
});

test('a page is read in the encoding it was saved in', () => {
  const page = (charset) => `<meta charset="${charset}"><p>año</p>`;
  const cases = {
    'UTF-8': Buffer.from(page('utf-8')),
    'UTF-8 that claims to be something else': Buffer.from(page('iso-8859-1')),
    'Latin-1, declared': latin1(page('iso-8859-1')),
    'Latin-1 that claims to be UTF-8': latin1(page('utf-8')),
    'Latin-1 that claims an encoding nobody knows': latin1(page('klingon')),
    'Latin-1, undeclared': latin1('<p>año</p>'),
    'UTF-16 with its mark': Buffer.from(`﻿${page('utf-16')}`, 'utf16le'),
  };
  for (const [what, bytes] of Object.entries(cases)) assert.match(decodeHtml(asBuffer(bytes)), /<p>año<\/p>/, what);
  const cyrillic = Buffer.concat([Buffer.from('<meta charset=windows-1251>'), Buffer.from([0xcf, 0xf0])]);
  assert.match(decodeHtml(asBuffer(cyrillic)), /Пр$/);
});

test('the panel follows the rules of the service for passwords and names', () => {
  assert.equal(PANEL_NO_NEW_FILE, NO_NEW_FILE);
  assert.equal(PANEL_MIN_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH);
  for (const { errors } of Object.values(MESSAGES)) assert.ok(errors['password-short'].includes(String(MIN_PASSWORD_LENGTH)));
});

test('a password too short is refused before anything is sent', () => {
  for (const typed of ['1', '1234567']) assert.throws(() => passwordChange(typed, false), (err) => Object.values(MESSAGES).some((m) => err.message === m.errors['password-short']));
  assert.deepEqual(passwordChange('12345678', false), { password: '12345678' });
  assert.deepEqual(passwordChange('', false), {});
  assert.deepEqual(passwordChange('1', true), { password: null }, 'the field does not count once the password is being removed');
  // The form builds its record, which calls this, before it uploads.
  const publish = readFileSync('public/admin/panel.js', 'utf8').match(/async function publish\(progress\)[\s\S]*?\n  }\n/)[0];
  assert.ok(publish.indexOf('recordOf(') < publish.indexOf('upload('));
});

test('both languages have every text, and every code the server sends has one', () => {
  const shape = (value) => (typeof value === 'object' ? Object.entries(value).map(([k, v]) => [k, shape(v)]).sort() : `${typeof value} ${value.length && typeof value === 'function' ? value.length : ''}`);
  assert.deepEqual(shape(MESSAGES.es), shape(MESSAGES.en));

  const sources = ['lib/shares.ts', 'lib/shareInput.ts', 'lib/admin/handlers.ts'].map((f) => readFileSync(f, 'utf8')).join('\n');
  const codes = [...sources.matchAll(/code: '([a-z-]+)'|refuse\(\d+, '([a-z-]+)'/g)].map((m) => m[1] ?? m[2]);
  assert.ok(codes.length > 10);
  for (const code of codes) assert.ok(MESSAGES.en.errors[code], code);
});

test('the scripts use only texts that exist, and none is left over', () => {
  const scripts = readdirSync('public/admin').filter((f) => f.endsWith('.js') && f !== 'messages.js');
  const used = new Set(scripts.flatMap((f) => [...readFileSync(`public/admin/${f}`, 'utf8').matchAll(/\bt\.([a-zA-Z0-9]+)/g)].map((m) => m[1])));
  assert.deepEqual([...used].sort(), Object.keys(MESSAGES.en).sort());
});

test('trying an upload again sends only what is missing, and never into a share that exists', async (t) => {
  const puts = [];
  const asked = [];
  let refuse = 'dos.txt';
  t.mock.method(globalThis, 'fetch', async (url, { method, body }) => {
    if (method === 'POST') {
      const request = JSON.parse(body);
      asked.push(request);
      return Response.json({ tokens: request.files.map(({ name }) => ({ name, uploadUrl: `https://store.invalid/${request.slug}/${name}` })) });
    }
    puts.push(url.split('/').slice(3).join('/'));
    return new Response(null, { status: url.endsWith(refuse) ? 400 : 200 });
  });
  const stored = new Set();
  const chosen = ['uno.txt', 'dos.txt'].map((name) => new File([name], name, { lastModified: 1 }));
  const run = (slug) => upload({ slug, chosen, taken: new Set(), stored, newShare: true, progress: () => {} });

  await assert.rejects(run('nueva'), /dos\.txt/);
  refuse = 'none';
  const files = await run('nueva');
  assert.deepEqual(puts, ['nueva/uno.txt', 'nueva/dos.txt', 'nueva/dos.txt']);
  assert.deepEqual(files.map((f) => f.name), ['uno.txt', 'dos.txt'], 'the record names them all');
  assert.ok(asked.every((request) => request.newShare === true));
  await run('nueva');
  assert.equal(puts.length, 3, 'nothing is left to send');
  await run('otra');
  assert.deepEqual(puts.slice(3), ['otra/uno.txt', 'otra/dos.txt'], 'another link is another place');
});

test('only edited fields are sent', () => {
  const shown = { title: 'T', description: ' dos  espacios ', expiresAt: '2099-01-01T10:00' };
  assert.deepEqual(editedFields({ ...shown }, shown), {});
  assert.deepEqual(editedFields({ ...shown, description: '', expiresAt: '' }, shown), { description: null, expiresAt: null });
  assert.deepEqual(editedFields({ title: ' Nuevo ', description: '', expiresAt: '' }), { title: 'Nuevo', description: null, expiresAt: null });
});
