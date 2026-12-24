// What the panel's scripts decide without a page: names, types, encodings and texts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { assetName, contentTypeOf, decodeHtml, slugify } from '../public/admin/files.js';
import { isValidAssetName } from '../lib/shares.ts';

globalThis.document ??= { documentElement: {} }; // messages.js sets the page's language when it loads
const { MESSAGES } = await import('../public/admin/messages.js');

const latin1 = (text) => Buffer.from(text, 'latin1');
const asBuffer = (bytes) => new Uint8Array(bytes).buffer;

test('names given to uploaded files are ones the service accepts, and never repeat', () => {
  const taken = new Set(['foto.jpg']);
  const names = ['Foto.JPG', 'foto.jpg', 'Año nuevo.txt', '.env', '¿?.pdf', 'sin extension', '../../x.png', 'a%2Fb.txt'].map((n) => assetName(n, taken));
  assert.deepEqual(names.slice(0, 3), ['foto-2.jpg', 'foto-3.jpg', 'ano-nuevo.txt']);
  assert.equal(new Set(names).size, names.length);
  for (const name of names) assert.ok(isValidAssetName(name), name);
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
