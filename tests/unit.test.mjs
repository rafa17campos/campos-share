import test from 'node:test';
import assert from 'node:assert/strict';
import {
  renderSharePage,
  injectUploadedHtml,
  renderPasswordPrompt,
  escapeHtml,
  formatFileSize,
} from '../lib/renderer.ts';
import {
  hashPassword,
  verifyPassword,
  runDummyPasswordCheck,
  createUnlockCookieValue,
  verifyUnlockCookieValue,
  unlockBinding,
} from '../lib/auth.ts';
import { getBaseUrl, getMaxFileMb } from '../lib/config.ts';
import { hasExpired, validateShareInput } from '../lib/shareInput.ts';

test('escapeHtml properly escapes special characters and preserves Spanish accents', () => {
  const input = '<div class="alojamiento">Habitación en Málaga: 100€ & "desayuno"</div>';
  const escaped = escapeHtml(input);
  assert.ok(!escaped.includes('<div'));
  assert.ok(escaped.includes('&lt;div'));
  assert.ok(escaped.includes('Habitación en Málaga'));
  assert.ok(escaped.includes('&quot;desayuno&quot;'));
  assert.ok(escaped.includes('&amp;'));
});

test('formatFileSize formats bytes correctly', () => {
  assert.equal(formatFileSize(500), '500 B');
  assert.equal(formatFileSize(2048), '2.0 KB');
  assert.equal(formatFileSize(5 * 1024 * 1024), '5.0 MB');
});

test('renderSharePage satisfies all template invariants (ascending validator)', () => {
  const meta = {
    slug: 'hoteles-lisboa',
    title: 'Comparativa de hoteles (Lisboa & Oporto)',
    description: 'Precios, imágenes y ubicación de tres opciones con encanto',
    lang: 'es',
    createdAt: '2026-09-14T18:20:00Z',
    kind: 'generated',
    assets: [
      {
        name: 'hotel-fachada.jpg',
        originalName: 'Hotel Fachada (Lisboa).jpg',
        contentType: 'image/jpeg',
        sizeBytes: 250000,
      },
      {
        name: 'resumen.pdf',
        originalName: 'Resumen precios.pdf',
        contentType: 'application/pdf',
        sizeBytes: 150000,
      },
    ],
  };

  const html = renderSharePage(meta, 'https://share.example.invalid');

  // Invariants
  assert.ok(html.includes('<!DOCTYPE html>'));
  assert.ok(html.includes('<html lang="es">'));
  assert.ok(html.includes('<meta charset="UTF-8">'));
  assert.ok(html.includes('<meta name="viewport" content="width=device-width, initial-scale=1.0">'));
  assert.ok(html.includes('<meta name="robots" content="noindex,nofollow">'));
  assert.ok(html.includes('<meta name="description" content="Precios, imágenes y ubicación de tres opciones con encanto">'));
  assert.ok(html.includes('<title>Comparativa de hoteles (Lisboa &amp; Oporto)</title>'));
  assert.ok(html.includes('<meta property="og:title" content="Comparativa de hoteles (Lisboa &amp; Oporto)">'));
  assert.ok(html.includes('<meta property="og:description" content="Precios, imágenes y ubicación de tres opciones con encanto">'));
  assert.ok(html.includes('<meta property="og:type" content="website">'));

  // og:image is present for unexpired, unprotected share with an image
  assert.ok(
    html.includes(
      '<meta property="og:image" content="https://share.example.invalid/hoteles-lisboa/hotel-fachada.jpg">'
    )
  );

  // Spanish accents preserved
  assert.ok(html.includes('imágenes'));
  assert.ok(html.includes('ubicación'));
});

test('renderSharePage NEVER includes og:image when password-protected', () => {
  const meta = {
    slug: 'secret-share',
    title: 'Protected share',
    description: 'Secret confidential files',
    lang: 'en',
    createdAt: '2026-09-14T18:20:00Z',
    kind: 'generated',
    passwordHash: 'scrypt$dummy',
    assets: [
      {
        name: 'secret.png',
        originalName: 'secret.png',
        contentType: 'image/png',
        sizeBytes: 1000,
      },
    ],
  };

  const html = renderSharePage(meta, 'https://share.example.invalid');
  assert.ok(!html.includes('og:image'));
});

test('renderSharePage NEVER includes og:image when expiring', () => {
  const meta = {
    slug: 'expiring-share',
    title: 'Expiring share',
    description: 'Temporary files',
    lang: 'en',
    createdAt: '2026-09-14T18:20:00Z',
    kind: 'generated',
    expiresAt: '2026-09-20T00:00:00Z',
    assets: [
      {
        name: 'temp.png',
        originalName: 'temp.png',
        contentType: 'image/png',
        sizeBytes: 1000,
      },
    ],
  };

  const html = renderSharePage(meta, 'https://share.example.invalid');
  assert.ok(!html.includes('og:image'));
});

test('injectUploadedHtml injects missing required tags', () => {
  const rawHtml = `<!DOCTYPE html><html><head><title>Original</title></head><body><h1>Hello</h1></body></html>`;
  const meta = {
    slug: 'uploaded-test',
    title: 'Uploaded title',
    description: 'Uploaded description',
    lang: 'es',
    createdAt: '2026-09-14T18:20:00Z',
    kind: 'uploaded',
    assets: [],
  };

  const result = injectUploadedHtml(rawHtml, meta);
  assert.ok(result.includes('lang="es"'));
  assert.ok(result.includes('<meta name="robots" content="noindex,nofollow">'));
  assert.ok(result.includes('<meta name="viewport" content="width=device-width, initial-scale=1.0">'));
  assert.ok(result.includes('<meta name="description" content="Uploaded description">'));
  assert.ok(result.includes('<meta property="og:title" content="Uploaded title">'));
});

test('a page without a <head> gets one after its doctype', () => {
  const meta = { slug: 'p', title: 'T', lang: 'es', createdAt: '2026-09-14T18:20:00Z', kind: 'uploaded', assets: [] };
  for (const [raw, start] of [
    ['<!DOCTYPE html><html><body>x</body></html>', '<!DOCTYPE html><html lang="es"><head>'],
    ['\ufeff\n<!-- a --><!doctype html>\n<!-- b -->\n<HTML lang="en" class="c"><body>x', '\ufeff\n<!-- a --><!doctype html>\n<!-- b -->\n<HTML lang="en" class="c"><head>'],
    ['<!DOCTYPE html>\n<p>x</p>', '<!DOCTYPE html>\n<head>'],
    ['<p>x</p>', '<head>'],
  ]) {
    const result = injectUploadedHtml(raw, meta);
    assert.ok(result.startsWith(start), result.slice(0, 120));
    assert.ok(result.includes('<title>T</title>'));
    assert.equal(result.match(/<head>/g).length, 1);
  }
});

test('what a page needs goes inside its head, whatever its tags carry', () => {
  const meta = { slug: 'p', title: 'T', lang: 'es', createdAt: '2026-09-14T18:20:00Z', kind: 'uploaded', assets: [] };
  for (const [raw, start] of [
    // A ">" inside a quoted attribute does not end the tag.
    ['<!DOCTYPE html><html data-a="x>y"><body>x', '<!DOCTYPE html><html lang="es" data-a="x>y"><head>'],
    [`<html class='[&>p]:m-0' lang=en><head class="a>b"><meta charset=utf-8></head>`, `<html class='[&>p]:m-0' lang=en><head class="a>b">\n`],
    ['<html data-b = "x>y" ><body>x', '<html lang="es" data-b = "x>y" ><head>'],
    // Nor does a quote that opens no value hide one.
    [`<html data-a=it's><body>x`, `<html lang="es" data-a=it's><head>`],
    // `lang` inside another name or value is not the language.
    ['<html data-lang="x" title=" lang=y"><body>x', '<html lang="es" data-lang="x" title=" lang=y"><head>'],
    ['<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\n<html xmlns="http://www.w3.org/1999/xhtml"><head>x', '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\n<html lang="es" xmlns="http://www.w3.org/1999/xhtml"><head>\n'],
    // Neither a comment nor a tag that starts alike is one of them.
    ['<!-- <html><head> --><!doctype html><header>x</header>', '<!-- <html><head> --><!doctype html><head>'],
    ['<!--[if lt IE 9]><html class="ie"><![endif]--><!--[if gt IE 8]><!--><html><!--<![endif]--><head>x', '<!--[if lt IE 9]><html class="ie"><![endif]--><!--[if gt IE 8]><!--><html lang="es"><!--<![endif]--><head>\n'],
    ['<!doctype html><p>a</p><script>"<head>"</script>', '<!doctype html><head>'],
    ['<html data-a="never closed', '<head>'],
    ['<!-- closed the other way --!><html><head>x', '<!-- closed the other way --!><html lang="es"><head>\n'],
  ]) {
    const result = injectUploadedHtml(raw, meta);
    assert.ok(result.startsWith(start), `${raw}\n${result.slice(0, 260)}`);
    assert.ok(result.slice(start.length - 1).trimStart().startsWith(start.endsWith('\n') ? '<meta name="robots"' : '>\n  <meta name="robots"'), result.slice(0, 260));
    assert.equal(result.match(/<title>T<\/title>/g).length, 1);
  }
});

test('a page keeps the meta tags it has, however they are written', () => {
  const meta = { slug: 'p', title: 'T', description: 'D', lang: 'es', createdAt: '2026-09-14T18:20:00Z', kind: 'uploaded', assets: [] };
  const count = (head, tag) => injectUploadedHtml(`<html><head>${head}</head>`, meta).split(tag).length - 1;
  for (const [key, value] of [['name', 'robots'], ['name', 'viewport'], ['name', 'description'], ['property', 'og:title'], ['property', 'og:description'], ['property', 'og:type']]) {
    const added = `<meta ${key}="${value}" content=`;
    assert.equal(count('', added), 1, value);
    for (const own of [
      `<meta content="a > b" ${key}='${value}'>`,
      `<meta content='a < b'${key}="${value}"/>`,
      `<META\n content="<meta " ${key.toUpperCase()} = "${value.toUpperCase()}">`,
      `<meta charset=utf-8><meta content=x ${key}="${value}">`,
    ]) assert.equal(count(own, added), 0, own);
    // Saying it is not being it.
    for (const other of [`<meta content="${key}='${value}'">`, `<meta content=" ${key}='${value}'">`, `<meta data-${key}="${value}">`, `<metadata ${key}="${value}">`]) assert.equal(count(other, added), 1, other);
  }
});

test('a page made to be slow to scan is not', () => {
  const meta = { slug: 'p', title: 'T', lang: 'es', createdAt: '2026-09-14T18:20:00Z', kind: 'uploaded', assets: [] };
  const n = 200_000;
  for (const raw of ['<!--'.repeat(n), '<!--x>'.repeat(n), '<!---->'.repeat(n), '<html '.repeat(n), `<html ${'a="'.repeat(n)}`, `<html ${`a='"' `.repeat(n)}`, '<html>' + '<head '.repeat(n), ' '.repeat(n) + '<'.repeat(n),
    '<meta '.repeat(n), '<meta name='.repeat(n), `<meta ${'name '.repeat(n)}`, `<meta ${'name='.repeat(n)}>`, `<meta ${`name='"' `.repeat(n)}>`, `<meta ${'a="'.repeat(n)}`, `<meta name${' '.repeat(n)}>`, '<meta name="x">'.repeat(n), '<title'.repeat(n), '<!x'.repeat(n), `<html ${'lang '.repeat(n)}>`]) {
    const started = performance.now();
    injectUploadedHtml(raw, meta);
    assert.ok(performance.now() - started < 1000, raw.slice(0, 12));
  }
});

test('a comment never closed is the rest of the page', () => {
  const meta = { slug: 'p', title: 'T', lang: 'es', createdAt: '2026-09-14T18:20:00Z', kind: 'uploaded', assets: [] };
  const raw = '<!doctype html><!-- a > <html><head>x';
  assert.ok(injectUploadedHtml(raw, meta).startsWith(`${raw}<head>`));
});

test('renderPasswordPrompt renders accessible form with action to slug unlock', () => {
  const html = renderPasswordPrompt('mi-viaje', false);
  assert.ok(html.includes('action="/mi-viaje/unlock"'));
  assert.ok(html.includes('type="password"'));
  assert.ok(html.includes('noindex,nofollow'));
});

test('Password hashing and verification with scrypt', async () => {
  const password = 'miSuperPassword123!_áñ';
  const hash = await hashPassword(password);

  assert.ok(hash.startsWith('scrypt$N=32768$r=8$p=1$'));
  const isValid = await verifyPassword(password, hash);
  assert.equal(isValid, true);

  const isInvalid = await verifyPassword('wrong_password', hash);
  assert.equal(isInvalid, false);
});

test('runDummyPasswordCheck executes without error', async () => {
  await runDummyPasswordCheck();
});

test('Unlock cookie creation and verification', () => {
  process.env.SHARE_COOKIE_SECRET = 'test-secret-key-1234567890';
  const slug = 'viaje-oporto';
  const share = { createdAt: '2026-11-01T10:00:00.000Z', passwordHash: 'scrypt$N=32768$r=8$p=1$aa$bb' };
  const binding = unlockBinding(share);
  const cookie = createUnlockCookieValue(slug, binding);

  assert.ok(verifyUnlockCookieValue(cookie, slug, binding));
  // Wrong slug fails
  assert.equal(verifyUnlockCookieValue(cookie, 'otro-slug', binding), false);
  // Tampered cookie fails
  assert.equal(verifyUnlockCookieValue(cookie + 'x', slug, binding), false);
  // A password set, changed or removed since the unlock fails
  assert.equal(verifyUnlockCookieValue(cookie, slug, unlockBinding({ ...share, passwordHash: 'scrypt$N=32768$r=8$p=1$cc$dd' })), false);
  assert.equal(verifyUnlockCookieValue(cookie, slug, unlockBinding({ ...share, passwordHash: null })), false);
  // The same slug deleted and created again fails
  assert.equal(verifyUnlockCookieValue(cookie, slug, unlockBinding({ ...share, createdAt: '2026-11-02T10:00:00.000Z' })), false);
  // A cookie in the format issued before the binding existed fails
  assert.equal(verifyUnlockCookieValue(`${slug}:${Date.now()}:${'a'.repeat(64)}`, slug, binding), false);
});

test('Missing SHARE_COOKIE_SECRET throws immediately without fallback', () => {
  const originalSecret = process.env.SHARE_COOKIE_SECRET;
  delete process.env.SHARE_COOKIE_SECRET;
  try {
    assert.throws(() => createUnlockCookieValue('test-slug', 'b'), {
      message: /SHARE_COOKIE_SECRET environment variable is required/,
    });
    assert.throws(
      () => verifyUnlockCookieValue(`test-slug:${Date.now()}:${'a'.repeat(64)}`, 'test-slug', 'b'),
      { message: /SHARE_COOKIE_SECRET environment variable is required/ }
    );
  } finally {
    process.env.SHARE_COOKIE_SECRET = originalSecret;
  }
});

test('Missing SHARE_BASE_URL throws immediately without fallback', () => {
  const originalBaseUrl = process.env.SHARE_BASE_URL;
  delete process.env.SHARE_BASE_URL;
  try {
    assert.throws(() => getBaseUrl(), {
      message: /SHARE_BASE_URL environment variable is required/,
    });
  } finally {
    process.env.SHARE_BASE_URL = originalBaseUrl;
  }
});

test('Configured SHARE_BASE_URL returns normalized base URL', () => {
  const originalBaseUrl = process.env.SHARE_BASE_URL;
  process.env.SHARE_BASE_URL = 'https://share.custom.domain///';
  try {
    assert.equal(getBaseUrl(), 'https://share.custom.domain');
  } finally {
    process.env.SHARE_BASE_URL = originalBaseUrl;
  }
});

test('SHARE_MAX_FILE_MB sets the file limit, has a default, and fails when malformed', () => {
  const original = process.env.SHARE_MAX_FILE_MB;
  try {
    delete process.env.SHARE_MAX_FILE_MB;
    assert.ok(getMaxFileMb() > 0);
    process.env.SHARE_MAX_FILE_MB = '250';
    assert.equal(getMaxFileMb(), 250);
    for (const bad of ['0', '-5', '1.5', '250MB', 'lots']) {
      process.env.SHARE_MAX_FILE_MB = bad;
      assert.throws(() => getMaxFileMb(), /SHARE_MAX_FILE_MB/, bad);
    }
  } finally {
    if (original === undefined) delete process.env.SHARE_MAX_FILE_MB;
    else process.env.SHARE_MAX_FILE_MB = original;
  }
});

const storageWithAsset = {
  headAsset: async () => ({ exists: true, size: 12, contentType: 'text/plain' }),
};

function uploadedBody(extra) {
  return { title: 'T', lang: 'es', kind: 'uploaded', html: '<p>x</p>', ...extra };
}

test('hasExpired treats a date it cannot read as expired, not as no expiry', () => {
  assert.equal(hasExpired('not a date'), true);
  assert.equal(hasExpired('2026-13-45T99:99:99Z'), true);
});

test('hasExpired says no when there is no expiry at all', () => {
  assert.equal(hasExpired(null), false);
  assert.equal(hasExpired(undefined), false);
  assert.equal(hasExpired(''), false);
});

test('hasExpired compares against the instant it is given', () => {
  const at = '2026-01-01T00:00:00.000Z';
  assert.equal(hasExpired(at, Date.parse('2025-12-31T23:59:59Z')), false);
  assert.equal(hasExpired(at, Date.parse('2026-01-01T00:00:01Z')), true);
});

test('validateShareInput refuses an expiresAt that is not a date', async () => {
  const result = await validateShareInput('s', uploadedBody({ expiresAt: 'mañana' }), storageWithAsset);
  assert.ok('error' in result);
  assert.equal(result.status, 400);
  assert.match(result.error, /expiresAt/);
});

test('validateShareInput refuses an expiresAt that is not a string', async () => {
  const result = await validateShareInput('s', uploadedBody({ expiresAt: 1767225600000 }), storageWithAsset);
  assert.ok('error' in result);
  assert.equal(result.status, 400);
});

test('validateShareInput normalises a readable expiresAt to a canonical instant', async () => {
  const result = await validateShareInput(
    's',
    uploadedBody({ expiresAt: '2026-01-01T12:00:00+01:00' }),
    storageWithAsset
  );
  assert.ok(!('error' in result));
  assert.equal(result.expiresAt, '2026-01-01T11:00:00.000Z');
});

test('validateShareInput keeps apart "leave it alone" and "clear it"', async () => {
  const absent = await validateShareInput('s', uploadedBody({}), storageWithAsset);
  assert.ok(!('error' in absent));
  assert.equal(absent.expiresAt, undefined);
  assert.equal(absent.password, undefined);

  const cleared = await validateShareInput(
    's',
    uploadedBody({ expiresAt: null, password: '' }),
    storageWithAsset
  );
  assert.ok(!('error' in cleared));
  assert.equal(cleared.expiresAt, null);
  assert.equal(cleared.password, null);
});

test('validateShareInput refuses a password that is not a string', async () => {
  const result = await validateShareInput('s', uploadedBody({ password: 1234 }), storageWithAsset);
  assert.ok('error' in result);
  assert.equal(result.status, 400);
  assert.match(result.error, /password/);
});

test('validateShareInput passes a real password through untouched, unhashed', async () => {
  const result = await validateShareInput('s', uploadedBody({ password: 'ábrete sésamo' }), storageWithAsset);
  assert.ok(!('error' in result));
  assert.equal(result.password, 'ábrete sésamo');
});
