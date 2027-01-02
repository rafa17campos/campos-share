// Names, types and sizes of what gets uploaded. The rules are the service's: see SLUG_REGEX,
// isValidAssetName, MIN_PASSWORD_LENGTH and NO_NEW_FILE in lib/.

/** A page travels inside a request body, which the platform cuts at 4.5 MB. */
export const MAX_PAGE_BYTES = 4 * 1024 * 1024;
export const SLUG = /^[a-z0-9]+(-[a-z0-9]+)*$/;
export const MIN_PASSWORD_LENGTH = 8;
/** No new file can have this name. */
export const NO_NEW_FILE = 'unlock';

const TYPES = {
  csv: 'text/csv',
  htm: 'text/html',
  html: 'text/html',
  json: 'application/json',
  markdown: 'text/markdown',
  md: 'text/markdown',
  txt: 'text/plain',
  yaml: 'application/x-yaml',
  yml: 'application/x-yaml',
};
const TEXT = /^(text\/|application\/(json|xml|x-yaml)$)/;

export const extensionOf = (name) => (name.includes('.') ? name.split('.').pop().toLowerCase() : '');

function decodeAs(label, bytes) {
  try {
    return new TextDecoder(label, { fatal: true }).decode(bytes);
  } catch {
    return null; // not that encoding, or not one the browser knows
  }
}

export const isUtf8 = async (file) => decodeAs('utf-8', await file.arrayBuffer()) !== null;

/** Text is declared as UTF-8 when it is: undeclared, browsers guess and accents break; wrongly declared, they break too. */
export async function contentTypeOf(file) {
  const type = (TYPES[extensionOf(file.name)] ?? file.type) || 'application/octet-stream';
  return TEXT.test(type) && (await isUtf8(file)) ? `${type}; charset=utf-8` : type;
}

/**
 * The text of an HTML file, which is published as UTF-8 whatever it was saved as. The order is the
 * browser's (byte order mark, then the declared charset), except that valid UTF-8 always wins.
 */
export function decodeHtml(buffer) {
  const bytes = new Uint8Array(buffer);
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder('utf-16le').decode(bytes);
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder('utf-16be').decode(bytes);
  const utf8 = decodeAs('utf-8', bytes);
  if (utf8 !== null) return utf8;
  const head = new TextDecoder('windows-1252').decode(bytes.subarray(0, 1024));
  const declared = head.match(/<meta[^>]+charset\s*=\s*["']?\s*([\w-]+)/i)?.[1] ?? '';
  // A declaration readable as plain bytes cannot be true if it says UTF-16.
  const text = /^utf-?16/i.test(declared) ? null : decodeAs(declared, bytes);
  return text ?? new TextDecoder('windows-1252').decode(bytes);
}

export function slugify(text) {
  return text
    .normalize('NFD')
    .replace(/\p{Mn}+/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/** The name a file is published under, with a number when `taken` or the service itself has it. */
export function assetName(filename, taken) {
  const extension = slugify(extensionOf(filename));
  const stem = slugify(extension ? filename.slice(0, filename.lastIndexOf('.')) : filename) || 'file';
  const build = (n) => `${stem}${n > 1 ? `-${n}` : ''}${extension ? `.${extension}` : ''}`;
  let n = 1;
  while (taken.has(build(n)) || build(n) === NO_NEW_FILE) n += 1;
  taken.add(build(n));
  return build(n);
}

export function formatSize(bytes, language) {
  const units = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  let value = bytes;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return `${value.toLocaleString(language, { maximumFractionDigits: i === 0 ? 0 : 1 })} ${units[i]}`;
}

/** Title, description and language an HTML document declares about itself. The document is inert: nothing in it runs. */
export function readPage(html) {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  return {
    title: doc.title.trim(),
    description: doc.querySelector('meta[name="description" i]')?.getAttribute('content')?.trim() ?? '',
    lang: doc.documentElement.lang.trim(),
  };
}
