// Names, types and sizes of what gets uploaded. The naming rules are the service's: see SLUG_REGEX
// and isValidAssetName in lib/.

export const MAX_FILE_BYTES = 20 * 1024 * 1024;
/** A page travels inside a request body, which the platform cuts at 4.5 MB. */
export const MAX_PAGE_BYTES = 4 * 1024 * 1024;
export const SLUG = /^[a-z0-9]+(-[a-z0-9]+)*$/;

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

/** Text is declared as UTF-8: without it browsers guess, and accents break. */
export function contentTypeOf(file) {
  const type = (TYPES[extensionOf(file.name)] ?? file.type) || 'application/octet-stream';
  return TEXT.test(type) ? `${type}; charset=utf-8` : type;
}

export function slugify(text) {
  return text
    .normalize('NFD')
    .replace(/\p{Mn}+/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/** The name a file is published under, with a number when `taken` already has it. */
export function assetName(filename, taken) {
  const extension = slugify(extensionOf(filename));
  const stem = slugify(extension ? filename.slice(0, filename.lastIndexOf('.')) : filename) || 'file';
  const build = (n) => `${stem}${n > 1 ? `-${n}` : ''}${extension ? `.${extension}` : ''}`;
  let n = 1;
  while (taken.has(build(n))) n += 1;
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
