/**
 * lib/text.ts
 *
 * Turns a text asset into the HTML a share page shows inline, so a note or a recipe reads as
 * itself rather than as a download card.
 */

import { Marked } from 'marked';

/** Largest text asset rendered into the page; bigger ones stay a download. */
export const MAX_INLINE_TEXT_BYTES = 256 * 1024;

const MARKDOWN_TYPES = ['text/markdown', 'text/x-markdown'];
const MARKDOWN_EXTENSIONS = ['md', 'markdown', 'mdown'];

const PLAIN_TEXT_TYPES = [
  'text/plain',
  'text/csv',
  'application/json',
  'application/xml',
  'text/xml',
  'application/javascript',
  'text/javascript',
  'application/x-yaml',
  'text/yaml',
];

const PLAIN_TEXT_EXTENSIONS = [
  'txt',
  'csv',
  'json',
  'xml',
  'yml',
  'yaml',
  'js',
  'ts',
  'py',
  'sh',
  'sql',
  'kt',
  'java',
  'css',
  'log',
  'ini',
  'toml',
];

const SAFE_SCHEMES = new Set(['http:', 'https:', 'mailto:', 'tel:']);

/**
 * `href` as the browser will see it, which is not what the markdown source says: marked passes
 * character references through into the attribute (`java&#x73;cript:` reaches the browser as
 * `javascript:`), and browsers drop ASCII whitespace and control characters inside a scheme
 * (`java\tscript:`). Only numeric references and `&amp;` are decoded.
 */
function decodeHref(href: string): string {
  return href
    .replace(/&(?:amp|#(x[0-9a-f]+|[0-9]+));?/gi, (_, n?: string) => {
      if (n === undefined) return '&';
      const code = n[0] === 'x' || n[0] === 'X' ? parseInt(n.slice(1), 16) : parseInt(n, 10);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
    })
    .replace(/[\u0000-\u0020\u007f]/g, '');
}

/**
 * `href` if it is relative or uses a scheme in SAFE_SCHEMES, otherwise "#".
 *
 * Any other reference before the path is refused rather than guessed at, since the named ones a
 * browser knows are too many to list. An `&` that starts none is part of a name, and marked writes it
 * as `&amp;`.
 */
export function safeHref(href: string): string {
  const decoded = decodeHref(href);
  if (/^[^/?#]*&(?:#|\w+;)/.test(decoded)) return '#';
  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(decoded);
  if (!scheme) return href;
  return SAFE_SCHEMES.has(scheme[1].toLowerCase() + ':') ? href : '#';
}

/**
 * A safe `href` read from `base`, the address of the folder its note is in. A link to another site,
 * an absolute path, a query and an anchor stay as they are.
 */
function fromFolder(href: string, base: string): string {
  return /^(?:$|[/\\?#]|[a-z][a-z0-9+.-]*:)/i.test(decodeHref(href)) ? href : `${base}${href}`;
}

function extensionOf(name: string): string {
  const bare = name.split('/').pop() ?? name;
  if (!bare.includes('.')) return '';
  return (bare.split('.').pop() ?? '').toLowerCase();
}

export function isMarkdown(name: string, contentType: string): boolean {
  const ct = contentType.toLowerCase();
  return (
    MARKDOWN_TYPES.some((t) => ct.startsWith(t)) ||
    MARKDOWN_EXTENSIONS.includes(extensionOf(name))
  );
}

export function isPlainText(name: string, contentType: string): boolean {
  const ct = contentType.toLowerCase();
  return (
    PLAIN_TEXT_TYPES.some((t) => ct.startsWith(t)) ||
    ct.startsWith('text/') ||
    PLAIN_TEXT_EXTENSIONS.includes(extensionOf(name))
  );
}

export function isInlineText(name: string, contentType: string, sizeBytes: number): boolean {
  if (sizeBytes > MAX_INLINE_TEXT_BYTES) return false;
  return isMarkdown(name, contentType) || isPlainText(name, contentType);
}

/** `base` is the address relative links and images start from: the note's own folder, ending in "/". */
export function renderMarkdown(source: string, base = ''): string {
  const marked = new Marked({ gfm: true, breaks: false });
  marked.use({
    // Raw HTML inside a source file is dropped rather than passed through: a markdown asset is not an
    // uploaded page, and letting one emit <script> would give it the reach we deliberately took away
    // from pages by sandboxing them.
    renderer: {
      html: () => '',
    },
    // A share page is not sandboxed, so a link or image is limited to schemes that cannot run code:
    // `javascript:` would run on this origin, next to every other share, and `data:` / `vbscript:`
    // and the rest have no business in a note. Anything else becomes an inert "#".
    walkTokens(token) {
      if (token.type === 'link' || token.type === 'image') {
        token.href = fromFolder(safeHref(token.href), base);
      }
    },
  });
  return marked.parse(source, { async: false }) as string;
}
