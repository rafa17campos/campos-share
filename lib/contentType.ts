/**
 * lib/contentType.ts
 *
 * Which content types the service stores, and how a file of each one is served. Files are content
 * we did not write on an origin that also has logins and cookies, so the question is never "is this
 * type dangerous?" but "is it known to be harmless?": anything else goes in the sandbox.
 */

const TOKEN = "[A-Za-z0-9!#$&^_.+-]+";
const SINGLE_TYPE = new RegExp(`^${TOKEN}/${TOKEN}([ \\t]*;[ \\t]*${TOKEN}=(${TOKEN}|"[^",;\\\\\\x00-\\x1f\\x7f-\\uffff]*"))*[ \\t]*;?$`);
const MAX_LENGTH = 200;

/**
 * Exactly one `type/subtype`, with optional parameters. A list is refused because browsers read
 * `image/png, text/html` as HTML while anything that looks at its beginning sees a picture. Printable
 * ASCII only, since it goes in a header.
 */
export function isValidContentType(value: unknown): value is string {
  return typeof value === 'string' && value.length <= MAX_LENGTH && SINGLE_TYPE.test(value.trim());
}

/**
 * Types a browser shows without running anything in this origin, and that a sandbox would break: a
 * PDF does not open in one, and media in a protected share could not send its unlock cookie.
 */
const HARMLESS = /^(application\/pdf|image\/(png|jpeg|gif|webp|avif|bmp|x-icon|vnd\.microsoft\.icon)|(audio|video)\/[a-z0-9.-]+)$/;

/** How to serve a file recorded with `declared`. An unusable type becomes a plain download. */
export function servingOf(declared: string): { contentType: string; sandboxed: boolean } {
  if (!isValidContentType(declared)) return { contentType: 'application/octet-stream', sandboxed: true };
  const contentType = declared.trim();
  return { contentType, sandboxed: !HARMLESS.test(contentType.split(';')[0].trim().toLowerCase()) };
}
