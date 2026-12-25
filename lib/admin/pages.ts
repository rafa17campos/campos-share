/**
 * lib/admin/pages.ts
 *
 * The HTML of the panel: three empty shells the scripts under `public/admin/` fill in.
 *
 * Uploaded files are served from this same origin, a `.js` among them, so `script-src 'self'` would
 * let markup injected here run one. Scripts and styles are allowed by a nonce fresh on every
 * response instead (the modules they import inherit it), and nothing else is.
 */

import crypto from 'node:crypto';
import { getMaxFileMb } from '../config.ts';
import { escapeHtml } from '../renderer.ts';
import { UPLOAD_ENDPOINT } from '../storage.ts';
import { getAdminSite, type AdminPasskey } from './config.ts';

/** Headers of everything under `/admin`, pages and answers alike. */
export const ADMIN_HEADERS: Record<string, string> = {
  'Cache-Control': 'no-store',
  'X-Robots-Tag': 'noindex, nofollow',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'same-origin',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

export type AdminPage = 'login' | 'panel' | 'setup';

export function adminPageResponse(page: AdminPage, passkeys: AdminPasskey[]): Response {
  const nonce = crypto.randomBytes(16).toString('base64');
  const { rpId } = getAdminSite();
  // Public keys only, and only the setup page needs them, to print the variable with the new one added.
  const configured =
    page === 'setup' ? JSON.stringify(passkeys.map(({ id, name, publicKey }) => ({ id, name, publicKey }))) : '[]';
  const script = page === 'setup' ? 'setup.js' : page === 'login' ? 'login.js' : 'panel.js';
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>${escapeHtml(rpId)}</title>
<link rel="stylesheet" href="/admin/admin.css" nonce="${nonce}">
<script type="module" src="/admin/${script}" nonce="${nonce}"></script>
</head>
<body data-host="${escapeHtml(rpId)}" data-max-file-mb="${getMaxFileMb()}" data-passkeys="${escapeHtml(configured)}">
<noscript>JavaScript is required.</noscript>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: {
      ...ADMIN_HEADERS,
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': [
        "default-src 'none'",
        `script-src 'nonce-${nonce}'`,
        `style-src 'nonce-${nonce}'`,
        `connect-src 'self' ${UPLOAD_ENDPOINT}`,
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
      ].join('; '),
    },
  });
}
