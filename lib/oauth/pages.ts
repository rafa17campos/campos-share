/**
 * lib/oauth/pages.ts
 *
 * The two pages the authorization server shows a person: the login-and-consent form, and an error
 * that is not sent back to the client because the client or its redirect could not be trusted, or
 * because nobody has approved anything for a client that registered itself. Everything user-controlled is escaped; the pages carry no script.
 */

import { escapeHtml } from '../renderer.ts';
import { isLoopback } from './clients.ts';

const STYLE = `
  :root { color-scheme: light; }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
         background: #f8fafc; color: #0f172a; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  main { background: #fff; border: 1px solid #e2e8f0; border-radius: .75rem; padding: 2rem; width: 100%; max-width: 26rem; box-sizing: border-box; margin: 1rem; }
  h1 { font-size: 1.25rem; margin: 0 0 .5rem; }
  p { color: #475569; line-height: 1.5; margin: .5rem 0; }
  code { background: #f1f5f9; padding: .1rem .3rem; border-radius: .25rem; font-size: .9em; word-break: break-all; }
  ul { padding-left: 1.2rem; color: #475569; }
  label { display: block; font-weight: 600; margin: 1rem 0 .35rem; }
  input[type=password] { width: 100%; box-sizing: border-box; padding: .6rem .7rem; border: 1px solid #cbd5e1; border-radius: .5rem; font-size: 1rem; }
  .actions { display: flex; gap: .5rem; margin-top: 1.25rem; }
  button { flex: 1; padding: .65rem; border-radius: .5rem; border: 1px solid #cbd5e1; background: #fff; font-size: 1rem; cursor: pointer; }
  button.primary { background: #2563eb; border-color: #2563eb; color: #fff; }
  .destination { background: #eff6ff; border: 1px solid #bfdbfe; color: #0f172a; padding: .6rem .8rem; border-radius: .5rem; overflow-wrap: anywhere; }
  .error { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; padding: .6rem .8rem; border-radius: .5rem; }
`;

const SCOPE_TEXT: Record<string, string> = {
  'files:read': 'Read every file and page and the data pages keep, also when protected by a password or expired',
  'files:write': 'Publish files and pages, replace existing ones, set or remove their passwords and expiry, and change the data pages keep',
  'files:delete': 'Delete files, folders, pages and the data pages keep',
};

function page(title: string, body: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>${escapeHtml(title)}</title>
<style>${STYLE}</style>
</head>
<body>
<main>
${body}
</main>
</body>
</html>`;
}

/**
 * Who gets the access, as the owner has to judge it. Anyone can register a client under any name, so
 * the name proves nothing: the only fact is the host the browser is sent to. `URL.host` leaves out
 * a `user@` in front of it and writes look-alike letters as punycode.
 */
function destinationOf(redirectUri: string): string {
  const url = new URL(redirectUri);
  // A pre-registered client may use an app's own scheme (`app:/callback`), which has no host.
  const name = `<strong>${escapeHtml(url.host || redirectUri)}</strong>`;
  return isLoopback(url) ? `an application on this device (${name})` : name;
}

export function renderAuthorizePage(input: {
  action: string;
  clientName: string;
  redirectUri: string;
  scopes: string[];
  requestToken: string;
  error?: string;
}): string {
  const scopeItems = input.scopes
    .map((s) => `<li>${escapeHtml(SCOPE_TEXT[s] ?? s)} <code>${escapeHtml(s)}</code></li>`)
    .join('\n');
  const error = input.error ? `<p class="error">${escapeHtml(input.error)}</p>` : '';
  return page(
    'Authorize access',
    `<h1>Authorize access</h1>
<p class="destination">Access goes to ${destinationOf(input.redirectUri)}</p>
<p>The application calls itself “${escapeHtml(input.clientName)}”. Anyone can use that name, so check the address above. Enter the passphrase only if you have just started this connection yourself and that is where you expect it to go.</p>
<ul>
${scopeItems}
</ul>
${error}
<form method="post" action="${escapeHtml(input.action)}">
  <input type="hidden" name="request" value="${escapeHtml(input.requestToken)}">
  <label for="passphrase">Passphrase</label>
  <input id="passphrase" name="passphrase" type="password" autocomplete="current-password" required autofocus>
  <div class="actions">
    <button type="submit" name="decision" value="deny">Cancel</button>
    <button type="submit" name="decision" value="allow" class="primary">Authorize</button>
  </div>
</form>`
  );
}

export function renderErrorPage(title: string, message: string): string {
  return page(title, `<h1>${escapeHtml(title)}</h1>\n<p>${escapeHtml(message)}</p>`);
}
