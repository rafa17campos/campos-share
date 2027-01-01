# campos-share

A lightweight Next.js service on Vercel backed by Vercel Blob, serving standalone unlisted share pages and raw files at:

`$SHARE_BASE_URL/<slug>`  
`$SHARE_BASE_URL/<slug>/<filename>`

---

## Architecture & Principles

* **Blob Storage Only (Zero Database)**:
  * Standing constraint: There is no database anywhere (no Postgres, SQLite, Redis, or ORM).
  * Storage is partitioned in Vercel Blob by slug:
    ```text
    <slug>/__meta.json
    <slug>/__page.html       (for kind: "uploaded")
    <slug>/__db.json         (for a page with "database": true; see "Page database")
    <slug>/<asset-filename>
    ```
  * `__meta.json` is the sole source of truth. Link expiry is a timestamp comparison at read time; password protection is a cryptographic hash comparison at read time.
* **Repatriation Escape Hatch**:
  * `@vercel/blob` is imported and used in **exactly one module** (`lib/storage.ts`).
  * The rest of the application interacts with a standard storage interface. Repatriating to AWS S3, MinIO, or a custom object store requires editing only `lib/storage.ts`.
  * Standard Node.js runtime only—no edge-runtime exclusives, no proprietary caching.
* **Direct Client Uploads (Bypassing Function Payload Ceilings)**:
  * Vercel Functions enforce a 4.5 MB payload ceiling (`FUNCTION_PAYLOAD_TOO_LARGE`).
  * Binary assets bypass function bodies entirely: clients request a presigned upload URL (`POST /api/uploads`) and upload directly to Vercel Blob. `POST /api/shares` is called only after assets land.
  * Ceiling for each file is `SHARE_MAX_FILE_MB`, enforced by token constraints.
* **HTTP Caching that survives an update**:
  * A file can be replaced in place and keep its URL, so nothing is cached as immutable. Unprotected, unexpiring shares and files: `public, max-age=0, must-revalidate` with the store's `ETag`; a browser's `If-None-Match` goes through to Blob, which answers `304` without moving the bytes when nothing changed.
  * Files answer a single `Range` of bytes with `206` (or `416`), so a video can be seeked and a download resumed; `If-Range` is honoured, and a request for several ranges gets the whole file.
  * Files without a password carry `Access-Control-Allow-Origin: *`, so the scripts of a page (which has an opaque origin) can `fetch` them, and expose `Accept-Ranges`, `Content-Range` and `ETag`. Protected files never do.
  * Password-protected shares: `private, no-cache`. Shared caches never retain protected content.
  * Expiring shares: `private, max-age=0, must-revalidate`. Evaluated on every request.
  * Every read of `__meta.json` and of file bytes bypasses Blob's CDN cache (`useCache: false`), and every write asks for the shortest cache the store allows. Blob otherwise serves reads from a cache for up to a minute after a delete or an overwrite, which is how a file just deleted read as "already exists" and how a file just added could be dropped by the next write.
* **Template Invariants ("The Validator Ascends into the Template")**:
  * Metadata rules hold by construction: `<html lang="...">` matching content language, non-empty `<title>`, `<meta name="viewport">`, `<meta name="description">`, `<meta name="robots" content="noindex,nofollow">`, and Open Graph tags.
  * `og:image` is generated only for unprotected and unexpiring shares with image assets. Password-protected and expiring shares never publish `og:image` to avoid leaking content to social crawlers.
* **Security & Privacy**:
  * Obscure URLs are **not** access control.
  * Password hashing uses `crypto.scrypt` tuned to ~100ms key derivation time to defeat brute-force guessing without needing serverless state.
  * Requests attempting to unlock non-existent or unprotected slugs run dummy scrypt derivations to guarantee constant execution time and prevent slug probing.
  * Password attempts are rate limited per address and share (10 per 15 minutes, `429`), whether or not the slug exists. The address comes from `X-Forwarded-For` (always set on Vercel); without one, as with a bare `next start`, attempts are not limited rather than sharing one bucket that anyone could exhaust for everyone.
  * Nothing we did not write runs on this origin: an uploaded page and every file that is not a plain picture, audio, video or PDF (`lib/contentType.ts`) are served under `Content-Security-Policy: sandbox allow-scripts allow-forms allow-modals` (opaque origin, no cookies; forms and `alert`/`confirm`/`prompt` work, `localStorage` does not). `allow-same-origin` is never added: this origin also serves OAuth, MCP, `/api` and every share's unlock cookie (`lib/sandbox.ts`). The pages this service renders itself (a folder's page, the password prompt) carry `script-src 'none'`, and markdown links and images are limited to `http`, `https`, `mailto`, `tel` and relative URLs (which start from the note's own folder in the share), judged after decoding character references (`java&#x73;cript:` is refused). A file's content type has to be a single `type/subtype`: a list such as `image/png, text/html` is refused (`400`), because browsers read it as HTML.
  * Successful unlock sets an HTTP-only, `SameSite=Lax`, `Secure` cookie scoped to `Path=/[slug]` signed with `SHARE_COOKIE_SECRET` (never reusing `SHARE_API_TOKEN`). The signature also covers the share's creation time and password hash, so setting, changing or removing the password, or deleting the share and publishing it again under the same slug, ends every earlier unlock.

---

## API Contract (`/api/*`)

All `/api/*` routes require `Authorization: Bearer <SHARE_API_TOKEN>`. Token validation uses constant-time comparison (`crypto.timingSafeEqual`). The one exception is `/api/db/*` (section 11), which also accepts the page token a page with a database carries.

A refusal is `{ "error": "..." }`, for a person to read. That of a write also has a `code` when a caller may want to tell it from others: `slug-invalid` and `password-short` (`400`); `not-found` (`404`); `slug-taken`, `file-taken`, `wrong-kind` (a page where a folder is needed) and `expired` (`409`); and `partly-replaced` (`409` or `500`, section 5).

### 1. `POST /api/uploads`
Issues a presigned upload URL for each file before files move. `PUT` the bytes to `uploadUrl` with the declared `Content-Type`; it works for 15 minutes.
* **Request**:
  ```json
  {
    "slug": "hotel-comparison",
    "files": [
      { "name": "informe.pdf", "contentType": "application/pdf", "sizeBytes": 481920, "overwrite": false }
    ]
  }
  ```
* **Response (`200 OK`)**:
  ```json
  {
    "slug": "hotel-comparison",
    "prefix": "hotel-comparison/",
    "tokens": [
      { "name": "informe.pdf", "pathname": "hotel-comparison/informe.pdf", "uploadUrl": "https://..." }
    ],
    "validUntil": 1789410000000
  }
  ```
* **Errors**: `400` (invalid or reserved slug / missing files / file above `SHARE_MAX_FILE_MB`), `401` (unauthorized), `409` (the slug already holds a file with that name, or is an uploaded page; create never overwrites).
* **File names**: at most 255 characters; no leading or trailing slash; no trailing space; no `..`; none of `\ % ? #`; no segment that is empty, `.` or starts with `__`. `unlock` is taken by the password form (`/<slug>/unlock`), so no new file can have that name. A file recorded with such a name before this rule is not served, but can still be deleted.
* An existing slug accepts new file names: that is how a file joins a share. Upload it, then `PUT /api/shares/{slug}` with the full asset list. The slugs `admin`, `api`, `mcp`, `oauth` and `orphans` are reserved for application routes; a share already called `orphans` keeps working.
* A file declared with `"overwrite": true` may replace one the share already holds, behind the same URL. After the `PUT` to the presigned URL, `PUT /api/shares/{slug}` with the same asset list refreshes its size and `etag` in the record. Assets in API responses carry `etag` and, once replaced, `updatedAt`.
* Wherever an asset is declared (`POST /api/shares`, `PUT /api/shares/{slug}`, `POST /api/shares/{slug}/assets`, `PUT /api/shares/{slug}/assets/{name}`) it may carry `"sha256"`, the lowercase hex SHA-256 of its bytes. The service stores and echoes it, computes it itself for content it writes (MCP `upload_file`, `update_file`), and drops it when a presigned overwrite changes the bytes without restating it, so a digest in the record always describes the current content. Callers use it to know whether bytes are already published.

### 2. `POST /api/shares`
Creates a share record after assets have been uploaded to Blob.
* **Request**:
  ```json
  {
    "slug": "hotel-comparison",
    "title": "Comparativa de hoteles",
    "description": "Precios y ubicación de tres opciones en Lisboa",
    "lang": "es",
    "kind": "generated",
    "html": null,
    "assets": [
      {
        "name": "informe.pdf",
        "originalName": "Informe final (v2).pdf",
        "contentType": "application/pdf"
      }
    ],
    "expiresAt": null,
    "password": null
  }
  ```
  * `password` needs at least 8 characters. One set before this rule keeps working until it is changed.
  * For `kind: "uploaded"`, set `html` to the inline HTML string and omit assets.
  * For `kind: "uploaded"`, `"database": true` gives the page a shared database (section 11). A folder cannot have one (`400`). On `PUT /api/shares/{slug}`, omitting `database` keeps the stored value; `false` turns it off and keeps the data; turning a page into a folder deletes it.
* **Response (`201 Created`)**:
  ```json
  {
    "slug": "hotel-comparison",
    "url": "$SHARE_BASE_URL/hotel-comparison",
    "createdAt": "2026-09-14T18:20:00Z",
    "assets": [
      {
        "name": "informe.pdf",
        "originalName": "Informe final (v2).pdf",
        "contentType": "application/pdf",
        "sizeBytes": 481920,
        "url": "$SHARE_BASE_URL/hotel-comparison/informe.pdf"
      }
    ]
  }
  ```
* **Errors**: `400` (validation failure, or a declared asset does not exist in Blob or was uploaded a day ago or more), `401`, `409` (slug exists).

### 3. `GET /api/shares`
Lists all active shares.
* **Response (`200 OK`)**: Array of share summaries (`slug`, `title`, `description`, `lang`, `kind`, `createdAt`, `url`, `assetCount`, `totalSize`, `isExpired`, `isPasswordProtected`).
* *Note: `passwordHash` is never exposed in API responses.*

### 4. `GET /api/shares/{slug}`
Retrieves full share record and asset URLs.
* **Response (`200 OK`)**: Full share metadata (excluding `passwordHash`).
* **Response (`404 Not Found`)**: If share does not exist.

### 5. `PUT /api/shares/{slug}`
Replaces metadata and asset set for an existing share, pruning obsolete blobs.
* **Request**: Same payload as `POST /api/shares`. Assets uploaded beforehand via `POST /api/uploads`. Omitting `expiresAt` or `password` keeps the stored value.
  * For a page, a password or an earlier expiry is stored before the new document, and the removal of a password or a later expiry after it.
* **Response (`200 OK`)**: Updated share record.
* **Response (`409 Conflict`)**: The share has expired and the request omits `expiresAt`. Send a new date, or `null` to remove the expiry; a replace never drops an expiry unasked. Also, with `"code": "partly-replaced"`, when somebody else changed a page while it was being replaced and the password or expiry sent may have stayed in its record: send both again, because reading it does not tell which password it has.
* **Response (`500`)** with the same `code`: the same, because the store failed halfway.

### 6. `DELETE /api/shares/{slug}`
Deletes `<slug>/__meta.json` and all associated blobs under `<slug>/`.
* **Response (`204 No Content`)**.

### 7. `POST /api/shares/{slug}/assets`
Adds already-uploaded files to a generated share without restating the rest. The caller names only the files that join; the record is updated with a conditional write, so two callers adding at the same time both end up in it.
* **Request**: `{ "assets": [ { "name": "mapa.png", "originalName": "Mapa (v2).png", "contentType": "image/png" } ] }` after the files were `PUT` to their presigned URLs.
* **Response (`200 OK`)**: the full share record, as `GET /api/shares/{slug}`.
* **Errors**: `400` (a declared file is not in storage, or an invalid name), `404` (unknown slug), `409` (a name the share already holds, or the share is an uploaded page).

### 8. `PUT /api/shares/{slug}/assets/{name}`
Brings the record of one file in line with the bytes in storage, after an upload with `"overwrite": true` replaced them. Idempotent.
* **Request**: optional `{ "contentType": "...", "originalName": "..." }`; an empty body keeps both.
* **Response (`200 OK`)**: the full share record with the file's new `sizeBytes`, `etag` and `updatedAt`.
* **Errors**: `404` (unknown slug or file).

### 9. `DELETE /api/shares/{slug}/assets/{name}`
Removes one file and prunes its blob. A generated share must keep at least one file, so removing the last one removes the share.
* **Response (`200 OK`)**: `{ "unpublished": false, "share": { ...full record... } }`, or `{ "unpublished": true, "share": null }` when the share went away.
* **Errors**: `404` (unknown slug or file).

`PUT /api/shares/{slug}` stays the way to change title, language, expiry, password or the whole asset set at once; the three routes above are the atomic way to touch one file. All record writes that start from a read use the store's ETag as a precondition and retry on conflict, so an update never builds on a copy another caller has already replaced.

### 10. `POST /api/shares/orphans`
Deletes what was uploaded and never published. Nothing runs it on a schedule.
* A `<slug>/` prefix without `__meta.json`, once its newest blob is over 24 hours old.
* In a share that exists, files over 24 hours old that its record does not name. `__meta.json` is never touched, nor are the `__page.html` and `__db.json` of a page; in a folder those two are leftovers of an earlier page and go too.
* The file's age and the record are read again right before each deletion, so a file uploaded again or published since it was listed is kept.
* A file that no record names can be published until ten minutes before it is 24 hours old. Those ten minutes keep the sweep away from a file being published. Publishing it later is refused and deletes it, so that it can be uploaded again under the same name.
* **Response (`200 OK`)**: `{ "sweptPrefixes": ["old-upload"], "count": 1, "sweptFiles": ["hotel-comparison/borrador.pdf"] }`; `count` is the number of prefixes.

---

### 11. Page database: `/api/db/{slug}[/{collection}[/{id}]]`
A page published with `"database": true` keeps a small JSON store shared by everyone who opens it, the way a Claude artifact can: a poll, a sign-up sheet, a checklist, a guest book. It is one blob, `<slug>/__db.json`, next to the page; no database server. The page's scripts reach it through `window.shareDb`, injected first in its `<head>`:

```js
await shareDb.collections()                  // [{ name, count }]
await shareDb.list('votos')                  // [{ id, data, createdAt, updatedAt }], oldest first
await shareDb.get('votos', 'ana')            // the document, or null
await shareDb.add('votos', { choice: 'b' })  // the document, with a new random id
await shareDb.set('votos', 'ana', { choice: 'a' })   // create or replace
await shareDb.update('votos', 'ana', { nota: 'x' })  // shallow-merge an object
await shareDb.remove('votos', 'ana')         // whether it existed
```

Failures reject with an `Error` carrying the HTTP `status`. There are no live updates (poll `list`) and no per-visitor identity.

| Method | Path | Does |
|---|---|---|
| `GET` | `/api/db/{slug}` | `{ collections: [{ name, count }] }` |
| `GET` | `/api/db/{slug}/{collection}` | `{ collection, documents: [...] }`, oldest first |
| `GET` | `/api/db/{slug}/{collection}/{id}` | One document; `404` with `"missing": "document"` if absent |
| `POST` | `/api/db/{slug}/{collection}` | Add `{"data": …}` under a random id → `201` |
| `PUT` | `/api/db/{slug}/{collection}/{id}` | Set (create `201` or replace `200`) |
| `PATCH` | `/api/db/{slug}/{collection}/{id}` | Shallow-merge an object into the document, creating it if absent |
| `DELETE` | `/api/db/{slug}/{collection}/{id}` | `{ deleted: true\|false }` |
| `DELETE` | `/api/db/{slug}/{collection}` | Delete the whole collection (owner only) → `{ deleted: <count> }` |

Documents are `{ id, data, createdAt, updatedAt }`; `data` is any JSON value. Collection names match `^[a-z0-9][a-z0-9_-]{0,63}$`, ids `^[A-Za-z0-9_-]{1,128}$` not starting with `__`.

* **Who can call.** The owner, with `SHARE_API_TOKEN`: reads always (also on an expired page, or one whose database was turned off, whose data is kept), writes while the database is on. The page, with a **page token**: an HMAC with `SHARE_COOKIE_SECRET` over the slug, the day it was issued and a fingerprint of the page's creation time and password hash, handed out only inside the page itself (after the expiry check and the password gate) and valid for 8 days. Setting or changing the password, or deleting and recreating the page, invalidates every earlier token (`401`, "reload the page"). Expiry and the `database` flag are checked on every request (`404` for a page token once either says no). Anyone who can open the page can write its data, as with an artifact.
* **CORS.** Uploaded pages are sandboxed (opaque origin, `Origin: null`, no cookies), so the API answers `Access-Control-Allow-Origin: *` without credentials and handles the `OPTIONS` preflight.
* **Concurrency.** Every write reads the blob with its ETag and writes it back with `ifMatch`, retrying on conflict; writes to one page serialise.
* **Limits.** 64 KB per document and 1 MB per page (`413`), 50 collections and 5000 documents per collection (`409`). Requests with a page token are rate limited before any storage is read: 60 writes and 120 reads per minute per address and page, and 300 requests per minute per address across pages (`429` with `Retry-After`), best-effort per instance. A write's body is read before the page is checked, so a page deleted, recreated, expired or switched off while the body was arriving refuses the write.

## MCP server

The service exposes its files as tools to any MCP client at:

`$SHARE_BASE_URL/mcp`

It is a remote, client-agnostic MCP server: Streamable HTTP only (no legacy SSE), stateless so it fits Vercel Functions, serving the **2026-07-28** protocol revision natively and 2025-era clients (those that still send `initialize`) from the same endpoint. It works unchanged with claude.ai custom connectors, Claude Code, ChatGPT Developer Mode, the Gemini app (Spark connected apps), Gemini CLI, MCP Inspector and any other standard client.

Nothing in it is specific to one vendor: no UI widgets, no vendor `_meta`, only tools (no resources or prompts, which some clients ignore).

### The model the tools present

A **folder** is a share and its slug is the `prefix`. A **file** is an asset in it. A **path** is `<prefix>/<filename>`. Every file is public at `$SHARE_BASE_URL/<prefix>/<filename>` and its folder page at `$SHARE_BASE_URL/<prefix>`.

A **page** is the other kind of share (`kind: "uploaded"`): one HTML document served at `$SHARE_BASE_URL/<prefix>` with nothing around it. A page holds no files, so the file tools refuse it and say so; `publish_page` and `update_page` are its two verbs, and `read_file` with the page name returns its HTML.

| Tool | Does | Scope | Annotations |
|---|---|---|---|
| `upload_file` | Publishes inline content (`text` or `base64`, up to **3 MB** decoded) and returns the public URL. Creates the folder or adds to an existing one. Never overwrites. | `files:write` | writes |
| `update_file` | Replaces the content of an existing file (inline, up to **3 MB** decoded) and keeps its URL. With the `version` from `read_file` it refuses to overwrite a change made since that read. | `files:write` | **destructive**, idempotent |
| `create_upload_url` | Returns a presigned `PUT` URL (15 min, bound to content type and size) for files up to `SHARE_MAX_FILE_MB`, plus the URL the file will have. For large files and for clients that can run `curl`. `overwrite: true` replaces an existing file in place. | `files:write` | **destructive** (with `overwrite`) |
| `complete_upload` | Publishes a file uploaded through `create_upload_url`, or refreshes its record after an overwrite. Idempotent. | `files:write` | idempotent |
| `publish_page` | Publishes an HTML document (inline, up to **3 MB**) as a page at `$SHARE_BASE_URL/<prefix>`, optionally behind a `password` (at least 8 characters, no leading or trailing whitespace) and with a future `expires_at`. `database: true` gives it a shared database (`window.shareDb`, section 11). Never overwrites. | `files:write` | writes |
| `update_page` | Replaces the document of an existing page and keeps its URL. Title, description, language, expiry (`expires_at`, empty string to remove) `password` (empty string to remove) and `database` (`false` turns it off and keeps the data) keep their stored value unless restated; an expired page is refused until `expires_at` is given. With the `version` from `read_file` it refuses to overwrite a change made since that read. | `files:write` | **destructive**, idempotent |
| `list_files` | Name, size, date and URL of every file, optionally under a prefix, 50 per page with a cursor, plus every page matching the prefix (not paginated). | `files:read` | read-only |
| `get_file_info` | Details of one file, one folder or one page. | `files:read` | read-only |
| `read_file` | Content of one file, or the HTML of one page, straight from storage (so also when it is password-protected, expired, or the client cannot reach the public URL), up to **3 MB**: UTF-8 text for text types, base64 otherwise. Returns the `version` that `update_page` and `update_file` take. | `files:read` | read-only |
| `delete_file` | Deletes a file, a whole folder, or a page (by its prefix). Deleting the last file deletes its folder. | `files:delete` | **destructive** |
| `read_page_data` | The shared database of a page (`database: true` on `publish_page`/`update_page`): its collections, every document of one collection, or one document. Works on protected and expired pages and on a database turned off. | `files:read` | read-only |
| `write_page_data` | Changes one document of a page's database: `add`, `set`, `update` (shallow merge) or `delete`, with the value as JSON text in `data_json`. `delete` needs `files:delete`. | `files:write` | **destructive** |

Every tool returns readable text and the same data as `structuredContent` with an `outputSchema`, so clients that use either work. The exception is `read_file`, which returns text alone: a header block (`path`, `type`, `content_type`, `encoding`, `size_bytes`, `version`, `url`, one `key: value` per line) and then the content. A host that sees `structuredContent` reads only that, so returning both would mean sending the file twice under a response that Vercel caps at 4.5 MB.

**Editing without losing changes.** `read_file` returns a `version` (the store's ETag, without quotes). Passing it to `update_page` or `update_file` makes the write conditional: if the content changed since the read, nothing is written and the error says to read again. Both return the new `version`, so consecutive edits chain without reading in between. Without `version` they overwrite, as before. Failures come back as tool results with `isError: true` and a message that says what to do (auth, size, duplicate name, missing upload), never as exceptions.

Schemas are the least common denominator every host's function calling accepts: flat objects, basic types, string enums, explicit `required`, a description on every field, no `anyOf`/`oneOf`/`$ref`/`additionalProperties`/`$schema`. `tests/mcp.test.mjs` asserts this on the real `tools/list` output.

**Limits.** Vercel Functions reject request bodies above 4.5 MB, so `upload_file` accepts 3 MB of decoded content and points at `create_upload_url` above that. `publish_page` and `update_page` take the same 3 MB inline, and `read_file` returns up to the same 3 MB (the same ceiling applies to function responses, and base64 adds a third), with no presigned path: a document that large should link to its images, styles and scripts as files of their own. Files go up to `SHARE_MAX_FILE_MB` through the presigned URL, which is the share service's ceiling. Every OAuth artefact (pending request, code, access and refresh token) carries a fingerprint of `MCP_LOGIN_PASSPHRASE_HASH`, so changing the passphrase ends every grant made with the old one, including a code minted a moment before. Tool calls are rate limited per subject (120 per minute per instance), passphrase attempts per address (5 per 15 minutes), login pages for a client known only by its document (30 per minute per address, because each may fetch one), and the token and registration endpoints per address. These counters live in the memory of the running instance; a hard ceiling belongs in the Vercel Firewall. File content and secrets are never logged.

### Environment variables

| Variable | Required | Purpose |
|---|---|---|
| `MCP_OAUTH_SECRET` | yes | Signs every OAuth artefact (client ids, codes, access and refresh tokens). 32+ characters, e.g. `openssl rand -base64 48`. Rotating it logs every client out. |
| `MCP_LOGIN_PASSPHRASE_HASH` | yes | scrypt hash of the passphrase that authorizes clients. Generate with `npm run passphrase:hash`. |
| `MCP_STATIC_TOKEN` | no | Bearer token for terminal clients that cannot run OAuth. Off when empty. 32+ characters. |
| `MCP_STATIC_TOKEN_SCOPES` | no | Scopes of the static token. Default `files:read files:write`, never delete. |
| `MCP_OAUTH_CLIENTS` | no | JSON array of pre-registered clients (`client_id`, `client_secret`, `client_name`, `redirect_uris`) for hosts that take an id and secret instead of registering. |
| `MCP_ALLOWED_ORIGINS` | no | Browser origins allowed on `/mcp`. Default `*`: the endpoint has no ambient authority, every call carries a bearer token. A comma-separated list turns on strict `Origin` validation. |
| `SHARE_DEFAULT_LANG` | no | Language stamped on folders the tools create. Default `es`. |

The share API's own `SHARE_API_TOKEN` is not involved: the tools call `lib/shares.ts` directly, the same module the HTTP API uses.

### Authorization

The MCP endpoint is an OAuth 2.1 resource server and the app is its own authorization server, without a database:

* **Discovery.** `/.well-known/oauth-protected-resource/mcp` (and the root variant) names the authorization server; `/.well-known/oauth-authorization-server` describes it. A request without a token gets `401` with `WWW-Authenticate: Bearer resource_metadata="..."`.
* **Client registration.** Three ways, chosen by the client: Client ID Metadata Documents (an `https` URL as `client_id`, fetched and validated, never from private addresses), Dynamic Client Registration at `/oauth/register` (the `client_id` is the signed registration itself, so nothing is stored), or pre-registered clients from `MCP_OAUTH_CLIENTS`.
* **Flow.** Authorization code with PKCE S256 only, `resource` bound to `$SHARE_BASE_URL/mcp` and copied into the token audience, `iss` in the authorization response. A malformed authorization request is answered with an error page, not a redirect, unless the client is a pre-registered one; once the login page has been shown, the outcome (`access_denied` included) goes to the client's redirect. A cancellation that does not come from that page (by its `Origin`) ends on a page that says so. Access tokens last 1 hour, refresh tokens 30 days from the first grant.
* **Login.** There is one resource owner. `/oauth/authorize` shows which host the access goes to and what it covers, and takes the passphrase; entering it is the consent. Anyone can register a client under any name, so the page says that the name proves nothing: judge by the host, and enter the passphrase only for a connection you have just started. No other site can frame the page. The hash lives in `MCP_LOGIN_PASSPHRASE_HASH` and is checked with scrypt in constant time.
* **Scopes.** `files:read`, `files:write`, `files:delete`. Clients get all three unless they ask for less. Reading covers the content of everything, password-protected and expired pages and page data included; writing covers replacing what exists and changing its password. Each tool checks its scope and answers with a tool error when it is missing.
* **Static token.** With `MCP_STATIC_TOKEN` set, `Authorization: Bearer <token>` is accepted with the scopes in `MCP_STATIC_TOKEN_SCOPES`. Meant for Gemini CLI and scripts; keep it out of shared configs.

Because tokens are stateless, an authorization code is not single-use (its 60-second life and the PKCE verifier bound to it are the protection) and a single refresh token cannot be revoked on its own: rotate `MCP_OAUTH_SECRET` to revoke everything.

### Set it up

```bash
openssl rand -base64 48            # -> MCP_OAUTH_SECRET
npm run passphrase:hash            # prompts, prints -> MCP_LOGIN_PASSPHRASE_HASH
openssl rand -base64 36            # -> MCP_STATIC_TOKEN (optional)
```

Add them in Vercel under **Settings → Environment Variables** and redeploy. The endpoint is live at `$SHARE_BASE_URL/mcp`.

### Try it with MCP Inspector

Run the app locally against in-memory storage (nothing reaches Vercel Blob):

```bash
STORAGE_PROVIDER=memory SHARE_BASE_URL=http://localhost:3000 SHARE_API_TOKEN=dev SHARE_COOKIE_SECRET=dev \
MCP_OAUTH_SECRET=$(openssl rand -base64 48) MCP_LOGIN_PASSPHRASE_HASH="$(npm run -s passphrase:hash -- 'una frase de desarrollo')" \
MCP_STATIC_TOKEN=dev-static-token-0123456789abcdefghij npm run dev
```

Then either:

* **Web UI with the full OAuth flow**: `npm run mcp:inspect`, open the URL it prints, choose transport **Streamable HTTP**, URL `http://localhost:3000/mcp`, click **Connect**. The Inspector discovers the metadata, registers itself, opens the login page; enter the passphrase. List and call the tools from the UI.
* **CLI with the static token**, which also checks schema portability across hosts:

```bash
MCP_STATIC_TOKEN=dev-static-token-0123456789abcdefghij npm run mcp:check
npx -y @modelcontextprotocol/inspector --cli --server-url http://localhost:3000/mcp --transport http \
  --header "Authorization: Bearer dev-static-token-0123456789abcdefghij" \
  --method tools/call --tool-name upload_file \
  --tool-args-json '{"filename":"hola.md","content":"# Hola","encoding":"text"}'
```

Point `MCP_URL` at production to run the same checks there.

### Connect the clients

In every case the server URL is `$SHARE_BASE_URL/mcp`. The host discovers the OAuth endpoints, registers itself, sends you to the login page, and you enter the passphrase once.

**claude.ai (custom connector).** Settings → Connectors → *Add custom connector* → name it and paste the URL → *Add* → *Connect*. The login page opens; enter the passphrase. Free plans allow one custom connector. *Advanced settings* takes a client id and secret if you prefer a pre-registered client from `MCP_OAUTH_CLIENTS` (register `https://claude.ai/api/mcp/auth_callback` as its redirect URI, or whatever URI the connector dialog shows).

**Claude Code.**

```bash
claude mcp add --transport http share https://share.example.com/mcp
claude mcp login share        # or run /mcp inside a session and choose Authenticate
```

For a script or CI, the static token instead of OAuth:

```bash
claude mcp add --transport http share https://share.example.com/mcp \
  --header "Authorization: Bearer $MCP_STATIC_TOKEN"
```

**ChatGPT (Developer Mode).** Needs Plus, Pro, Business, Enterprise or Edu on the web. Settings → Apps → *Advanced settings* → turn on **Developer mode** (on some accounts it sits under Settings → Security and login). Then Settings → Apps → *Create* (or *Add app*): name, the URL, authentication **OAuth**, save. ChatGPT registers itself through its Client ID Metadata Document and opens the login page. Tools without `readOnlyHint` ask for confirmation before each call; `list_files` and `get_file_info` do not.

**Gemini app (Spark connected apps).** Requires a personal Google account, 18+, English, *Keep Activity* on, and setup on the web at gemini.google.com: Settings → Connected apps → *Add custom app* → paste the URL. Gemini registers itself dynamically; if its dialog insists on a client id and secret, add an entry to `MCP_OAUTH_CLIENTS` with the redirect URI the dialog shows and paste those values under *Advanced features*. Google's help notes that it does not support or secure third-party servers; at the time of writing there is an open report of Spark not calling the token endpoint after the login redirect, which nothing on the server side can fix.

**Gemini CLI.** In `~/.gemini/settings.json`:

```json
{
  "mcpServers": {
    "share": {
      "httpUrl": "https://share.example.com/mcp",
      "oauth": { "enabled": true, "authProviderType": "dynamic_discovery" }
    }
  }
}
```

Then `/mcp auth share` inside the CLI. Or with the static token and no browser:

```json
{
  "mcpServers": {
    "share": {
      "httpUrl": "https://share.example.com/mcp",
      "headers": { "Authorization": "Bearer <MCP_STATIC_TOKEN>" }
    }
  }
}
```

**Any other client.** Streamable HTTP to `$SHARE_BASE_URL/mcp`; OAuth discovery does the rest. Clients that cannot run OAuth use the static token in the `Authorization` header.

---

## Owner's panel (`/admin`)

A page to see everything that is published and to upload, replace and delete it from a browser. It is **off unless configured**: without `ADMIN_SESSION_SECRET`, its pages and its API answer `404`. Only its scripts and styles (`/admin/*.js`, `/admin/admin.css`) are still served; they are the public files of this repository.

**It shares no credential with the other doors.** You log in with a passkey only. The MCP passphrase, the MCP tokens and `SHARE_API_TOKEN` do not open the panel, and its session is worth nothing at `/mcp` or `/api`.

### Set it up

1. Set `ADMIN_SESSION_SECRET` (`openssl rand -base64 48`) and deploy.
2. Open `$SHARE_BASE_URL/admin/setup`, create a passkey and copy the value it prints. The page only shows a public key and changes nothing: whoever cannot edit the environment cannot let themselves in.
3. Set `ADMIN_PASSKEYS` to that value and deploy again. `/admin` now answers, and `/admin/setup` asks for a session.

To add a passkey, log in, open `/admin/setup` and replace the variable with the new value, which includes the ones already there. To remove one, delete its entry and deploy: its sessions end with it. If you lose them all, empty `ADMIN_PASSKEYS` and start from step 2.

**A change of either variable counts from the next deployment on.** Earlier deployments keep running with the old values at their own `*.vercel.app` addresses. After removing a passkey or rotating the secret because something leaked, delete them, or keep them behind Vercel's Deployment Protection.

Set both variables for the Production environment only. A passkey belongs to the host of `SHARE_BASE_URL`, so it does not work on preview deployments.

### How it is protected

* **Sessions** last one hour, in a `__Host-` cookie that is `HttpOnly`, `Secure` and `SameSite=Strict`. Nothing is stored, so logging out forgets the cookie in that browser; to end every session at once, rotate `ADMIN_SESSION_SECRET` and deploy.
* **Deleting, overwriting a file and replacing a page** need a passkey signature for that one action, on top of the session. The server checks it. It is for the share as the panel showed it: if it changed meanwhile, nothing is signed and nothing is done. It ends two minutes after it was asked for and with the next change to the share, so it does not work on something published later under the same name. The exception is overwriting a file: what the signature gives is an upload URL to that one file, and the store accepts it for 15 minutes.
* **Deleting everything that has expired** takes one signature, for exactly the shares the dialog lists: if one joins, leaves or changes before the deletion starts, nothing is deleted. One that changes while the others are being deleted stays, as does one whose delete fails, and the panel says how many were left.
* **Replacing a page** sends only what you edited.
* **Writes** must come from the panel's own page: `Origin` has to be exactly `$SHARE_BASE_URL`, because `SameSite` alone lets sibling subdomains through.
* **Scripts** run only with the nonce of each response. `'self'` is not allowed, since uploaded files are served from the same origin.
* **Files** go from the browser to the store through presigned URLs, as everywhere else. A file replaced in place keeps its name and content type.
* **Every login and write**, refused ones included, is logged with the passkey behind it and the status it ended with, never with content. A file uploaded straight to the store shows as the request for its URL.

What it cannot do: a stolen session cannot delete or replace anything, but for up to an hour it can read the list and publish or add files in your name. The passkey's signature counter is not checked (there is nowhere to keep it), and whoever takes over the application itself, or the MCP passphrase, still reaches every share without the panel.

---

## Local Development & Testing

```bash
# Install dependencies
npm install

# Run automated tests (100% offline using in-memory storage)
npm test

# Run Next.js development server
npm run dev

# Run production build
npm run build
```

---

## Deploying to Vercel

1. **Import the repository.** Vercel Dashboard → **Add New → Project** → pick this repository. The framework is detected as **Next.js**; leave Build Command, Output Directory and Root Directory at their defaults.
2. **Create the Blob store.** Project → **Storage** → **Create** → **Blob**, and connect it to the project. That connection is what supplies `BLOB_READ_WRITE_TOKEN`; do not paste the token by hand.
3. **Add the environment variables** under **Settings → Environment Variables**. All of them are read at request time. A required one that is missing is an error, never a fallback default, and so is an `ADMIN_*` one that is weak, reused or malformed. Without the `ADMIN_*` ones, the panel is off.

   | Variable | Required | What it is |
   | --- | --- | --- |
   | `BLOB_READ_WRITE_TOKEN` | yes | Comes from the connected Blob store (step 2). |
   | `SHARE_API_TOKEN` | yes | Bearer token publishing clients send to `/api/*`. |
   | `SHARE_COOKIE_SECRET` | yes | Signs unlock cookies. A distinct secret, never `SHARE_API_TOKEN`. |
   | `SHARE_BASE_URL` | yes | Canonical base URL of the deployment, e.g. `https://share.example.com`. |
   | `SHARE_MAX_FILE_MB` | no | Largest file accepted, in whole MB. The default is in `lib/config.ts`. Downloads stream through a function and count towards the plan's Blob storage and transfer, so mind both before raising it. |
   | `MCP_OAUTH_SECRET` | for `/mcp` | Signs every OAuth artefact. 32+ characters. |
   | `MCP_LOGIN_PASSPHRASE_HASH` | for `/mcp` | `npm run passphrase:hash` output. |
   | `ADMIN_SESSION_SECRET` | for `/admin` | Signs the panel's sessions. 32+ characters, not reused. |
   | `ADMIN_PASSKEYS` | for `/admin` | Public keys printed by `/admin/setup`. |

   The optional MCP settings are listed in `.env.example` and in [MCP server](#mcp-server).
4. **Point `SHARE_BASE_URL` at the domain you will actually share.** Add the custom domain first (**Settings → Domains**), then set the variable to it. Published links, `og:` tags and the OAuth metadata are all built from it, so changing it later invalidates links already handed out.
5. **Deploy** by pushing to `main`, or with **Redeploy** from the dashboard.

### Moving an existing project to a different repository

Keep the project rather than creating a new one: the domain, the Blob store and the environment variables stay with it, so already-published links and any connected MCP client keep working.

1. **Settings → Git → Disconnect.** Deployments, domains and variables are untouched; only auto-deploy stops.
2. Make sure Vercel's GitHub App can see the new repository (GitHub → *Settings → Applications → Vercel → Repository access*).
3. **Settings → Git → Connect Git Repository**, pick the new one, and set the production branch to `main`.
4. Renaming the project changes its generated `*.vercel.app` hostname but not custom domains. If `SHARE_BASE_URL` points at the generated hostname, update both together.

---

## License

MIT. See [LICENSE](LICENSE).
