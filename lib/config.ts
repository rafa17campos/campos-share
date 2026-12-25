/**
 * lib/config.ts
 *
 * Central configuration helpers.
 * Canonical URLs are derived strictly from environment configuration (SHARE_BASE_URL)
 * and never from the incoming Host header, preventing Host header poisoning.
 */

export function getBaseUrl(): string {
  const url = process.env.SHARE_BASE_URL;
  if (!url || url.trim().length === 0) {
    throw new Error(
      'SHARE_BASE_URL environment variable is required and must not be empty. ' +
      'Refusing to run without explicit base URL configuration.'
    );
  }
  return url.trim().replace(/\/+$/, '');
}

/**
 * Largest single upload the service accepts, in MB. The only place the limit is defined: the API, the
 * MCP tools and the panel all ask here, and SHARE_MAX_FILE_MB changes it without touching the code.
 */
export function getMaxFileMb(): number {
  const raw = process.env.SHARE_MAX_FILE_MB?.trim();
  if (!raw) return 20;
  if (!/^[1-9]\d*$/.test(raw)) {
    throw new Error('SHARE_MAX_FILE_MB must be a whole number of megabytes, 1 or more.');
  }
  return Number(raw);
}
