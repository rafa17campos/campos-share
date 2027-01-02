// Sending files to the store, and the fields of the publish form to the server.

import { Problem, api } from './common.js';
import { MIN_PASSWORD_LENGTH, assetName, contentTypeOf } from './files.js';
import { t } from './messages.js';

/**
 * Uploads new files straight to the store and returns how to name them in the record. `stored`
 * remembers what already arrived, because the store refuses the same name twice: trying again after
 * a failure uploads only what is missing.
 */
export async function upload({ slug, chosen, taken, stored, newShare = false, progress }) {
  const files = [];
  for (const file of chosen) {
    const name = assetName(file.name, taken);
    const mark = [slug, name, file.name, file.size, file.lastModified].join('/');
    files.push({ file, name, mark, originalName: file.name, contentType: await contentTypeOf(file) });
  }
  const missing = files.filter(({ mark }) => !stored.has(mark));
  if (missing.length > 0) {
    const { tokens } = await api('POST', 'uploads', {
      slug,
      newShare,
      files: missing.map(({ file, name, contentType }) => ({ name, contentType, sizeBytes: file.size })),
    });
    for (const [i, { file, name, mark, contentType }] of missing.entries()) {
      progress(t.uploading(i + 1, missing.length));
      await put(tokens.find((token) => token.name === name).uploadUrl, file, contentType);
      stored.add(mark);
    }
  }
  return files.map(({ name, originalName, contentType }) => ({ name, originalName, contentType }));
}

export async function put(url, file, contentType) {
  const res = await fetch(url, { method: 'PUT', headers: { 'Content-Type': contentType }, body: file }).catch(() => null);
  if (!res) throw new Problem(t.unreachable);
  if (!res.ok) throw new Problem(t.uploadRefused(file.name));
}

const TO_RECORD = {
  title: (value) => value.trim(),
  description: (value) => value.trim() || null,
  expiresAt: (value) => (value ? new Date(value).toISOString() : null),
};

/**
 * The part of a record that was typed. `values` and `shown` are what the inputs hold now and what
 * they held at first: a field nobody touched is left out, so the server keeps its own.
 */
export function editedFields(values, shown = {}) {
  const edited = Object.keys(TO_RECORD).filter((field) => values[field] !== shown[field]);
  return Object.fromEntries(edited.map((field) => [field, TO_RECORD[field](values[field])]));
}

/** What the record gets from the password field: a new one, null to remove it, or nothing when it was left empty. */
export function passwordChange(typed, remove) {
  if (remove) return { password: null };
  if (!typed) return {};
  if (typed.length < MIN_PASSWORD_LENGTH) throw new Problem(t.errors['password-short']);
  return { password: typed };
}
