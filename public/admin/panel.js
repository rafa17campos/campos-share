// The owner's panel: every share, and uploading, replacing and deleting them.

import { Problem, api, copyText, el, usePasskey, wordingOf } from './common.js';
import {
  MAX_FILE_BYTES,
  MAX_PAGE_BYTES,
  SLUG,
  assetName,
  contentTypeOf,
  decodeHtml,
  extensionOf,
  formatSize,
  isUtf8,
  readPage,
  slugify,
} from './files.js';
import { language, t } from './messages.js';

let shares = [];
const open = new Set();

const size = (bytes) => formatSize(bytes, language);
const day = (iso) => new Date(iso).toLocaleDateString(language, { day: 'numeric', month: 'short', year: 'numeric' });
const pathOf = (...parts) => parts.map(encodeURIComponent).join('/');

/* ---------------------------------------------------------------------------------- Layout --- */

const search = el('input', { type: 'search', placeholder: t.search, 'aria-label': t.search, oninput: render });
const sort = el(
  'select',
  { 'aria-label': t.sort, onchange: render },
  el('option', { value: 'recent' }, t.sortRecent),
  el('option', { value: 'size' }, t.sortSize),
  el('option', { value: 'expiry' }, t.sortExpiry),
  el('option', { value: 'title' }, t.sortTitle)
);
const total = el('p', { class: 'muted' });
const list = el('ul', { class: 'shares' });
const outdated = el(
  'p',
  { class: 'outdated', role: 'alert', hidden: true },
  el('span', { class: 'error' }),
  el('button', { type: 'button', onclick: load }, t.retry)
);
const notice = el('p', { class: 'notice', role: 'status' });

document.body.append(
  el(
    'header',
    {},
    el('h1', {}, document.body.dataset.host),
    el('button', { type: 'button', class: 'primary', onclick: () => shareDialog() }, t.newShare),
    el('button', { type: 'button', onclick: logout }, t.logout)
  ),
  el('main', {}, el('div', { class: 'tools' }, search, sort), outdated, total, list),
  notice
);

let noticeTimer;
function say(text, failed = false) {
  clearTimeout(noticeTimer);
  notice.textContent = text;
  notice.classList.toggle('failed', failed);
  noticeTimer = setTimeout(() => (notice.textContent = ''), failed ? 8000 : 3000);
}

async function logout() {
  await api('POST', 'logout', {}).catch(() => {});
  location.reload();
}

let loads = 0;
/** Never throws: a list that could not be refreshed says so until it is. */
async function load() {
  const mine = (loads += 1);
  let problem = '';
  let fresh = shares;
  try {
    fresh = await api('GET', 'shares');
  } catch (err) {
    problem = `${t.outdated} ${wordingOf(err)}`;
  }
  if (mine !== loads) return; // a later refresh is on its way
  shares = fresh;
  outdated.hidden = !problem;
  outdated.firstChild.textContent = problem;
  render();
}

/** Opens a dialog about a share as it is now, not as it was when the list was loaded. */
async function withFresh(share, openDialog) {
  try {
    openDialog(await api('GET', pathOf('shares', share.slug)));
  } catch (err) {
    say(wordingOf(err), true);
    await load();
  }
}

/* ------------------------------------------------------------------------------------ List --- */

const ORDER = {
  recent: (a, b) => b.createdAt.localeCompare(a.createdAt),
  size: (a, b) => b.sizeBytes - a.sizeBytes,
  // The next to expire first; what never does, last.
  expiry: (a, b) => (a.expiresAt ?? '9').localeCompare(b.expiresAt ?? '9'),
  title: (a, b) => a.title.localeCompare(b.title, language),
};

function matches(share, words) {
  const text = [share.title, share.slug, share.description, ...share.assets.map((a) => a.originalName)].join(' ');
  const plain = slugify(text);
  return words.every((word) => plain.includes(word));
}

/** Rendering replaces the buttons, so the focus goes back to the one with the same key. */
function focusOn(key) {
  const target = key && [...list.querySelectorAll('[data-key]')].find((b) => b.dataset.key === key);
  if (target) target.focus();
  return Boolean(target);
}

/** A button of the list. `about` tells it apart from the same button of the other rows. */
function action(name, label, about, key, onclick, props = {}) {
  return el('button', { type: 'button', 'aria-label': `${label}: ${about}`, 'data-key': `${name}:${key}`, onclick, ...props }, label);
}

function render() {
  const focused = document.activeElement?.dataset.key;
  const words = slugify(search.value).split('-').filter(Boolean);
  const found = shares.filter((s) => matches(s, words)).sort(ORDER[sort.value]);
  total.textContent = t.total(found.length, size(found.reduce((sum, s) => sum + s.sizeBytes, 0)));
  list.replaceChildren(
    ...(found.length ? found.map(row) : [el('li', { class: 'muted' }, shares.length ? t.noMatch : t.empty)])
  );
  focusOn(focused);
}

function row(share) {
  const isPage = share.kind === 'uploaded';
  const button = (name, label, onclick, props) => action(name, label, share.title, share.slug, onclick, props);
  const about = [isPage ? t.page : t.files(share.assetCount), size(share.sizeBytes), day(share.createdAt)];
  return el(
    'li',
    { class: share.isExpired ? 'share expired' : 'share' },
    el(
      'div',
      { class: 'what' },
      el('a', { href: share.url, target: '_blank', rel: 'noopener noreferrer' }, share.title),
      el('p', { class: 'muted' }, `/${share.slug} · ${about.join(' · ')}`),
      el(
        'p',
        { class: 'badges' },
        share.isExpired && el('span', { class: 'badge bad' }, t.expired),
        share.expiresAt && !share.isExpired && el('span', { class: 'badge' }, t.expires(day(share.expiresAt))),
        share.isPasswordProtected && el('span', { class: 'badge' }, t.protected),
        share.hasDatabase && el('span', { class: 'badge' }, t.database)
      )
    ),
    el(
      'div',
      { class: 'actions' },
      button('copy', t.copy, () => copy(share.url)),
      isPage && button('replace', t.replace, () => withFresh(share, replacePageDialog)),
      !isPage && button('files', t.more, () => toggle(share), { 'aria-expanded': String(open.has(share.slug)) }),
      button('delete', t.delete, () => withFresh(share, removeShare), { class: 'danger' })
    ),
    open.has(share.slug) && !isPage && files(share)
  );
}

function toggle(share) {
  if (!open.delete(share.slug)) open.add(share.slug);
  render();
}

function files(share) {
  return el(
    'ul',
    { class: 'files' },
    share.assets.map((asset) => {
      const button = (name, label, onclick, props) =>
        action(name, label, asset.originalName, `${share.slug}/${asset.name}`, onclick, props);
      return el(
        'li',
        {},
        el(
          'div',
          { class: 'what' },
          el('a', { href: asset.url, target: '_blank', rel: 'noopener noreferrer' }, asset.originalName),
          el('p', { class: 'muted' }, `${asset.name} · ${size(asset.sizeBytes)}`)
        ),
        el(
          'div',
          { class: 'actions' },
          button('copy', t.copy, () => copy(asset.url)),
          button('replace', t.replace, () => replaceFileDialog(share, asset)),
          button('delete', t.delete, () => withFresh(share, (now) => removeFile(now, asset)), { class: 'danger' })
        )
      );
    }),
    el('li', {}, action('add', t.add, share.title, share.slug, () => withFresh(share, addFilesDialog)))
  );
}

async function copy(url) {
  if (await copyText(url)) say(t.copied);
  else say(t.copyFailed, true);
}

/* --------------------------------------------------------------------------------- Dialogs --- */

/**
 * A modal with a form. `work` gets a function that shows progress; the dialog stays open, with the
 * reason, when it throws, and closes when it does not. A failure often means the list is behind, so
 * closing after one refreshes it.
 */
function dialog({ title, content, submit, danger = false, work }) {
  const problem = el('p', { class: 'error', role: 'alert' });
  const progress = el('p', { class: 'muted', role: 'status' });
  const accept = el('button', { class: danger ? 'danger solid' : 'primary' }, submit);
  const heading = el('h2', { id: 'dialog-title' }, title);
  const opener = document.activeElement?.dataset.key;
  let busy = false;
  let failed = false;
  const box = el(
    'dialog',
    {
      'aria-labelledby': heading.id,
      oncancel: (e) => busy && e.preventDefault(),
      onclose: () => {
        box.remove();
        if (document.activeElement === document.body && !focusOn(opener)) search.focus();
        if (failed) load();
      },
    },
    el(
      'form',
      {
        onsubmit: async (event) => {
          event.preventDefault();
          if (busy) return;
          busy = accept.disabled = cancel.disabled = true;
          problem.textContent = '';
          try {
            await work((text) => (progress.textContent = text));
            failed = false;
            box.close();
          } catch (err) {
            failed = true;
            problem.textContent = wordingOf(err);
          } finally {
            progress.textContent = '';
            busy = accept.disabled = cancel.disabled = false;
          }
        },
      },
      heading,
      content,
      problem,
      progress,
      el('div', { class: 'actions' })
    )
  );
  const cancel = el('button', { type: 'button', onclick: () => box.close() }, t.cancel);
  box.querySelector('form > .actions').append(cancel, accept);
  document.body.append(box);
  box.showModal();
}

let fields = 0;
function field(label, input) {
  input.id = `field-${(fields += 1)}`;
  return el('p', { class: 'field' }, el('label', { for: input.id }, label), input);
}

function filePicker({ multiple, accept, onpick }) {
  const input = el('input', { type: 'file', multiple, accept, onchange: () => onpick([...input.files]) });
  const zone = el(
    'div',
    {
      class: 'drop',
      ondragover: (e) => {
        e.preventDefault();
        zone.classList.add('over');
      },
      ondragleave: () => zone.classList.remove('over'),
      ondrop: (e) => {
        e.preventDefault();
        zone.classList.remove('over');
        input.files = e.dataTransfer.files;
        onpick([...input.files]);
      },
    },
    field(t.drop, input)
  );
  return zone;
}

function checkFiles(chosen) {
  if (chosen.length === 0) throw new Problem(t.needsFile);
  for (const file of chosen) {
    if (file.size === 0) throw new Problem(t.emptyFile(file.name));
    if (file.size > MAX_FILE_BYTES) throw new Problem(t.tooBig(file.name));
  }
}

const isHtml = (file) => ['html', 'htm'].includes(extensionOf(file.name));

/** An ISO instant as the local time a datetime-local input shows. */
function toLocalInput(iso) {
  const at = new Date(iso);
  return new Date(at.getTime() - at.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function replacePageDialog(share) {
  if (share.kind === 'uploaded') shareDialog(share);
  else throw new Problem(t.errors['wrong-kind']);
}

/** Tells the person how it went and brings the list up to date. */
async function done(text) {
  say(text);
  await load();
}

/** Publishes something new, or replaces the page `share`, just read from the server. */
function shareDialog(share) {
  let chosen = [];
  let page = null;
  /** Settles when the text of the chosen page has been read. */
  let reading = Promise.resolve();
  const stored = new Set();
  let slugTouched = false;

  const kind = el(
    'select',
    { onchange: fill },
    el('option', { value: 'page' }, t.kindPage),
    el('option', { value: 'file' }, t.kindFile)
  );
  const kindField = field(t.kind, kind);
  kindField.hidden = true;
  const title = el('input', { required: true, maxlength: 200, autocomplete: 'off', value: share?.title, oninput: fillSlug });
  const slug = el('input', {
    required: true,
    maxlength: 80,
    autocomplete: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    oninput: () => (slugTouched = slug.value !== ''),
  });
  const description = el('input', { maxlength: 300, autocomplete: 'off', value: share?.description });
  const expiresBefore = share?.expiresAt ? toLocalInput(share.expiresAt) : '';
  const expires = el('input', { type: 'datetime-local', value: expiresBefore });
  const password = el('input', { type: 'password', autocomplete: 'new-password' });
  const unprotect = el('input', { type: 'checkbox', onchange: () => (password.disabled = unprotect.checked) });

  function pick(picked) {
    chosen = picked;
    page = null;
    const single = picked.length === 1 && isHtml(picked[0]) ? picked[0] : null;
    kindField.hidden = !single || Boolean(share);
    reading = readChosen(picked, single);
    reading.catch(() => {}); // `publish` awaits it and says so
  }

  async function readChosen(picked, single) {
    const html = single ? decodeHtml(await single.arrayBuffer()) : null;
    if (chosen !== picked) return; // another file was chosen meanwhile
    page = html;
    fill();
  }

  function fill() {
    if (share || chosen.length === 0) return;
    const about = page !== null && kind.value === 'page' ? readPage(page) : null;
    if (!title.value) title.value = about?.title || chosen[0].name.replace(/\.[^.]+$/, '');
    if (!description.value && about) description.value = about.description;
    fillSlug();
  }

  function fillSlug() {
    if (!slugTouched) slug.value = slugify(title.value).slice(0, 80).replace(/-+$/, '');
  }

  /** Replacing sends only what was edited, so the rest stays as the server has it. */
  function recordOf(html) {
    const lang = html === null ? '' : readPage(html).lang;
    const expiresAt = expires.value ? new Date(expires.value).toISOString() : null;
    const newPassword = unprotect.checked ? { password: null } : password.value ? { password: password.value } : {};
    const text = { title: title.value.trim(), description: description.value.trim() };
    if (!share) return { ...text, description: text.description || null, lang: lang || language, expiresAt, ...newPassword };
    return {
      ...(text.title !== share.title ? { title: text.title } : {}),
      ...(text.description !== (share.description ?? '') ? { description: text.description || null } : {}),
      ...(lang ? { lang } : {}),
      ...(expires.value !== expiresBefore ? { expiresAt } : {}),
      ...newPassword,
    };
  }

  async function publish(progress) {
    checkFiles(chosen);
    await reading;
    // Everything that can be wrong is checked before uploading anything.
    if (!title.value.trim()) throw new Problem(t.needsTitle);
    if (expires.value && new Date(expires.value) <= new Date()) throw new Problem(t.expiryPast);
    const asPage = page !== null && (Boolean(share) || kind.value === 'page');
    if (share && !asPage) throw new Problem(t.differentType('html'));
    if (!share && !SLUG.test(slug.value)) throw new Problem(t.errors['slug-invalid']);
    const record = recordOf(page);

    if (asPage) {
      const body = { ...record, html: page, ...(share ? { version: share.pageVersion } : { kind: 'uploaded', slug: slug.value }) };
      if (new Blob([JSON.stringify(body)]).size > MAX_PAGE_BYTES) throw new Problem(t.pageTooBig);
      if (share) await confirmed('PUT', pathOf('shares', share.slug), `replace-page:${share.slug}`, body);
      else await api('POST', 'shares', body);
    } else {
      const assets = await upload({ slug: slug.value, chosen, taken: new Set(), stored, newShare: true, progress });
      await api('POST', 'shares', { ...record, slug: slug.value, kind: 'generated', assets });
    }
    await done(share ? t.replaced : t.published);
  }

  dialog({
    title: share ? t.replaceTitle(share.title) : t.newShare,
    submit: share ? t.replace : t.create,
    work: publish,
    content: [
      filePicker({ multiple: !share, accept: share ? '.html,.htm' : undefined, onpick: pick }),
      kindField,
      field(t.title, title),
      share ? null : field(t.slug, slug),
      field(t.description, description),
      field(t.expiry, expires),
      field(share?.isPasswordProtected ? t.passwordKeep : t.password, password),
      share?.isPasswordProtected && el('label', { class: 'check' }, unprotect, t.passwordRemove),
    ],
  });
}

function addFilesDialog(share) {
  let chosen = [];
  const stored = new Set();
  dialog({
    title: t.addTo(share.title),
    submit: t.add,
    content: filePicker({ multiple: true, onpick: (picked) => (chosen = picked) }),
    work: async (progress) => {
      checkFiles(chosen);
      const taken = new Set(share.assets.map((a) => a.name));
      const assets = await upload({ slug: share.slug, chosen, taken, stored, progress });
      await api('POST', pathOf('shares', share.slug, 'assets'), { assets });
      await done(t.published);
    },
  });
}

function replaceFileDialog(share, asset) {
  let chosen = [];
  const extension = extensionOf(asset.name);
  dialog({
    title: t.replaceTitle(asset.originalName),
    submit: t.replace,
    content: filePicker({ accept: extension ? `.${extension}` : undefined, onpick: (picked) => (chosen = picked) }),
    work: async (progress) => {
      checkFiles(chosen);
      const [file] = chosen;
      // The link keeps its name and its type, so the new bytes have to be of the same one.
      if (slugify(extensionOf(file.name)) !== extension) throw new Problem(t.differentType(extension));
      const { name, contentType } = asset;
      if (/charset=utf-8/i.test(contentType) && !(await isUtf8(file))) throw new Problem(t.notUtf8(file.name));
      const { tokens } = await confirmed('POST', 'uploads', `overwrite-file:${share.slug}/${name}`, {
        slug: share.slug,
        files: [{ name, contentType, sizeBytes: file.size, overwrite: true }],
      });
      progress(t.uploading(1, 1));
      await put(tokens[0].uploadUrl, file, contentType);
      await api('PUT', pathOf('shares', share.slug, 'assets', name), {});
      await done(t.replaced);
    },
  });
}

function removeShare(share) {
  dialog({
    title: t.delete,
    submit: t.delete,
    danger: true,
    content: el('p', {}, t.confirmDeleteShare(share.title)),
    work: async () => {
      await deleteShare(share);
      await done(t.deleted);
    },
  });
}

const deleteShare = (share) => confirmed('DELETE', pathOf('shares', share.slug), `delete-share:${share.slug}`);

function removeFile(share, asset) {
  if (!share.assets.some((a) => a.name === asset.name)) throw new Problem(t.errors['not-found']);
  // The last file takes the folder with it, and the passkey has to sign what really happens.
  const isLast = share.assets.length === 1;
  dialog({
    title: t.delete,
    submit: t.delete,
    danger: true,
    content: el('p', {}, (isLast ? t.confirmDeleteLast : t.confirmDeleteFile)(asset.originalName)),
    work: async () => {
      if (isLast) await deleteShare(share);
      else await confirmed('DELETE', pathOf('shares', share.slug, 'assets', asset.name), `delete-file:${share.slug}/${asset.name}`);
      await done(t.deleted);
    },
  });
}

/* --------------------------------------------------------------------------------- Actions --- */

/** Sends a request the server only accepts with a passkey signature for exactly this action. */
async function confirmed(method, path, action, body) {
  const { confirmation } = await usePasskey(action);
  return api(method, path, body, { 'X-Admin-Confirmation': confirmation });
}

/**
 * Uploads new files straight to the store and returns how to name them in the record. `stored`
 * remembers what already arrived, because the store refuses the same name twice: trying again after
 * a failure uploads only what is missing.
 */
async function upload({ slug, chosen, taken, stored, newShare = false, progress }) {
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

async function put(url, file, contentType) {
  const res = await fetch(url, { method: 'PUT', headers: { 'Content-Type': contentType }, body: file }).catch(() => null);
  if (!res) throw new Problem(t.unreachable);
  if (!res.ok) throw new Problem(t.uploadRefused(file.name));
}

await load();
