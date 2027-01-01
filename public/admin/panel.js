// The owner's panel: every share, and uploading, replacing and deleting them.

import { Problem, api, copyText, el, usePasskey, wordingOf } from './common.js';
import {
  MAX_PAGE_BYTES,
  MIN_PASSWORD_LENGTH,
  SLUG,
  decodeHtml,
  extensionOf,
  formatSize,
  isUtf8,
  readPage,
  slugify,
} from './files.js';
import { language, t } from './messages.js';
import { editedFields, put, upload } from './uploads.js';

/** Null until the list arrives for the first time. */
let shares = null;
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
const cleanUp = el('button', { type: 'button', class: 'danger', hidden: true, 'data-key': 'delete-expired', onclick: () => openWith('expired', removeExpired) });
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
  el('main', {}, el('div', { class: 'tools' }, search, sort), outdated, el('div', { class: 'summary' }, total, cleanUp), list),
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

// Safari does not focus a button when it is clicked, and closing a dialog goes back to what was focused.
document.addEventListener('click', (e) => e.target.closest('button')?.focus({ preventScroll: true }), true);

let opening = false;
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
const withFresh = (share, openDialog) => openWith(pathOf('shares', share.slug), openDialog);

async function openWith(path, openDialog) {
  if (opening) return;
  opening = true;
  try {
    openDialog(await api('GET', path));
  } catch (err) {
    say(wordingOf(err), true);
    await load();
  } finally {
    opening = false;
  }
}

/** The file called `name` of a share just read, which may have lost it. */
function fileOf(share, name) {
  const asset = share.assets.find((a) => a.name === name);
  if (!asset) throw new Problem(t.errors['not-found']);
  return asset;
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
  const target = key && [...document.querySelectorAll('[data-key]:not([hidden])')].find((b) => b.dataset.key === key);
  if (target) target.focus({ preventScroll: true });
  return Boolean(target);
}

/** A button of the list. `about` tells it apart from the same button of the other rows. */
function action(name, label, about, key, onclick, props = {}) {
  return el('button', { type: 'button', 'aria-label': `${label}: ${about}`, 'data-key': `${name}:${key}`, onclick, ...props }, label);
}

function render() {
  if (!shares) return;
  const focused = document.activeElement?.dataset.key;
  const position = [...list.children].indexOf(document.activeElement?.closest('.share'));
  const words = slugify(search.value).split('-').filter(Boolean);
  const found = shares.filter((s) => matches(s, words)).sort(ORDER[sort.value]);
  total.textContent = t.total(found.length, size(found.reduce((sum, s) => sum + s.sizeBytes, 0)));
  const expired = shares.filter((s) => s.isExpired).length;
  cleanUp.textContent = t.deleteExpired(expired);
  cleanUp.hidden = expired === 0;
  list.replaceChildren(
    ...(found.length ? found.map(row) : [el('li', { class: 'muted' }, shares.length ? t.noMatch : t.empty)])
  );
  if (focused && !focusOn(focused)) {
    // Its share is gone: on to the one now in its place, so the page stays where it was.
    const next = list.children[Math.min(position, list.children.length - 1)]?.querySelector('[data-key]');
    (next ?? search).focus({ preventScroll: true });
  }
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
          button('replace', t.replace, () => withFresh(share, (now) => replaceFileDialog(now, fileOf(now, asset.name)))),
          button('delete', t.delete, () => withFresh(share, (now) => removeFile(now, fileOf(now, asset.name))), { class: 'danger' })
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
 * A modal with a form, one at a time. `work` gets a function that shows progress and returns what to
 * say when it is done, as a Problem when only part of it could be; the dialog stays open, with the
 * reason, when it throws. A failure often means the list is behind, so closing after one refreshes it.
 */
function dialog({ title, content, submit, danger = false, work }) {
  if (document.querySelector('dialog')) return;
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
      'aria-describedby': danger ? 'dialog-text' : null,
      oncancel: (e) => busy && e.preventDefault(),
      onclose: () => {
        box.remove();
        if (document.activeElement === document.body && !focusOn(opener)) search.focus({ preventScroll: true });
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
          failed = false;
          problem.textContent = '';
          try {
            const outcome = await work((text) => (progress.textContent = text));
            box.close();
            if (outcome instanceof Problem) say(wordingOf(outcome), true);
            else say(outcome);
            load();
          } catch (err) {
            failed = true;
            problem.textContent = wordingOf(err);
            // Browsers let a second Escape close it, busy or not.
            if (!box.open) {
              say(problem.textContent, true);
              load();
            }
          } finally {
            progress.textContent = '';
            busy = accept.disabled = cancel.disabled = false;
            // Disabling the button took the focus away from it.
            if (box.open && !box.contains(document.activeElement)) accept.focus();
          }
        },
      },
      heading,
      danger ? el('div', { id: 'dialog-text' }, content) : content,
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
  const maxMb = Number(document.body.dataset.maxFileMb);
  if (chosen.length === 0) throw new Problem(t.needsFile);
  for (const file of chosen) {
    if (file.size === 0) throw new Problem(t.emptyFile(file.name));
    if (file.size > maxMb * 1024 * 1024) throw new Problem(t.tooBig(file.name, maxMb));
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

/** Publishes something new, or replaces the page `share`, just read from the server. */
function shareDialog(share) {
  let chosen = [];
  let page = null;
  /** Settles when the text of the chosen page has been read. */
  let reading = Promise.resolve();
  const stored = new Set();
  /** The inputs somebody typed in; the others follow the chosen file. */
  const typed = new Set();
  const typing = ({ target }) => (target.value ? typed.add(target) : typed.delete(target));

  const kind = el(
    'select',
    { onchange: fill },
    el('option', { value: 'page' }, t.kindPage),
    el('option', { value: 'file' }, t.kindFile)
  );
  const kindField = field(t.kind, kind);
  kindField.hidden = true;
  const title = el('input', { required: true, maxlength: 200, autocomplete: 'off', value: share?.title });
  title.addEventListener('input', typing);
  title.addEventListener('input', fillSlug);
  const slug = el('input', {
    required: true,
    maxlength: 80,
    autocomplete: 'off',
    autocapitalize: 'none',
    spellcheck: 'false',
    oninput: typing,
  });
  const description = el('input', { maxlength: 300, autocomplete: 'off', value: share?.description, oninput: typing });
  const expires = el('input', { type: 'datetime-local', value: share?.expiresAt && toLocalInput(share.expiresAt) });
  const values = () => ({ title: title.value, description: description.value, expiresAt: expires.value });
  const shown = share ? values() : {};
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
    if (!typed.has(title)) title.value = about?.title || chosen[0].name.replace(/\.[^.]+$/, '');
    if (!typed.has(description)) description.value = about?.description ?? '';
    fillSlug();
  }

  function fillSlug() {
    if (!typed.has(slug)) slug.value = slugify(title.value).slice(0, 80).replace(/-+$/, '');
  }

  function recordOf(html) {
    const lang = (html !== null && readPage(html).lang) || (share ? '' : language);
    return {
      ...editedFields(values(), shown),
      ...(lang ? { lang } : {}),
      ...(unprotect.checked ? { password: null } : password.value ? { password: password.value } : {}),
    };
  }

  async function publish(progress) {
    checkFiles(chosen);
    await reading;
    // Everything that can be wrong is checked before uploading anything.
    if (!title.value.trim()) throw new Problem(t.needsTitle);
    if (expires.value && new Date(expires.value) <= new Date()) throw new Problem(t.expiryPast);
    if (!unprotect.checked && password.value && password.value.length < MIN_PASSWORD_LENGTH) throw new Problem(t.errors['password-short']);
    const asPage = page !== null && (Boolean(share) || kind.value === 'page');
    if (share && !asPage) throw new Problem(t.differentType('html'));
    if (!share && !SLUG.test(slug.value)) throw new Problem(t.errors['slug-invalid']);
    const record = recordOf(page);

    if (asPage) {
      const body = { ...record, html: page, ...(share ? { version: share.pageVersion } : { kind: 'uploaded', slug: slug.value }) };
      if (new Blob([JSON.stringify(body)]).size > MAX_PAGE_BYTES) throw new Problem(t.pageTooBig);
      if (share) await confirmed(share, `replace-page:${share.slug}`, 'PUT', pathOf('shares', share.slug), body);
      else await api('POST', 'shares', body);
    } else {
      const assets = await upload({ slug: slug.value, chosen, taken: new Set(), stored, newShare: true, progress });
      await api('POST', 'shares', { ...record, slug: slug.value, kind: 'generated', assets });
    }
    return share ? t.replaced : t.published;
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
      return t.published;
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
      if (chosen.length > 1) throw new Problem(t.oneFile);
      const [file] = chosen;
      // The link keeps its name and its type, so the new bytes have to be of the same one.
      if (extension && slugify(extensionOf(file.name)) !== slugify(extension)) throw new Problem(t.differentType(extension));
      const { name, contentType } = asset;
      if (/charset=utf-8/i.test(contentType) && !(await isUtf8(file))) throw new Problem(t.notUtf8(file.name));
      const { tokens } = await confirmed(share, `overwrite-file:${share.slug}/${name}`, 'POST', 'uploads', {
        slug: share.slug,
        files: [{ name, contentType, sizeBytes: file.size, overwrite: true }],
      });
      progress(t.uploading(1, 1));
      await put(tokens[0].uploadUrl, file, contentType);
      await api('PUT', pathOf('shares', share.slug, 'assets', name), {});
      return t.replaced;
    },
  });
}

function removeShare(share) {
  dialog({
    title: t.delete,
    submit: t.delete,
    danger: true,
    content: t.confirmDeleteShare(share.title),
    work: async () => {
      await deleteShare(share);
      return t.deleted;
    },
  });
}

const deleteShare = (share) => confirmed(share, `delete-share:${share.slug}`, 'DELETE', pathOf('shares', share.slug));

/** `expired` is what the server says has expired: whatever the search box is hiding, too. */
function removeExpired(expired) {
  const { shares: gone } = expired;
  if (gone.length === 0) throw new Problem(t.noneExpired);
  dialog({
    title: t.deleteExpired(gone.length),
    submit: t.delete,
    danger: true,
    content: [
      el('p', {}, t.confirmDeleteExpired(gone.length)),
      el('ul', { class: 'doomed', tabindex: 0 }, gone.map((s) => el('li', {}, s.title, ' ', el('span', { class: 'muted' }, `/${s.slug}`)))),
    ],
    work: async () => {
      const { deleted, left } = await confirmed(expired, 'delete-expired', 'DELETE', 'expired');
      return left ? new Problem(t.deletedExcept(deleted, left)) : t.deleted;
    },
  });
}

function removeFile(share, asset) {
  // The last file takes the folder with it, and the passkey has to sign what really happens.
  const isLast = share.assets.length === 1;
  dialog({
    title: t.delete,
    submit: t.delete,
    danger: true,
    content: (isLast ? t.confirmDeleteLast : t.confirmDeleteFile)(asset.originalName),
    work: async () => {
      if (isLast) await deleteShare(share);
      else await confirmed(share, `delete-file:${share.slug}/${asset.name}`, 'DELETE', pathOf('shares', share.slug, 'assets', asset.name));
      return t.deleted;
    },
  });
}

/* --------------------------------------------------------------------------------- Actions --- */

/** Sends a request the server only accepts with a passkey signature for this action on `read` as it was read. */
async function confirmed(read, action, method, path, body) {
  const { confirmation } = await usePasskey(action, read.state);
  return api(method, path, body, { 'X-Admin-Confirmation': confirmation });
}

await load();
