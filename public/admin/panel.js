// The owner's panel: every share, and uploading, replacing and deleting them.

import { Problem, api, copyText, el, usePasskey } from './common.js';
import {
  MAX_FILE_BYTES,
  MAX_PAGE_BYTES,
  SLUG,
  assetName,
  contentTypeOf,
  extensionOf,
  formatSize,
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
const notice = el('p', { class: 'notice', role: 'status' });

document.body.append(
  el(
    'header',
    {},
    el('h1', {}, document.body.dataset.host),
    el('button', { type: 'button', class: 'primary', onclick: () => shareDialog() }, t.newShare),
    el('button', { type: 'button', onclick: logout }, t.logout)
  ),
  el('main', {}, el('div', { class: 'tools' }, search, sort), total, list),
  notice
);

let noticeTimer;
function say(text, failed = false) {
  clearTimeout(noticeTimer);
  notice.textContent = text;
  notice.classList.toggle('failed', failed);
  noticeTimer = setTimeout(() => (notice.textContent = ''), failed ? 8000 : 3000);
}

const wordingOf = (err) => {
  if (!(err instanceof Problem)) console.error(err);
  return err instanceof Problem ? err.message : t.failed;
};

async function logout() {
  await api('POST', 'logout', {}).catch(() => {});
  location.reload();
}

async function load() {
  try {
    shares = await api('GET', 'shares');
    render();
  } catch (err) {
    say(wordingOf(err), true);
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

function render() {
  const words = slugify(search.value).split('-').filter(Boolean);
  const found = shares.filter((s) => matches(s, words)).sort(ORDER[sort.value]);
  total.textContent = t.total(found.length, size(found.reduce((sum, s) => sum + s.sizeBytes, 0)));
  list.replaceChildren(
    ...(found.length ? found.map(row) : [el('li', { class: 'muted' }, shares.length ? t.noMatch : t.empty)])
  );
}

function row(share) {
  const isPage = share.kind === 'uploaded';
  const about = [isPage ? t.page : t.files(share.assetCount), size(share.sizeBytes), day(share.createdAt)];
  return el(
    'li',
    { class: share.isExpired ? 'share expired' : 'share' },
    el(
      'div',
      { class: 'what' },
      el('a', { href: share.url, target: '_blank', rel: 'noopener' }, share.title),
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
      el('button', { type: 'button', onclick: () => copy(share.url) }, t.copy),
      isPage && el('button', { type: 'button', onclick: () => shareDialog(share) }, t.replace),
      !isPage &&
        el('button', { type: 'button', 'aria-expanded': String(open.has(share.slug)), onclick: () => toggle(share) }, t.more),
      el('button', { type: 'button', class: 'danger', onclick: () => removeShare(share) }, t.delete)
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
    share.assets.map((asset) =>
      el(
        'li',
        {},
        el(
          'div',
          { class: 'what' },
          el('a', { href: asset.url, target: '_blank', rel: 'noopener' }, asset.originalName),
          el('p', { class: 'muted' }, `${asset.name} · ${size(asset.sizeBytes)}`)
        ),
        el(
          'div',
          { class: 'actions' },
          el('button', { type: 'button', onclick: () => copy(asset.url) }, t.copy),
          el('button', { type: 'button', onclick: () => replaceFileDialog(share, asset) }, t.replace),
          el('button', { type: 'button', class: 'danger', onclick: () => removeFile(share, asset) }, t.delete)
        )
      )
    ),
    el('li', {}, el('button', { type: 'button', onclick: () => addFilesDialog(share) }, t.add))
  );
}

async function copy(url) {
  if (await copyText(url)) say(t.copied);
  else say(t.copyFailed, true);
}

/* --------------------------------------------------------------------------------- Dialogs --- */

/**
 * A modal with a form. `work` gets a function that shows progress; the dialog stays open, with the
 * reason, when it throws, and closes when it does not.
 */
function dialog({ title, content, submit, danger = false, work }) {
  const problem = el('p', { class: 'error', role: 'alert' });
  const progress = el('p', { class: 'muted', role: 'status' });
  const accept = el('button', { class: danger ? 'danger solid' : 'primary' }, submit);
  let busy = false;
  const box = el(
    'dialog',
    { onclose: () => box.remove(), oncancel: (e) => busy && e.preventDefault() },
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
            box.close();
          } catch (err) {
            problem.textContent = wordingOf(err);
          } finally {
            progress.textContent = '';
            busy = accept.disabled = cancel.disabled = false;
          }
        },
      },
      el('h2', {}, title),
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

/** Publishes something new, or replaces the page `share`. */
function shareDialog(share) {
  let chosen = [];
  let page = null;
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
  const expires = el('input', { type: 'datetime-local', value: share?.expiresAt ? toLocalInput(share.expiresAt) : undefined });
  const password = el('input', { type: 'password', autocomplete: 'new-password' });
  const unprotect = el('input', { type: 'checkbox', onchange: () => (password.disabled = unprotect.checked) });

  async function pick(picked) {
    chosen = picked;
    const single = chosen.length === 1 && isHtml(chosen[0]) ? chosen[0] : null;
    page = single ? await single.text() : null;
    kindField.hidden = !single || Boolean(share);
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

  async function publish(progress) {
    checkFiles(chosen);
    const asPage = page !== null && (Boolean(share) || kind.value === 'page');
    if (share && !asPage) throw new Problem(t.differentType('html'));
    if (!share && !SLUG.test(slug.value)) throw new Problem(t.slugInvalid);
    const record = {
      title: title.value.trim(),
      description: description.value.trim() || null,
      lang: (page !== null && readPage(page).lang) || share?.lang || language,
      expiresAt: expires.value ? new Date(expires.value).toISOString() : null,
      ...(unprotect.checked ? { password: null } : password.value ? { password: password.value } : {}),
    };

    if (asPage) {
      const body = { ...record, kind: 'uploaded', html: page };
      if (new Blob([JSON.stringify(body)]).size > MAX_PAGE_BYTES) throw new Problem(t.pageTooBig);
      if (share) await confirmed('PUT', pathOf('shares', share.slug), `replace-page:${share.slug}`, body);
      else await api('POST', 'shares', { ...body, slug: slug.value });
    } else {
      const assets = await upload(slug.value, chosen, new Set(), progress);
      await api('POST', 'shares', { ...record, slug: slug.value, kind: 'generated', assets });
    }
    await load();
    say(share ? t.replaced : t.published);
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
  dialog({
    title: t.addTo(share.title),
    submit: t.add,
    content: filePicker({ multiple: true, onpick: (picked) => (chosen = picked) }),
    work: async (progress) => {
      checkFiles(chosen);
      const assets = await upload(share.slug, chosen, new Set(share.assets.map((a) => a.name)), progress);
      await api('POST', pathOf('shares', share.slug, 'assets'), { assets });
      await load();
      say(t.published);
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
      const { tokens } = await confirmed('POST', 'uploads', `overwrite-file:${share.slug}/${name}`, {
        slug: share.slug,
        files: [{ name, contentType, sizeBytes: file.size, overwrite: true }],
      });
      progress(t.uploading(1, 1));
      await put(tokens[0].uploadUrl, file, contentType);
      await api('PUT', pathOf('shares', share.slug, 'assets', name), {});
      await load();
      say(t.replaced);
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
      await confirmed('DELETE', pathOf('shares', share.slug), `delete-share:${share.slug}`);
      await load();
      say(t.deleted);
    },
  });
}

function removeFile(share, asset) {
  const text = share.assets.length === 1 ? t.confirmDeleteLast : t.confirmDeleteFile;
  dialog({
    title: t.delete,
    submit: t.delete,
    danger: true,
    content: el('p', {}, text(asset.originalName)),
    work: async () => {
      await confirmed('DELETE', pathOf('shares', share.slug, 'assets', asset.name), `delete-file:${share.slug}/${asset.name}`);
      await load();
      say(t.deleted);
    },
  });
}

/* --------------------------------------------------------------------------------- Actions --- */

/** Sends a request the server only accepts with a passkey signature for exactly this action. */
async function confirmed(method, path, action, body) {
  const { confirmation } = await usePasskey(action);
  return api(method, path, body, { 'X-Admin-Confirmation': confirmation });
}

/** Uploads new files straight to the store and returns how to name them in the record. */
async function upload(slug, chosen, taken, progress) {
  const files = chosen.map((file) => ({
    file,
    name: assetName(file.name, taken),
    originalName: file.name,
    contentType: contentTypeOf(file),
  }));
  const { tokens } = await api('POST', 'uploads', {
    slug,
    files: files.map(({ file, name, contentType }) => ({ name, contentType, sizeBytes: file.size })),
  });
  for (const [i, { file, name, contentType }] of files.entries()) {
    progress(t.uploading(i + 1, files.length));
    await put(tokens.find((token) => token.name === name).uploadUrl, file, contentType);
  }
  return files.map(({ name, originalName, contentType }) => ({ name, originalName, contentType }));
}

async function put(url, file, contentType) {
  const res = await fetch(url, { method: 'PUT', headers: { 'Content-Type': contentType }, body: file }).catch(() => null);
  if (!res) throw new Problem(t.unreachable);
  if (!res.ok) throw new Error(`upload answered ${res.status}`);
}

await load();
