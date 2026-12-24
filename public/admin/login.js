import { el, usePasskey } from './common.js';
import { t } from './messages.js';

const status = el('p', { class: 'error', role: 'alert' });
const button = el('button', { class: 'primary', type: 'button', onclick: login }, t.login);

async function login() {
  button.disabled = true;
  status.textContent = '';
  try {
    await usePasskey();
    location.reload();
  } catch (err) {
    status.textContent = err.message === 'Passkey not accepted' ? t.loginFailed : err.message;
    button.disabled = false;
  }
}

document.body.append(el('main', { class: 'card' }, el('h1', {}, document.body.dataset.host), button, status));
button.focus();
