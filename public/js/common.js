/* Shared helpers: API client, escaping, avatars, toasts, modals, time formatting */
// SEC-02: per-session CSRF token (synchroniser token). Rendered into <meta>, refreshed from every response.
let csrfToken = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';
const getCsrf = () => csrfToken;
async function api(url, { method = 'GET', body, form } = {}) {
  const opt = { method, headers: { Accept: 'application/json', 'X-CSRF-Token': csrfToken }, credentials: 'same-origin' };
  if (form) opt.body = form;
  else if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const res = await fetch(url, opt);
  const fresh = res.headers.get('X-CSRF-Token'); if (fresh) csrfToken = fresh;
  let data = {};
  try { data = await res.json(); } catch { /* empty */ }
  if (!res.ok) {
    if (res.status === 401 && !location.pathname.startsWith('/login')) location.href = '/login';
    const err = new Error(data.error || `Request failed (${res.status})`); err.status = res.status; err.code = data.code; throw err;
  }
  return data;
}
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const initials = (n) => (String(n || '?').trim().split(/\s+/).map((w) => w[0]).slice(0, 2).join('') || '?').toUpperCase();
// SEC-05: no inline style attributes (the CSP forbids them). The colour / image travels in a data attribute and is
// applied through the CSSOM, which a strict style-src allows. Avatars are only served through an authorised route.
function avatarHtml(name, avatar, { cls = '', online = false, group = false } = {}) {
  const hue = [...String(name || '')].reduce((a, c) => a + c.charCodeAt(0), 0) % 360;
  const attr = avatar ? `data-img="${esc(encodeURIComponent(avatar))}"` : `data-hue="${hue}"`;
  return `<span class="avatar ${cls}${online ? ' on' : ''}" ${attr} aria-hidden="true">${avatar ? '' : (group ? '👥' : esc(initials(name)))}</span>`;
}
function applyDynamicStyles(root) {
  const els = [];
  if (root.nodeType === 1 && root.matches('[data-hue],[data-img]')) els.push(root);
  if (root.querySelectorAll) els.push(...root.querySelectorAll('[data-hue],[data-img]'));
  for (const el of els) {
    if (el.dataset.hue !== undefined) { el.style.background = `hsl(${Number(el.dataset.hue) || 0} 55% 42%)`; el.style.color = '#fff'; }
    else if (/^[A-Za-z0-9._%-]+$/.test(el.dataset.img || '')) el.style.backgroundImage = `url("/avatars/${el.dataset.img}")`;
  }
}
new MutationObserver((muts) => { for (const m of muts) for (const n of m.addedNodes) if (n.nodeType === 1) applyDynamicStyles(n); }).observe(document.documentElement, { childList: true, subtree: true });
document.addEventListener('DOMContentLoaded', () => applyDynamicStyles(document.body));
// builds a node from markup that was assembled with esc() only
function htmlToNode(html) { const t = document.createElement('template'); t.innerHTML = html.trim(); return t.content.firstElementChild; }
function hydrateAvatars() {
  $$('.avatar[data-name]').forEach((el) => { el.replaceWith(htmlToNode(avatarHtml(el.dataset.name, el.dataset.avatar, { cls: el.className.replace('avatar', '').trim() }))); });
}
function toast(msg, isErr) {
  const t = document.createElement('div'); t.className = 'toast' + (isErr ? ' err' : ''); t.textContent = msg;
  $('#toasts').appendChild(t); setTimeout(() => t.remove(), 4000);
}
const fail = (e) => toast(e.message || String(e), true);
function fmtTime(ts) { return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); }
function fmtDate(ts) { return new Date(ts).toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' }); }
function fmtShort(ts) {
  const d = new Date(ts), n = new Date();
  if (d.toDateString() === n.toDateString()) return fmtTime(ts);
  if (n - d < 6 * 86400000) return d.toLocaleDateString([], { weekday: 'short' });
  return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
}
function lastSeen(u, online) {
  if (online) return 'online';
  if (!u.last_seen) return 'offline';
  return 'last seen ' + fmtShort(u.last_seen) + (new Date(u.last_seen).toDateString() === new Date().toDateString() ? '' : '');
}
function fmtSize(n) { return n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB'; }

function modal(html, { onClose } = {}) {
  const root = $('#modal-root');
  const back = document.createElement('div'); back.className = 'backdrop';
  back.innerHTML = `<div class="modal" role="dialog" aria-modal="true">${html}</div>`;
  const close = () => { back.remove(); onClose && onClose(); };
  back.addEventListener('mousedown', (e) => { if (e.target === back) close(); });
  back.addEventListener('keydown', (e) => { if (e.key === 'Escape') close(); });
  root.appendChild(back);
  const first = $('input,textarea,select,button', back); first && first.focus();
  return { el: back.firstChild, close };
}
function confirmBox(message, okLabel = 'Confirm', danger = true) {
  return new Promise((resolve) => {
    const m = modal(`<h2>Please confirm</h2><p>${esc(message)}</p><div class="btns"><button data-x="0">Cancel</button><button class="${danger ? 'danger' : 'primary'}" data-x="1">${esc(okLabel)}</button></div>`, { onClose: () => resolve(false) });
    $$('[data-x]', m.el).forEach((b) => b.addEventListener('click', () => { const v = b.dataset.x === '1'; resolve(v); m.close(); })); // resolve first: close() resolves the default
  });
}
function promptBox(title, label, { value = '', type = 'text', okLabel = 'OK', multiline = false } = {}) {
  return new Promise((resolve) => {
    const field = multiline ? `<textarea name="v" rows="3">${esc(value)}</textarea>` : `<input name="v" type="${type}" value="${esc(value)}" required>`;
    const m = modal(`<h2>${esc(title)}</h2><form class="stack"><label>${esc(label)}${field}</label><div class="btns"><button type="button" data-x="0">Cancel</button><button class="primary">${esc(okLabel)}</button></div></form>`, { onClose: () => resolve(null) });
    $('[data-x]', m.el).addEventListener('click', () => m.close());
    $('form', m.el).addEventListener('submit', (e) => { e.preventDefault(); const v = e.target.v.value; resolve(v); m.close(); });
  });
}
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
document.addEventListener('DOMContentLoaded', hydrateAvatars);
// keep the sign-out form's token current (it can change when the session ID rotates)
document.addEventListener('submit', (e) => { const f = e.target.querySelector && e.target.querySelector('input[name="_csrf"]'); if (f) f.value = csrfToken; }, true);
