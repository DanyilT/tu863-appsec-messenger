(() => {
  const person = (u, actions) => `<div>${avatarHtml(u.display_name, u.avatar, { online: u.online })}<div class="grow"><a href="/u/${esc(u.username)}"><b>${esc(u.display_name)}</b></a> <span class="muted">@${esc(u.username)}</span>${u.status_text ? `<div class="hint">${esc(u.status_text)}</div>` : ''}</div>${actions}</div>`;
  const btn = (act, id, label, cls = '') => `<button class="small ${cls}" data-act="${act}" data-id="${id}">${label}</button>`;

  async function load() {
    const d = await api('/api/contacts');
    $('#incoming').innerHTML = d.incoming.map((u) => person(u, btn('accept', u.request_id, 'Accept', 'primary') + btn('decline', u.request_id, 'Decline'))).join('') || '<p class="muted">No incoming requests</p>';
    $('#outgoing').innerHTML = d.outgoing.map((u) => person(u, btn('cancel', u.request_id, 'Cancel'))).join('') || '<p class="muted">No pending requests</p>';
    $('#contacts').innerHTML = d.contacts.map((u) => person(u, btn('remove', u.id, 'Remove', 'danger') + btn('block', u.id, 'Block', 'danger'))).join('') || '<p class="muted">No contacts yet</p>';
    $('#blocked').innerHTML = d.blocked.map((u) => person(u, btn('unblock', u.id, 'Unblock'))).join('') || '<p class="muted">Nobody blocked</p>';
  }
  const rel = (u) => ({
    none: btn('request', u.id, 'Add contact', 'primary'), outgoing: '<span class="muted">Request sent</span>',
    incoming: '<span class="muted">Wants to connect</span>', contact: '<span class="muted">Contact ✓</span>',
  }[u.relation]);
  async function search() {
    const q = $('#q').value.trim();
    if (q.length < 2) { $('#results').innerHTML = '<p class="muted">Type at least 2 characters.</p>'; return; }
    const { users } = await api('/api/users/search?q=' + encodeURIComponent(q));
    $('#results').innerHTML = users.map((u) => person(u, u.blocked_by_me ? btn('unblock', u.id, 'Unblock') : rel(u))).join('') || '<p class="muted">No users found</p>';
  }
  document.addEventListener('click', async (e) => {
    const b = e.target.closest('button[data-act]'); if (!b) return;
    const id = b.dataset.id;
    const calls = {
      request: () => api('/api/contacts/request', { method: 'POST', body: { userId: +id } }),
      accept: () => api(`/api/contacts/${id}/accept`, { method: 'POST' }),
      decline: () => api(`/api/contacts/${id}/decline`, { method: 'POST' }),
      cancel: () => api(`/api/contacts/requests/${id}`, { method: 'DELETE' }),
      remove: () => api(`/api/contacts/${id}`, { method: 'DELETE' }),
      block: () => api(`/api/users/${id}/block`, { method: 'POST' }),
      unblock: () => api(`/api/users/${id}/block`, { method: 'DELETE' }),
    };
    if (['remove', 'block'].includes(b.dataset.act) && !(await confirmBox(b.dataset.act === 'block' ? 'Block this user?' : 'Remove this contact?', 'Yes'))) return;
    try { await calls[b.dataset.act](); await load(); await search(); } catch (err) { fail(err); }
  });
  $('#q').addEventListener('input', debounce(() => search().catch(fail), 250));
  io().on('contacts:changed', () => { load(); search(); });
  load().then(search).catch(fail);
})();
