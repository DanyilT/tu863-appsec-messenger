(() => {
  const ME = +document.body.dataset.me;
  const fmt = (t) => (t ? new Date(t).toLocaleString() : '—');
  async function stats() {
    const { stats: s, audit } = await api('/api/admin/stats');
    const items = [['Users', s.users], ['Chats', s.chats], ['Groups', s.groups], ['E2E chats', s.e2e_chats], ['Messages', s.messages], ['Open reports', s.reports_open], ['All reports', s.reports_total], ['Suspended', s.suspended]];
    $('#stats').innerHTML = items.map(([l, v]) => `<div class="stat"><b>${v}</b><span>${l}</span></div>`).join('');
    $('#audit').innerHTML = `<table><tr><th>When</th><th>Actor</th><th>Action</th><th>Detail</th></tr>${audit.map((a) => `<tr><td>${fmt(a.created_at)}</td><td>${esc(a.actor || '')}</td><td>${esc(a.action)}</td><td>${esc(a.detail || '')}</td></tr>`).join('')}</table>`;
  }
  async function users() {
    const { users } = await api('/api/admin/users?q=' + encodeURIComponent($('#uq').value));
    $('#users').innerHTML = `<table><tr><th>ID</th><th>User</th><th>Email</th><th>Role</th><th>Status</th><th>Joined</th><th></th></tr>${users.map((u) => `<tr data-id="${u.id}"><td>${u.id}</td><td>${esc(u.display_name)} <span class="muted">@${esc(u.username)}</span></td><td>${esc(u.email)}</td>
      <td><select data-role ${u.id === ME ? 'disabled' : ''}>${['user', 'moderator', 'admin'].map((r) => `<option ${r === u.role ? 'selected' : ''}>${esc(r)}</option>`).join('')}</select></td>
      <td>${u.suspended_until > Date.now() ? `<span class="badge">suspended → ${fmt(u.suspended_until)}</span>` : 'active'}</td><td>${fmt(u.created_at)}</td>
      <td><button class="small" data-a="view">View</button><button class="small" data-a="edit">Edit</button>${u.id === ME ? '' : (u.suspended_until > Date.now() ? '<button class="small" data-a="unsuspend">Unsuspend</button>' : '<button class="small" data-a="suspend">Suspend</button>')}${u.id === ME ? '' : '<button class="small danger" data-a="delete">Delete</button>'}</td></tr>`).join('')}</table>`;
  }
  async function groups() {
    const { groups } = await api('/api/admin/groups');
    $('#groups').innerHTML = `<table><tr><th>ID</th><th>Name</th><th>Mode</th><th>Owner</th><th>Members</th><th>Messages</th><th>Created</th><th></th></tr>${groups.map((g) => `<tr data-gid="${g.id}"><td>${g.id}</td><td>${esc(g.name)}</td><td>${g.mode === 'e2e' ? '🔒 e2e' : 'standard'}</td><td>${esc(g.owner_username || '—')}</td><td>${g.member_count}</td><td>${g.message_count}</td><td>${fmt(g.created_at)}</td><td><button class="small danger" data-a="del-group">Delete</button></td></tr>`).join('')}</table>`;
  }
  const refresh = () => Promise.all([stats(), users(), groups()]).catch(fail);

  $('#users').addEventListener('change', async (e) => {
    if (!e.target.matches('[data-role]')) return;
    const id = e.target.closest('tr').dataset.id;
    try { await api(`/api/admin/users/${id}/role`, { method: 'PUT', body: { role: e.target.value } }); toast('Role updated'); stats(); } catch (err) { fail(err); users(); }
  });
  document.addEventListener('click', async (e) => {
    const a = e.target.dataset.a; if (!a) return;
    const tr = e.target.closest('tr'); const id = tr && (tr.dataset.id || tr.dataset.gid);
    try {
      if (a === 'view') {
        const d = await api(`/api/admin/users/${id}`); const u = d.user;
        const m = modal(`<h2>${esc(u.display_name)} <span class="muted">@${esc(u.username)}</span></h2><p>${esc(u.email)} · ${esc(u.role)}</p><p>${esc(u.bio || '')}</p>
          <p>Messages: <b>${d.stats.messages}</b> · Chats: <b>${d.stats.chats}</b> · Reports against: <b>${d.stats.reports_against}</b></p><p>Joined ${fmt(u.created_at)} · Last seen ${fmt(u.last_seen)}</p>
          ${u.suspended_until > Date.now() ? `<p class="alert">Suspended until ${fmt(u.suspended_until)}: ${esc(u.suspend_reason || '')}</p>` : ''}<div class="btns"><button>Close</button></div>`);
        $('button', m.el).onclick = m.close;
      }
      if (a === 'edit') {
        const { user: u } = await api(`/api/admin/users/${id}`);
        const m = modal(`<h2>Edit user</h2><form class="stack"><label>Username<input name="username" value="${esc(u.username)}"></label><label>Display name<input name="display_name" value="${esc(u.display_name)}"></label><label>Email<input name="email" value="${esc(u.email)}"></label><label>Status<input name="status_text" value="${esc(u.status_text)}"></label><label>Bio<textarea name="bio">${esc(u.bio)}</textarea></label><label>New password (optional)<input name="password" type="password" minlength="8"></label><div class="btns"><button type="button" data-x>Cancel</button><button class="primary">Save</button></div></form>`);
        $('[data-x]', m.el).onclick = m.close;
        $('form', m.el).onsubmit = async (ev) => { ev.preventDefault(); const body = Object.fromEntries(new FormData(ev.target)); if (!body.password) delete body.password; try { await api(`/api/admin/users/${id}`, { method: 'PATCH', body }); m.close(); toast('Saved'); refresh(); } catch (er) { fail(er); } };
      }
      if (a === 'suspend') {
        const m = modal('<h2>Suspend user</h2><form class="stack"><label>Days<input name="days" type="number" min="1" max="3650" value="7" required></label><label>Reason<input name="reason" maxlength="200"></label><div class="btns"><button type="button" data-x>Cancel</button><button class="danger">Suspend</button></div></form>');
        $('[data-x]', m.el).onclick = m.close;
        $('form', m.el).onsubmit = async (ev) => { ev.preventDefault(); try { await api(`/api/admin/users/${id}/suspend`, { method: 'POST', body: { days: +ev.target.days.value, reason: ev.target.reason.value } }); m.close(); refresh(); } catch (er) { fail(er); } };
      }
      if (a === 'unsuspend') { await api(`/api/admin/users/${id}/unsuspend`, { method: 'POST' }); refresh(); }
      if (a === 'delete' && await confirmBox('Permanently delete this user? Their direct chats are removed; group messages stay as "Deleted user".', 'Delete user')) { await api(`/api/admin/users/${id}`, { method: 'DELETE' }); refresh(); }
      if (a === 'del-group' && await confirmBox('Delete this group and all its messages?', 'Delete group')) { await api(`/api/admin/groups/${id}`, { method: 'DELETE' }); refresh(); }
    } catch (err) { fail(err); }
  });
  $('#uq').addEventListener('input', debounce(() => users().catch(fail), 250));
  $$('.tabs button').forEach((b) => b.addEventListener('click', () => {
    $$('.tabs button').forEach((x) => x.classList.toggle('active', x === b));
    ['users', 'groups', 'audit'].forEach((t) => { $('#tab-' + t).hidden = t !== b.dataset.tab; });
  }));
  refresh();
})();
