(() => {
  const p = $('#profile'); if (!p) return;
  const id = +p.dataset.id; let rel = p.dataset.relation, blocked = p.dataset.blocked === 'true';
  const name = p.dataset.name;
  function draw() {
    const acts = [];
    if (!blocked) {
      if (rel === 'none') acts.push('<button class="primary" data-a="request">Add contact</button>');
      if (rel === 'outgoing') acts.push('<span class="muted">Contact request sent</span>');
      if (rel === 'incoming') acts.push('<button class="primary" data-a="request">Accept request</button>');
      if (rel === 'contact') acts.push('<button class="danger" data-a="remove">Remove contact</button>');
      acts.push('<button class="primary" data-a="dm">Message</button><button data-a="dm-e2e">🔒 Encrypted message</button>');
    }
    acts.push(blocked ? '<button data-a="unblock">Unblock</button>' : '<button class="danger" data-a="block">Block</button>');
    acts.push('<button class="danger" data-a="report">Report</button>');
    $('#actions').innerHTML = acts.join('');
  }
  async function showFp() {
    if (!E2E.supported) return;
    const [{ user }, { user: me }] = await Promise.all([api(`/api/users/${id}`), api('/api/me')]);
    const box = $('#fp'); box.textContent = '';
    const h = document.createElement('h3'); h.textContent = 'Encryption keys'; box.append(h);
    const fp = await E2E.fingerprint(user);
    if (!fp) { const p = document.createElement('p'); p.className = 'hint'; p.textContent = 'This user has not set up end-to-end encryption yet.'; box.append(p); return; }
    const st = await E2E.pin(me.id, user);
    const d = document.createElement('div'); d.className = 'fp'; d.textContent = fp;
    const status = document.createElement('p');
    status.textContent = st.state === 'changed' ? '⚠️ Their keys changed since you last trusted them. Review before sending encrypted messages.' : st.verified ? '✅ You verified this contact’s keys.' : 'Keys are pinned on first use but not verified yet.';
    const btn = document.createElement('button'); btn.textContent = 'Verify keys…';
    btn.onclick = async () => { await E2EUI.review(me, user); showFp().catch(() => {}); };
    box.append(d, status, btn);
  }
  $('#actions').addEventListener('click', async (e) => {
    const a = e.target.dataset.a; if (!a) return;
    try {
      if (a === 'request') { const r = await api('/api/contacts/request', { method: 'POST', body: { userId: id } }); rel = r.status === 'accepted' ? 'contact' : 'outgoing'; }
      if (a === 'remove' && await confirmBox('Remove this contact?', 'Remove')) { await api(`/api/contacts/${id}`, { method: 'DELETE' }); rel = 'none'; }
      if (a === 'block' && await confirmBox(`Block ${name}?`, 'Block')) { await api(`/api/users/${id}/block`, { method: 'POST' }); blocked = true; rel = 'none'; }
      if (a === 'unblock') { await api(`/api/users/${id}/block`, { method: 'DELETE' }); blocked = false; }
      if (a === 'report') { const r = await promptBox('Report user', 'Reason', { multiline: true, okLabel: 'Send report' }); if (r) { await api('/api/reports', { method: 'POST', body: { userId: id, reason: r } }); toast('Report sent'); } }
      if (a === 'dm' || a === 'dm-e2e') {
        const mode = a === 'dm' ? 'standard' : 'e2e';
        const { chat } = await api('/api/chats', { method: 'POST', body: { type: 'direct', userId: id, mode } });
        location.href = '/#c' + chat.id;
      }
      draw();
    } catch (err) { fail(err); }
  });
  draw(); showFp().catch(() => {});
})();
