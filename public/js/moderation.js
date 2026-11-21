(() => {
  let selected = null;
  async function loadList() {
    const s = $('#status').value;
    const { reports } = await api('/api/moderation/reports' + (s ? `?status=${s}` : ''));
    $('#reports').innerHTML = reports.map((r) => `<div data-id="${r.id}" style="cursor:pointer;${selected === r.id ? 'background:var(--mine)' : ''}"><div class="grow"><b>#${r.id}</b> ${r.message_id ? '💬 message' : '👤 user'} · @${esc(r.reported_username || 'deleted')}<div class="hint">${esc(r.reason.slice(0, 80))} · by @${esc(r.reporter_username || '?')} · ${new Date(r.created_at).toLocaleString()}</div></div><span class="badge ${r.status === 'open' ? '' : 'gray'}">${r.status}</span></div>`).join('') || '<p class="muted">No reports.</p>';
  }
  async function show(id) {
    selected = id;
    const d = await api('/api/moderation/reports/' + id);
    const r = d.report, open = r.status === 'open';
    const suspended = d.reported && d.reported.suspended_until > Date.now();
    $('#detail').innerHTML = `<h2>Report #${r.id} <span class="badge ${open ? '' : 'gray'}">${r.status}</span></h2>
      <p><b>Reason:</b> ${esc(r.reason)}</p>
      <p>Reported user: ${d.reported ? `<a href="/u/${esc(d.reported.username)}">${esc(d.reported.display_name)} (@${esc(d.reported.username)})</a> ${suspended ? `<span class="badge">suspended until ${new Date(d.reported.suspended_until).toLocaleString()}</span>` : ''}` : 'deleted'}</p>
      ${r.message_id ? `<h3>Reported message and context</h3><div class="ctx stack" style="background:var(--bg);padding:.6em;border-radius:8px">${d.context.map((m) => `<div class="msg ${m.id === r.message_id ? 'hl' : ''}"><div class="bubble"><div class="who">${esc(m.sender.display_name)}</div><span class="text">${m.deleted ? '<i>deleted</i>' : esc(m.body)}</span><div class="foot">${new Date(m.created_at).toLocaleString()}</div></div></div>`).join('') || '<i>Message no longer available</i>'}</div>
      ${d.message_deleted && r.snapshot ? `<p class="hint">Snapshot at report time: “${esc(r.snapshot)}”</p>` : ''}` : ''}
      ${r.resolution ? `<p class="hint">Resolution: ${esc(r.resolution)}</p>` : ''}
      <div class="row wrap" style="margin-top:1em">
        ${open ? '<button data-a="dismiss">Dismiss</button>' : ''}
        ${r.message_id && !d.message_deleted ? '<button class="danger" data-a="delete">Delete message</button>' : ''}
        ${d.reported ? '<button class="danger" data-a="suspend">Suspend user…</button>' : ''}
      </div>`;
    $('#detail').onclick = async (e) => {
      const a = e.target.dataset.a; if (!a) return;
      try {
        if (a === 'dismiss') await api(`/api/moderation/reports/${id}/dismiss`, { method: 'POST', body: {} });
        if (a === 'delete' && await confirmBox('Delete this message for everyone?', 'Delete')) await api(`/api/moderation/reports/${id}/delete-message`, { method: 'POST' });
        if (a === 'suspend') {
          const m = modal('<h2>Suspend user</h2><form class="stack"><label>Days<input name="days" type="number" min="1" max="3650" value="7" required></label><label>Reason<input name="reason" maxlength="200"></label><div class="btns"><button type="button" data-x>Cancel</button><button class="danger">Suspend</button></div></form>');
          $('[data-x]', m.el).onclick = m.close;
          $('form', m.el).onsubmit = async (ev) => { ev.preventDefault(); try { await api(`/api/moderation/reports/${id}/suspend`, { method: 'POST', body: { days: +ev.target.days.value, reason: ev.target.reason.value } }); m.close(); toast('User suspended'); await loadList(); await show(id); } catch (er) { fail(er); } };
          return;
        }
        await loadList(); await show(id);
      } catch (err) { fail(err); }
    };
  }
  $('#reports').addEventListener('click', (e) => { const r = e.target.closest('[data-id]'); if (r) show(+r.dataset.id).then(loadList).catch(fail); });
  $('#status').addEventListener('change', () => loadList().catch(fail));
  loadList().catch(fail);
})();
