(() => {
  let me;
  const form = $('#prof-form');
  async function load() {
    me = (await api('/api/me')).user;
    form.display_name.value = me.display_name; form.status_text.value = me.status_text; form.bio.value = me.bio;
    $('#ident').textContent = `@${me.username} · ${me.email} · role: ${me.role}`;
    $('#av').outerHTML = avatarHtml(me.display_name, me.avatar, { cls: 'xl' }).replace('class="avatar', 'id="av" class="avatar');
    await drawKeys();
  }
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    try { await api('/api/me', { method: 'PATCH', body: { display_name: form.display_name.value, status_text: form.status_text.value, bio: form.bio.value } }); toast('Profile saved'); load(); } catch (err) { fail(err); }
  });
  $('#avatar-file').addEventListener('change', async (e) => {
    const f = new FormData(); f.append('avatar', e.target.files[0]);
    try { await api('/api/me/avatar', { method: 'POST', form: f }); toast('Picture updated'); load(); } catch (err) { fail(err); }
  });
  $('#avatar-rm').addEventListener('click', () => api('/api/me/avatar', { method: 'DELETE' }).then(load).catch(fail));
  $('#pw-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try { await api('/api/me/password', { method: 'POST', body: { current: e.target.current.value, password: e.target.password.value } }); e.target.reset(); toast('Password changed'); } catch (err) { fail(err); }
  });
  $('#del-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!(await confirmBox('Delete your account permanently? This cannot be undone.', 'Delete account'))) return;
    try { await api('/api/me', { method: 'DELETE', body: { password: e.target.password.value } }); location.href = '/login'; } catch (err) { fail(err); }
  });

  async function drawKeys() {
    const box = $('#keys');
    if (!E2E.supported) { box.innerHTML = '<p class="muted">Web Crypto is not available in this browser (HTTPS or localhost required).</p>'; return; }
    const st = await E2E.status(me.id, me.public_key);
    const fp = me.public_key ? await E2E.fingerprint(me.public_key) : null;
    const here = ['ok', 'unpublished'].includes(st.state);
    box.innerHTML = `<p class="muted">Used for end-to-end encrypted chats. The private key stays in this browser (IndexedDB).</p>
      ${fp ? `<p>Your public key fingerprint:</p><div class="fp">${esc(fp)}</div>` : '<p>No key published yet.</p>'}
      <p>${{ ok: '✅ This browser holds your private key.', unpublished: '⚠️ Key present locally but not published.', missing: 'This browser has no key.', 'missing-published': '⚠️ Your account has a key, but this browser does not hold the private key. Import a backup to read your encrypted chats here.', mismatch: '⚠️ This browser holds a different key than the one published. Import your backup or regenerate.' }[st.state]}</p>
      <div class="row wrap">
        ${!here || st.state === 'missing' ? '<button class="primary" id="k-new">Generate key</button>' : ''}
        ${here ? '<button id="k-exp">Export backup…</button>' : ''}
        <button id="k-imp">Import backup…</button>
        ${here ? '<button class="danger" id="k-regen">Replace key…</button>' : ''}
      </div>`;
    const on = (id, fn) => { const e = $('#' + id); if (e) e.onclick = () => fn().catch(fail); };
    on('k-new', async () => { await E2E.setup(me.id); toast('Key generated'); load(); });
    on('k-regen', async () => { if (await confirmBox('Replace your key? Messages encrypted for the old key will become unreadable here and your contacts will see a key-change warning.', 'Replace key')) { await E2E.setup(me.id); toast('New key generated'); load(); } });
    on('k-exp', async () => {
      const pass = await promptBox('Backup passphrase', 'Choose a strong passphrase (min 8 characters). You need it to import the backup.', { type: 'password', okLabel: 'Export' });
      if (!pass) return; if (pass.length < 8) throw new Error('Passphrase too short');
      const text = await E2E.exportBackup(me.id, pass);
      const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' })); a.download = `messenger-key-backup-${me.username}.json`; a.click();
    });
    on('k-imp', async () => {
      const m = modal('<h2>Import key backup</h2><form class="stack"><label>Backup file<input type="file" name="f" accept=".json,application/json" required></label><label>Passphrase<input type="password" name="p" required></label><div class="btns"><button type="button" data-x>Cancel</button><button class="primary">Import</button></div></form>');
      $('[data-x]', m.el).onclick = m.close;
      $('form', m.el).onsubmit = async (e) => { e.preventDefault(); try { await E2E.importBackup(me.id, await e.target.f.files[0].text(), e.target.p.value); m.close(); toast('Key imported'); load(); } catch (err) { fail(err); } };
    });
  }
  load().catch(fail);
})();
