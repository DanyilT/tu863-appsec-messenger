(() => {
  let me;
  const form = $('#prof-form');
  async function load() {
    me = (await api('/api/me')).user;
    form.display_name.value = me.display_name; form.status_text.value = me.status_text; form.bio.value = me.bio;
    $('#ident').textContent = `@${me.username} · ${me.email} · role: ${me.role}`;
    $('#av').outerHTML = avatarHtml(me.display_name, me.avatar, { cls: 'xl' }).replace('class="avatar', 'id="av" class="avatar');
    await drawDevices();
    await drawMfa();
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

  // ---- SEC-02: devices ----
  function deviceName(ua) {
    const u = String(ua || '');
    const br = /Edg\//.test(u) ? 'Edge' : /Chrome\//.test(u) ? 'Chrome' : /Firefox\//.test(u) ? 'Firefox' : /Safari\//.test(u) ? 'Safari' : 'Unknown browser';
    const os = /Windows/.test(u) ? 'Windows' : /Android/.test(u) ? 'Android' : /iPhone|iPad/.test(u) ? 'iOS' : /Mac OS/.test(u) ? 'macOS' : /Linux/.test(u) ? 'Linux' : '';
    return os ? `${br} on ${os}` : br;
  }
  async function drawDevices() {
    const { sessions } = await api('/api/me/sessions');
    const box = $('#devices'); box.textContent = '';
    for (const s of sessions) {
      const row = document.createElement('div');
      const info = document.createElement('div'); info.className = 'grow';
      const b = document.createElement('b'); b.textContent = deviceName(s.user_agent) + (s.current ? ' (this device)' : '');
      const meta = document.createElement('div'); meta.className = 'hint';
      meta.textContent = `IP ${s.ip || '?'} · signed in ${new Date(s.created_at).toLocaleString()} · last active ${new Date(s.last_seen).toLocaleString()}`;
      const ua = document.createElement('div'); ua.className = 'hint'; ua.textContent = s.user_agent || '';
      info.append(b, meta, ua); row.append(info);
      if (!s.current) {
        const btn = document.createElement('button'); btn.className = 'small'; btn.textContent = 'Revoke';
        btn.onclick = () => api(`/api/me/sessions/${s.id}`, { method: 'DELETE' }).then(drawDevices).catch(fail);
        row.append(btn);
      }
      box.append(row);
    }
  }
  $('#revoke-others').onclick = async () => {
    if (!(await confirmBox('Sign out of every other device?', 'Sign out others'))) return;
    try { const r = await api('/api/me/sessions/revoke-others', { method: 'POST' }); toast(`Signed out ${r.revoked} other session(s)`); drawDevices(); } catch (err) { fail(err); }
  };

  // ---- SEC-01: two-factor authentication ----
  function showRecoveryCodes(codes) {
    const m = modal(`<h2>Recovery codes</h2><p class="alert">Save these codes now. Each works once if you lose your authenticator, and <b>they will not be shown again</b>.</p>
      <pre class="fp" id="rc">${codes.map(esc).join('\n')}</pre><div class="btns"><button type="button" id="rc-dl">Download</button><button class="primary" id="rc-ok">I saved them</button></div>`);
    $('#rc-dl', m.el).onclick = () => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([codes.join('\n') + '\n'], { type: 'text/plain' })); a.download = 'messenger-recovery-codes.txt'; a.click(); };
    $('#rc-ok', m.el).onclick = m.close;
  }
  async function drawMfa() {
    const box = $('#mfa');
    if (!me.mfa_enabled) {
      box.innerHTML = '<p class="muted">Protect your account with a code from an authenticator app (TOTP).</p><button class="primary" id="mfa-on">Enable two-factor authentication</button>';
      $('#mfa-on').onclick = async () => {
        const pass = await promptBox('Confirm your password', 'Password', { type: 'password', okLabel: 'Continue' });
        if (!pass) return;
        try {
          const s = await api('/api/me/mfa/setup', { method: 'POST', body: { password: pass } });
          const m = modal(`<h2>Set up authenticator</h2><p>Scan this QR code with your authenticator app, then enter the 6-digit code to confirm.</p>
            <div class="row"><img id="qr" alt="QR code for the authenticator app" width="220" height="220"></div>
            <p class="hint">Cannot scan? Enter this key manually:</p><div class="fp">${esc(s.secret)}</div>
            <form class="stack"><label>6-digit code<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" required></label><p class="error" id="mfa-err"></p>
            <div class="btns"><button type="button" data-x>Cancel</button><button class="primary">Confirm and enable</button></div></form>`);
          $('#qr', m.el).src = s.qr;
          $('[data-x]', m.el).onclick = m.close;
          $('form', m.el).onsubmit = async (e) => {
            e.preventDefault();
            try { const r = await api('/api/me/mfa/enable', { method: 'POST', body: { code: e.target.code.value } }); m.close(); showRecoveryCodes(r.recovery_codes); await load(); }
            catch (err) { $('#mfa-err', m.el).textContent = err.message; }
          };
        } catch (err) { fail(err); }
      };
    } else {
      box.innerHTML = `<p>✅ Enabled. Recovery codes left: <b>${me.recovery_codes_remaining}</b></p>
        <div class="row wrap"><button id="mfa-regen">New recovery codes…</button><button class="danger" id="mfa-off">Disable…</button></div>`;
      const ask = (title, ok) => new Promise((resolve) => {
        const m = modal(`<h2>${esc(title)}</h2><form class="stack"><label>Password<input type="password" name="password" required autocomplete="current-password"></label>
          <label>Authentication or recovery code<input name="code" required autocomplete="one-time-code"></label><p class="error" id="ask-err"></p>
          <div class="btns"><button type="button" data-x>Cancel</button><button class="primary">${esc(ok)}</button></div></form>`, { onClose: () => resolve(null) });
        $('[data-x]', m.el).onclick = m.close;
        $('form', m.el).onsubmit = (e) => { e.preventDefault(); resolve({ password: e.target.password.value, code: e.target.code.value, m }); };
      });
      $('#mfa-off').onclick = async () => {
        const a = await ask('Disable two-factor authentication', 'Disable'); if (!a) return;
        try { await api('/api/me/mfa/disable', { method: 'POST', body: { password: a.password, code: a.code } }); a.m.close(); toast('Two-factor authentication disabled'); await load(); }
        catch (err) { $('#ask-err', a.m.el).textContent = err.message; }
      };
      $('#mfa-regen').onclick = async () => {
        const a = await ask('Generate new recovery codes', 'Generate'); if (!a) return;
        try { const r = await api('/api/me/mfa/recovery-codes', { method: 'POST', body: { password: a.password, code: a.code } }); a.m.close(); showRecoveryCodes(r.recovery_codes); await load(); }
        catch (err) { $('#ask-err', a.m.el).textContent = err.message; }
      };
    }
  }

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
