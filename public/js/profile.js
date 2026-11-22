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
    if (!E2E.supported) { box.textContent = 'Web Crypto is not available in this browser (HTTPS or localhost required).'; return; }
    const st = await E2E.status(me.id, me);
    const fp = await E2E.fingerprint(me);
    const msg = { ok: '✅ This browser holds your private keys (non-extractable).', unpublished: '⚠️ Keys exist in this browser but are not published yet.', missing: 'No keys yet. Create them to use end-to-end encrypted chats.',
      'missing-published': '⚠️ Your account has published keys, but this browser does not hold the private keys. Import your backup to read your encrypted chats here.', mismatch: '⚠️ This browser holds different keys than the ones your account publishes. Import the matching backup or replace your keys.', unsupported: '' }[st.state];
    box.innerHTML = `<p class="muted">Used for end-to-end encrypted chats: an RSA key pair to decrypt and an ECDSA key pair to sign your messages. Private keys never leave this browser; the only copy is the passphrase-protected backup made when the keys are created.</p>
      ${fp ? `<p>Your key fingerprint:</p><div class="fp">${esc(fp)}</div>` : ''}<p>${msg}</p>
      <div class="row wrap">
        ${st.state === 'missing' ? '<button class="primary" id="k-new">Create keys…</button>' : ''}
        ${st.state === 'unpublished' ? '<button class="primary" id="k-pub">Publish keys…</button>' : ''}
        <button id="k-imp">Import backup…</button>
        ${st.state !== 'missing' ? '<button class="danger" id="k-regen">Replace keys…</button>' : ''}
      </div><div id="k-events"></div>`;
    const on = (id, fn) => { const e = $('#' + id); if (e) e.onclick = () => fn().catch(fail); };
    on('k-new', async () => { if (await E2EUI.setup(me)) { toast('Keys created and published'); load(); } });
    on('k-regen', async () => { if (await confirmBox('Replace your keys? Messages encrypted for the old keys become unreadable here, and your contacts are notified that your keys changed.', 'Replace keys')) { if (await E2EUI.setup(me, { replace: true })) { toast('New keys published'); load(); } } });
    on('k-imp', async () => { if (await E2EUI.importBackup(me)) { toast('Keys imported'); load(); } });
    on('k-pub', async () => {
      const auth = await E2EUI.reauth(me); if (!auth) return;
      await E2E.publish({ encPub: st.rec.encPub, signPub: st.rec.signPub }, auth); toast('Keys published'); load();
    });
    const { events } = await api('/api/me/key-events');
    if (events.length) {
      const h = document.createElement('h3'); h.textContent = 'Key history';
      const ul = document.createElement('div'); ul.className = 'list';
      for (const ev of events) { const d = document.createElement('div'); const i = document.createElement('div'); i.className = 'grow hint'; i.textContent = `${new Date(ev.created_at).toLocaleString()} · ${ev.kind === 'set' ? 'published' : 'changed'} · ${ev.new_fingerprint.slice(0, 19)}… · from IP ${ev.ip || '?'}`; d.append(i); ul.append(d); }
      $('#k-events').append(h, ul);
    }
  }
  load().catch(fail);
})();
