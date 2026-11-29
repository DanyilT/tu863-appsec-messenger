/* Dialogs for end-to-end keys (SEC-04): key creation with backup, backup import, re-authentication, key review. */
const E2EUI = (() => {
  const download = (name, text, type = 'application/json') => {
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  };
  const authFields = (me) => `<label>Account password<input type="password" name="password" required autocomplete="current-password"></label>
    ${me.mfa_enabled ? '<label>Authentication or recovery code<input name="code" required autocomplete="one-time-code"></label>' : ''}`;

  /** Re-authentication for sensitive key operations: password, plus an MFA code when MFA is enabled. */
  function reauth(me, title = 'Confirm it is you', text = 'Changing the keys that protect your encrypted chats needs your password.') {
    return new Promise((resolve) => {
      let done = false;
      const m = modal(`<h2>${esc(title)}</h2><p class="muted">${esc(text)}</p><form class="stack">${authFields(me)}<div class="btns"><button type="button" data-x>Cancel</button><button class="primary">Continue</button></div></form>`, { onClose: () => { if (!done) resolve(null); } });
      $('[data-x]', m.el).onclick = m.close;
      $('form', m.el).onsubmit = (e) => { e.preventDefault(); done = true; const f = e.target; const out = { password: f.password.value, code: f.code ? f.code.value : '' }; m.close(); resolve(out); };
    });
  }

  /** Create (or replace) the key pairs. Resolves true when the new keys are installed and published. */
  function setup(me, { replace = false } = {}) {
    return new Promise((resolve) => {
      let finished = false, pending = null;
      const m = modal(`<h2>${replace ? 'Replace your encryption keys' : 'Create your encryption keys'}</h2>
        <p>Two key pairs are generated in this browser: one to decrypt messages and one to sign the messages you send. The private keys are then locked into this browser as <b>non-extractable</b> keys, so the only way to use them elsewhere is the backup file made now.</p>
        ${replace ? '<p class="alert">Your contacts will be told your keys changed. Messages encrypted for the old key cannot be read with the new one.</p>' : ''}
        <form class="stack">
          <label>Backup passphrase (at least ${E2E.MIN_PASSPHRASE} characters)<input type="password" name="pass" autocomplete="new-password"></label>
          <label>Repeat passphrase<input type="password" name="pass2" autocomplete="new-password"></label>
          <label class="check"><input type="checkbox" name="skip"> Skip the backup. If I lose this browser's data I lose access to my old encrypted chats.</label>
          ${authFields(me)}
          <p class="error" id="su-err" role="alert"></p>
          <div class="btns"><button type="button" data-x>Cancel</button><button class="primary" id="su-go">Create keys</button></div>
        </form>`, { onClose: () => { if (!finished) resolve(false); } });
      $('[data-x]', m.el).onclick = m.close;
      $('form', m.el).onsubmit = async (e) => {
        e.preventDefault();
        const f = e.target, err = $('#su-err', m.el), go = $('#su-go', m.el);
        err.textContent = '';
        try {
          const skip = f.skip.checked;
          if (!skip) {
            if ([...f.pass.value].length < E2E.MIN_PASSPHRASE) throw new Error(`The backup passphrase must be at least ${E2E.MIN_PASSPHRASE} characters`);
            if (f.pass.value !== f.pass2.value) throw new Error('The passphrases do not match');
          }
          go.disabled = true; go.textContent = 'Working…';
          pending = pending || await E2E.generate();
          const backup = skip ? null : await E2E.makeBackup(pending, f.pass.value);
          await E2E.publish(pending, { password: f.password.value, code: f.code ? f.code.value : '' }); // re-authenticates
          await E2E.install(me.id, pending);
          if (backup) download(`messenger-key-backup-${me.username}.json`, backup);
          pending = null; finished = true; m.close(); resolve(true);
        } catch (ex) { err.textContent = ex.message; go.disabled = false; go.textContent = 'Create keys'; }
      };
    });
  }

  /** Restore keys from a backup file. Resolves true when keys are installed (and published if they differ). */
  function importBackup(me) {
    return new Promise((resolve) => {
      let finished = false;
      const m = modal(`<h2>Import key backup</h2><form class="stack"><label>Backup file<input type="file" name="f" accept=".json,application/json" required></label>
        <label>Backup passphrase<input type="password" name="p" required autocomplete="off"></label><p class="error" id="ib-err" role="alert"></p>
        <div class="btns"><button type="button" data-x>Cancel</button><button class="primary">Import</button></div></form>`, { onClose: () => { if (!finished) resolve(false); } });
      $('[data-x]', m.el).onclick = m.close;
      $('form', m.el).onsubmit = async (e) => {
        e.preventDefault();
        const err = $('#ib-err', m.el); err.textContent = '';
        try {
          const k = await E2E.readBackup(await e.target.f.files[0].text(), e.target.p.value);
          const same = me.public_key && me.sign_key && me.public_key.n === k.encPub.n && me.sign_key.x === k.signPub.x && me.sign_key.y === k.signPub.y;
          if (!same) {
            const auth = await reauth(me, 'Publish the restored keys', 'This backup holds different keys than your account currently publishes. Your contacts will be told your keys changed.');
            if (!auth) throw new Error('Import cancelled');
            await E2E.publish(k, auth);
          }
          await E2E.install(me.id, k);
          finished = true; m.close(); resolve(true);
        } catch (ex) { err.textContent = ex.message; }
      };
    });
  }

  /**
   * Review a contact's keys: fingerprints, safety number, accept a changed key, mark as verified.
   * Calls onChange() after any change and resolves with the final pin state.
   */
  async function review(me, user, trust = null) {
    // suspect: a first-sight key that earlier messages in the chat do not match; it is pinned only if accepted here
    let suspect = !!(trust && trust.state === 'suspect');
    const render = async () => {
      const st = await E2E.pin(me.id, user, { dryRun: suspect });
      const theirs = await E2E.fingerprint(user), mine = await E2E.fingerprint(me), num = await E2E.safetyNumber(me, user);
      return { st, theirs, mine, num };
    };
    let info = await render();
    return new Promise((resolve) => {
      const m = modal('<div id="rv"></div>', { onClose: () => resolve(info.st) });
      const draw = () => {
        const { st, theirs, mine, num } = info, box = $('#rv', m.el);
        const changed = st.state === 'changed' || (suspect && st.state === 'new');
        box.innerHTML = `<h2>Verify ${esc(user.display_name)}</h2>
          ${suspect && st.state === 'new' ? `<p class="alert">⚠️ <b>This browser has not seen ${esc(user.display_name)}'s key before, and ${trust.mismatch} of their earlier messages in this chat do not match it.</b> Compare the safety number with them before accepting it. This can happen after they reset their keys, or if someone is interfering.</p>` : ''}
          ${changed && st.pinned ? `<p class="alert">⚠️ <b>${esc(user.display_name)}'s keys changed</b> since you last trusted them. Until you accept the new key, you cannot send end-to-end messages to them. This can happen if they reset their keys or switched browsers, or if someone is interfering.</p>
            <p class="hint">Previously trusted fingerprint</p><div class="fp">${esc(st.pinned.replace(/\s+/g, '').match(/.{1,4}/g).join(' '))}</div>` : ''}
          <p class="hint">${changed ? 'New' : 'Their'} key fingerprint</p><div class="fp">${esc(theirs || 'no key')}</div>
          <p class="hint">Your key fingerprint</p><div class="fp">${esc(mine || 'no key')}</div>
          <p class="hint">Safety number (identical on both sides if nobody is in the middle)</p><div class="fp">${esc(num || '—')}</div>
          <p>${st.verified ? '✅ You marked this contact as verified.' : 'Compare the safety number with them in person or over a call, then mark it verified.'}</p>
          <div class="btns">${changed ? '<button class="danger" data-a="accept">Accept new key</button>' : st.verified ? '<button data-a="unverify">Remove verified mark</button>' : '<button class="primary" data-a="verify">Numbers match: mark verified</button>'}<button data-a="close">Close</button></div>`;
      };
      draw();
      m.el.onclick = async (e) => {
        const a = e.target.dataset && e.target.dataset.a; if (!a) return;
        try {
          if (a === 'close') return m.close();
          if (a === 'accept') { await E2E.acceptKey(me.id, user); suspect = false; }
          if (a === 'verify') await E2E.markVerified(me.id, user);
          if (a === 'unverify') await E2E.unverify(me.id, user);
          info = await render(); draw();
        } catch (ex) { fail(ex); }
      };
    });
  }
  return { reauth, setup, importBackup, review, download };
})();
