(() => {
  const form = $('#login-form'), mfa = $('#mfa-form');
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const r = await api('/api/auth/login', { method: 'POST', body: Object.fromEntries(new FormData(form)) });
      if (r.mfa_required) { form.hidden = true; mfa.hidden = false; mfa.code.focus(); return; }
      location.href = '/';
    } catch (err) { $('#err').textContent = err.message; }
  });
  mfa.addEventListener('submit', async (e) => {
    e.preventDefault();
    try { await api('/api/auth/mfa', { method: 'POST', body: { code: mfa.code.value } }); location.href = '/'; }
    catch (err) { $('#mfa-err').textContent = err.message; if (err.status === 401 && /Sign in again/.test(err.message)) { mfa.hidden = true; form.hidden = false; } }
  });
})();
