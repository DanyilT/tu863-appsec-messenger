$('#reg-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try { await api('/api/auth/register', { method: 'POST', body: Object.fromEntries(new FormData(e.target)) }); location.href = '/'; }
  catch (err) { $('#err').textContent = err.message; }
});
