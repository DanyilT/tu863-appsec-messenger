const router = require('express').Router();
const bcrypt = require('bcryptjs');
const users = require('../models/users');
const { wrap, bad, str, USERNAME_RE, EMAIL_RE } = require('../lib/util');
const bus = require('../sockets/bus');

const fails = new Map(); // simple in-memory login throttle
function throttled(key) {
  const f = fails.get(key);
  return f && f.count >= 8 && Date.now() - f.first < 15 * 60000;
}
function noteFail(key) {
  const f = fails.get(key);
  if (!f || Date.now() - f.first > 15 * 60000) fails.set(key, { count: 1, first: Date.now() }); else f.count++;
}

router.post('/register', wrap((req, res) => {
  const username = str(req.body.username, 24), display = str(req.body.display_name, 50) || username;
  const email = str(req.body.email, 120).toLowerCase(), password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!USERNAME_RE.test(username)) throw bad('Username must be 3-24 characters: letters, digits or underscore');
  if (!EMAIL_RE.test(email)) throw bad('Enter a valid email address');
  if (password.length < 8) throw bad('Password must be at least 8 characters');
  if (users.byUsername.get(username)) throw bad('That username is taken');
  if (users.byEmail.get(email)) throw bad('That email is already registered');
  const first = users.count.get().c === 0;
  const u = users.create({ username, display_name: display, email, password_hash: bcrypt.hashSync(password, 10), role: first ? 'admin' : 'user' });
  req.session.regenerate((err) => {
    if (err) throw err;
    req.session.userId = u.id;
    res.status(201).json({ user: users.publicView(u) });
  });
}));

router.post('/login', wrap((req, res) => {
  const id = str(req.body.username, 120), password = typeof req.body.password === 'string' ? req.body.password : '';
  const key = `${req.ip}|${id.toLowerCase()}`;
  if (throttled(key)) return res.status(429).json({ error: 'Too many attempts. Try again later.' });
  const u = users.byUsername.get(id) || users.byEmail.get(id);
  if (!u || !bcrypt.compareSync(password, u.password_hash)) { noteFail(key); return res.status(401).json({ error: 'Invalid username or password' }); }
  if (users.isSuspended(u)) {
    return res.status(403).json({ error: `Account suspended until ${new Date(u.suspended_until).toLocaleString()}${u.suspend_reason ? ': ' + u.suspend_reason : ''}` });
  }
  fails.delete(key);
  req.session.regenerate((err) => {
    if (err) throw err;
    req.session.userId = u.id;
    res.json({ user: users.publicView(u) });
  });
}));

function logout(req, res) {
  const uid = req.session.userId;
  req.session.destroy(() => {
    if (uid) bus.disconnectUser(uid);
    res.clearCookie('sid');
    if (req.accepts(['json', 'html']) === 'json') return res.json({ ok: true });
    res.redirect('/login');
  });
}
router.post('/logout', logout);

module.exports = router;
module.exports.logout = logout;
