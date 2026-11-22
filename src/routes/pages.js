const router = require('express').Router();
const users = require('../models/users');
const contacts = require('../models/contacts');
const { requireAuth, requireAction } = require('../middleware/auth');
const bus = require('../sockets/bus');

const guest = (req, res, next) => (req.user ? res.redirect('/') : next());

router.get('/login', guest, (req, res) => res.render('login', { title: 'Sign in', page: 'login', suspended: req.suspended }));
router.get('/register', guest, (req, res) => res.render('register', { title: 'Create account', page: 'register' }));
router.get('/', requireAuth, (req, res) => res.render('app', { title: 'Messages', page: 'chat', fullscreen: true }));
router.get('/people', requireAuth, (req, res) => res.render('people', { title: 'People', page: 'people' }));
router.get('/profile', requireAuth, (req, res) => res.render('profile', { title: 'Your profile', page: 'profile' }));
router.get('/u/:username', requireAuth, (req, res) => {
  const u = users.byUsername.get(req.params.username);
  if (!u || contacts.isBlocked(u.id, req.user.id)) return res.status(404).render('error', { title: 'Not found', message: 'No such user.' });
  res.render('user', { title: u.display_name, page: 'user', profile: users.publicView(u, { online: bus.isOnline(u.id), ...contacts.relation(req.user.id, u.id) }) });
});
router.get('/moderation', requireAction('page.moderation'), (req, res) => res.render('moderation', { title: 'Moderation', page: 'moderation' }));
router.get('/admin', requireAction('page.admin'), (req, res) => res.render('admin', { title: 'Admin', page: 'admin' }));

module.exports = router;
