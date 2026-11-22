// SEC-05: avatars and group pictures are served only through this authorised route (no public static folder).
const router = require('express').Router();
const db = require('../db');
const path = require('path');
const policy = require('../policy');
const chats = require('../models/chats');
const uploads = require('../lib/uploads');
const { sendUserFile } = require('../lib/serve');
const { HttpError } = require('../lib/util');

const NAME = /^[a-f0-9]{32}\.webp$/;

router.get('/:name', (req, res, next) => {
  try {
    if (!req.user) throw new HttpError(401, 'Not authenticated');
    const name = req.params.name;
    if (!NAME.test(name)) throw new HttpError(404, 'File not found');
    const owner = db.prepare('SELECT * FROM users WHERE avatar = ?').get(name);
    const chat = owner ? null : db.prepare('SELECT * FROM chats WHERE picture = ?').get(name);
    if (!owner && !chat) throw new HttpError(404, 'File not found');
    policy.enforce('avatar.read', req.user, { owner, chat, member: chat ? chats.getMember(chat.id, req.user.id) : null });
    sendUserFile(res, path.join(uploads.dirs.avatars, name), { mime: 'image/webp', filename: 'avatar.webp', inline: true });
  } catch (e) { next(e); }
});
module.exports = router;
