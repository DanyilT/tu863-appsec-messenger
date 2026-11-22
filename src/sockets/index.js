const { Server } = require('socket.io');
const bus = require('./bus');
const users = require('../models/users');
const chats = require('../models/chats');
const contacts = require('../models/contacts');
const messages = require('../models/messages');
const config = require('../config');
const sessionStore = require('../lib/sessionStore');

/**
 * SEC-02: the handshake must come from our own origin. Browsers always send Origin on WebSocket upgrades and
 * on cross-site polling requests, so a mismatch is rejected. A missing Origin is accepted only for same-origin
 * polling (Sec-Fetch-Site: same-origin) or non-browser clients, which do not carry a victim's cookie.
 */
function originAllowed(req) {
  const origin = req.headers.origin;
  if (!origin) {
    const site = req.headers['sec-fetch-site'];
    return !site || site === 'same-origin' || site === 'none';
  }
  if (config.allowedOrigins.includes(origin)) return true;
  try { return new URL(origin).host === req.headers.host; } catch { return false; }
}

function init(httpServer, sessionMiddleware) {
  const io = new Server(httpServer, { allowRequest: (req, cb) => cb(originAllowed(req) ? null : 'Origin not allowed', originAllowed(req)) });
  bus.set(io);
  io.engine.use(sessionMiddleware);

  io.use((socket, next) => {
    const uid = socket.request.session && socket.request.session.userId;
    const u = uid && users.byId.get(uid);
    if (!u || users.isSuspended(u) || !sessionStore.isValid(socket.request.sessionID)) return next(new Error('unauthorized'));
    socket.userId = u.id;
    socket.sid = socket.request.sessionID;
    next();
  });

  // Long-lived sockets must not outlive their session: re-check on every event and on a timer.
  const stillValid = (socket) => {
    const u = users.byId.get(socket.userId);
    if (sessionStore.isValid(socket.sid) && u && !users.isSuspended(u)) return true;
    socket.disconnect(true); return false;
  };
  io.sweep = () => { for (const s of io.of('/').sockets.values()) stillValid(s); };
  const timer = setInterval(io.sweep, 30000); timer.unref();

  const audience = (id) => [...new Set([...chats.peerIds(id), ...contacts.contactIds(id)])];

  io.on('connection', (socket) => {
    const me = socket.userId;
    socket.join(`u:${me}`);
    socket.join(`s:${socket.sid}`);
    socket.use((_ev, next) => (stillValid(socket) ? next() : next(new Error('session expired'))));
    for (const cid of chats.chatIdsFor(me)) {
      socket.join(`chat:${cid}`);
      // everything waiting for me counts as delivered now
      const before = chats.getMember(cid, me).last_delivered_id;
      const max = messages.markDelivered(cid, me);
      if (max > before) bus.toChat(cid, 'receipt', { chat_id: cid, user_id: me, last_delivered_id: max });
    }
    const n = (bus.online.get(me) || 0) + 1;
    bus.online.set(me, n);
    if (n === 1) bus.toUsers(audience(me), 'presence', { user_id: me, online: true });

    socket.on('typing', (data) => {
      sessionStore.touchActivity(socket.sid);
      const cid = data && parseInt(data.chatId, 10);
      if (!cid || !chats.getMember(cid, me)) return;
      socket.to(`chat:${cid}`).emit('typing', { chat_id: cid, user_id: me, typing: !!data.typing });
    });

    socket.on('chat:read', (data) => {
      sessionStore.touchActivity(socket.sid);
      const cid = data && parseInt(data.chatId, 10);
      if (!cid || !chats.getMember(cid, me)) return;
      const r = messages.markRead(cid, me, parseInt(data.upTo, 10) || undefined);
      bus.toChat(cid, 'receipt', { chat_id: cid, user_id: me, ...r });
    });

    socket.on('disconnect', () => {
      const left = (bus.online.get(me) || 1) - 1;
      if (left <= 0) {
        bus.online.delete(me);
        const now = Date.now();
        users.update(me, { last_seen: now });
        bus.toUsers(audience(me), 'presence', { user_id: me, online: false, last_seen: now });
      } else bus.online.set(me, left);
    });
  });
  return io;
}
module.exports = { init };
