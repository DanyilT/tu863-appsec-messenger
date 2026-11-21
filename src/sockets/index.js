const { Server } = require('socket.io');
const bus = require('./bus');
const users = require('../models/users');
const chats = require('../models/chats');
const contacts = require('../models/contacts');
const messages = require('../models/messages');

function init(httpServer, sessionMiddleware) {
  const io = new Server(httpServer);
  bus.set(io);
  io.engine.use(sessionMiddleware);

  io.use((socket, next) => {
    const uid = socket.request.session && socket.request.session.userId;
    const u = uid && users.byId.get(uid);
    if (!u || users.isSuspended(u)) return next(new Error('unauthorized'));
    socket.userId = u.id;
    next();
  });

  const audience = (id) => [...new Set([...chats.peerIds(id), ...contacts.contactIds(id)])];

  io.on('connection', (socket) => {
    const me = socket.userId;
    socket.join(`u:${me}`);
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
      const cid = data && parseInt(data.chatId, 10);
      if (!cid || !chats.getMember(cid, me)) return;
      socket.to(`chat:${cid}`).emit('typing', { chat_id: cid, user_id: me, typing: !!data.typing });
    });

    socket.on('chat:read', (data) => {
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
