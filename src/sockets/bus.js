// Thin wrapper so routes can emit real-time events; no-op when Socket.IO is not attached (tests).
let io = null;
const online = new Map(); // userId -> connection count
module.exports = {
  set(i) { io = i; },
  get io() { return io; },
  online,
  isOnline: (id) => (online.get(id) || 0) > 0,
  toChat(chatId, ev, payload) { if (io) io.to(`chat:${chatId}`).emit(ev, payload); },
  toUser(userId, ev, payload) { if (io) io.to(`u:${userId}`).emit(ev, payload); },
  toUsers(ids, ev, payload) { for (const id of ids) this.toUser(id, ev, payload); },
  joinChat(userId, chatId) { if (io) io.in(`u:${userId}`).socketsJoin(`chat:${chatId}`); },
  leaveChat(userId, chatId) { if (io) io.in(`u:${userId}`).socketsLeave(`chat:${chatId}`); },
  disconnectUser(userId) { if (io) io.in(`u:${userId}`).disconnectSockets(true); },
  disconnectUserExcept(userId, sid) { if (io) io.in(`u:${userId}`).except(`s:${sid}`).disconnectSockets(true); },
  disconnectSession(sid) { if (io) io.in(`s:${sid}`).disconnectSockets(true); },
};
