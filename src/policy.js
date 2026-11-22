/**
 * SEC-03: the single authorisation policy. Every REST route and every Socket.IO event asks this module;
 * anything that is not explicitly allowed here is denied (unknown actions included).
 *
 *   policy.can(action, actor, ctx)      -> boolean (never throws)
 *   policy.enforce(action, actor, ctx)  -> returns ctx or throws HttpError (403/404)
 *   policy.chatFor / messageFor / attachmentFor  -> object-level loaders: non-members get 404, so the
 *                                                   existence of a chat/message/file is never revealed
 */
const db = require('./db');
const users = require('./models/users');
const chats = require('./models/chats');
const messages = require('./models/messages');
const contacts = require('./models/contacts');
const { HttpError } = require('./lib/util');

const RANK = { user: 0, moderator: 1, admin: 2 };
const NOT_FOUND = (what) => ({ status: 404, message: `${what} not found` });
const FORBIDDEN = (message = 'Forbidden') => ({ status: 403, message });
const BAD = (message) => ({ status: 400, message });

const isStaffRole = (r) => r === 'moderator' || r === 'admin';
const isGroupStaff = (m) => !!m && (m.role === 'owner' || m.role === 'admin');
const isSuspendedNow = (u) => users.isSuspended(u);

/** Active (not suspended) admins; the last one can never be demoted, suspended or deleted. */
function isLastAdmin(u) {
  if (!u || u.role !== 'admin') return false;
  const all = db.prepare("SELECT COUNT(*) c FROM users WHERE role = 'admin'").get().c;
  const active = db.prepare("SELECT COUNT(*) c FROM users WHERE role = 'admin' AND (suspended_until IS NULL OR suspended_until <= ?)").get(Date.now()).c;
  return all <= 1 || (!isSuspendedNow(u) && active <= 1);
}

// ---- rules: (actor, ctx) => true | {status, message}. A missing rule means DENY. ----
const R = {
  // --- site access ---
  'page.moderation': (a) => isStaffRole(a.role) || FORBIDDEN('You do not have access to this page.'),
  'page.admin': (a) => a.role === 'admin' || FORBIDDEN('You do not have access to this page.'),
  'moderation.access': (a) => isStaffRole(a.role) || FORBIDDEN(),
  'admin.access': (a) => a.role === 'admin' || FORBIDDEN(),

  // --- accounts / users ---
  'user.view': (a, { target }) => (target && !contacts.isBlocked(target.id, a.id)) || NOT_FOUND('User'),
  'user.block': (a, { target }) => (target && target.id !== a.id) || BAD('Cannot block this user'),
  'account.delete': (a) => !isLastAdmin(a) || FORBIDDEN('The last administrator cannot delete their account'),
  'user.edit': (a) => a.role === 'admin' || FORBIDDEN(),
  'user.setRole': (a, { target, role }) => {
    if (a.role !== 'admin') return FORBIDDEN();                       // moderators cannot change roles
    if (!target) return NOT_FOUND('User');
    if (!(role in RANK)) return BAD('Invalid role');
    if (target.id === a.id) return BAD('You cannot change your own role');
    if (target.role === 'admin' && role !== 'admin' && isLastAdmin(target)) return FORBIDDEN('The last administrator cannot be demoted');
    return true;
  },
  'user.suspend': (a, { target }) => {
    if (!isStaffRole(a.role)) return FORBIDDEN();
    if (!target) return NOT_FOUND('User');
    if (target.id === a.id) return BAD('You cannot suspend yourself');
    if (a.role === 'moderator' && RANK[target.role] >= RANK.moderator) return FORBIDDEN('You cannot suspend a user with an equal or higher role');
    if (isLastAdmin(target)) return FORBIDDEN('The last administrator cannot be suspended');
    return true;
  },
  'user.unsuspend': (a, { target }) => (a.role !== 'admin' ? FORBIDDEN() : (target ? true : NOT_FOUND('User'))),
  'user.delete': (a, { target }) => {
    if (a.role !== 'admin') return FORBIDDEN();                       // moderators cannot delete users
    if (!target) return NOT_FOUND('User');
    if (target.id === a.id) return BAD('Use your profile page to delete your own account');
    if (isLastAdmin(target)) return FORBIDDEN('The last administrator cannot be deleted');
    return true;
  },
  'group.adminDelete': (a, { chat }) => (a.role !== 'admin' ? FORBIDDEN() : (chat && chat.type === 'group' ? true : NOT_FOUND('Group'))),

  // --- contacts ---
  'contact.request': (a, { target }) => {
    if (!target || target.id === a.id) return BAD('Invalid user');
    if (contacts.eitherBlocked(a.id, target.id)) return FORBIDDEN('You cannot send a request to this user');
    return true;
  },
  'contact.respond': (a, { row }) => (row && row.addressee_id === a.id && row.status === 'pending') || NOT_FOUND('Request'),
  'contact.cancel': (a, { row }) => (row && row.requester_id === a.id && row.status === 'pending') || NOT_FOUND('Request'),
  'contact.remove': (a, { row }) => (row && row.status === 'accepted') || NOT_FOUND('Contact'),

  // --- chats (ctx: { chat, member, ... }; the loaders already turned "not a member" into 404) ---
  'chat.create.direct': (a, { target }) => {
    if (!target || target.id === a.id) return BAD('Invalid user');
    if (contacts.eitherBlocked(a.id, target.id)) return FORBIDDEN('You cannot message this user');
    return true;
  },
  'chat.create.group': (a, { targets }) => {
    for (const t of targets) if (contacts.eitherBlocked(a.id, t.id)) return FORBIDDEN('One of the selected users cannot be added to groups by you');
    return true;
  },
  'chat.read': (a, { member }) => !!member || NOT_FOUND('Chat'),
  'chat.markRead': (a, { member }) => !!member || NOT_FOUND('Chat'),
  'chat.mute': (a, { member }) => !!member || NOT_FOUND('Chat'),
  'chat.search': (a, { member }) => !!member || NOT_FOUND('Chat'),
  'chat.send': (a, { chat, member }) => {
    if (!member) return NOT_FOUND('Chat');
    if (chat.type === 'direct') {
      const other = chats.memberIds(chat.id).find((x) => x !== a.id);
      if (!other) return FORBIDDEN('The other participant is gone');
      if (contacts.eitherBlocked(a.id, other)) return FORBIDDEN('You cannot message this user');
    }
    return true;
  },
  'chat.typing': (a, ctx) => R['chat.send'](a, ctx),
  'chat.upload': (a, ctx) => R['chat.send'](a, ctx),
  'chat.update': (a, { chat, member }) => (!member ? NOT_FOUND('Chat') : chat.type !== 'group' ? BAD('Only group chats support this') : isGroupStaff(member) || FORBIDDEN('Only the group owner or admins can do that')),
  'chat.member.add': (a, { chat, member, targets }) => {
    const base = R['chat.update'](a, { chat, member }); if (base !== true) return base;
    for (const t of targets) if (contacts.eitherBlocked(a.id, t.id)) return FORBIDDEN('That user cannot be added by you');
    return true;
  },
  'chat.member.remove': (a, { chat, member, target }) => {
    const base = R['chat.update'](a, { chat, member }); if (base !== true) return base;
    if (!target) return NOT_FOUND('Member');
    if (target.role === 'owner') return FORBIDDEN('The owner cannot be removed');
    if (target.role === 'admin' && member.role !== 'owner') return FORBIDDEN('Only the owner can remove an admin');
    return true;
  },
  'chat.member.setRole': (a, { chat, member, target, role }) => {
    const base = R['chat.update'](a, { chat, member }); if (base !== true) return base;
    if (!target) return NOT_FOUND('Member');
    if (!['admin', 'member'].includes(role)) return BAD('role must be admin or member');
    if (target.role === 'owner') return FORBIDDEN('The owner role cannot be changed; transfer ownership instead');
    if (target.role === 'admin' && member.role !== 'owner') return FORBIDDEN('Only the owner can demote an admin');
    return true;
  },
  'chat.leave': (a, { chat, member }) => {
    if (!member) return NOT_FOUND('Chat');
    if (chat.type !== 'group') return BAD('Only group chats support this');
    if (member.role === 'owner' && chats.memberIds(chat.id).length > 1) return BAD('Transfer ownership before leaving, or delete the group');
    return true;
  },
  'chat.transfer': (a, { chat, member, target }) => {
    if (!member) return NOT_FOUND('Chat');
    if (chat.type !== 'group') return BAD('Only group chats support this');
    if (member.role !== 'owner') return FORBIDDEN('Only the owner can transfer ownership');
    if (!target || target.user_id === a.id) return BAD('Choose another member');
    return true;
  },
  'chat.delete': (a, { chat, member }) => {
    if (!member) return NOT_FOUND('Chat');
    if (chat.type !== 'group') return BAD('Only group chats support this');
    return member.role === 'owner' || FORBIDDEN('Only the owner can delete the group');
  },

  // --- messages (ctx: { raw, chat, member }) ---
  'message.read': (a, { member }) => !!member || NOT_FOUND('Message'),
  'message.react': (a, { member, raw }) => (!member ? NOT_FOUND('Message') : raw.deleted_at ? BAD('Message was deleted') : true),
  'message.pin': (a, ctx) => R['message.react'](a, ctx),
  'message.unpin': (a, { member }) => !!member || NOT_FOUND('Message'),
  'message.edit': (a, { raw, member }) => (!member ? NOT_FOUND('Message') : raw.sender_id !== a.id ? FORBIDDEN('You can only edit your own messages') : raw.deleted_at ? BAD('Message was deleted') : true),
  'message.delete': (a, { raw, member }) => (!member ? NOT_FOUND('Message') : raw.sender_id === a.id || FORBIDDEN('You can only delete your own messages')),
  'attachment.read': (a, { att, member }) => {
    if (!att || !member) return NOT_FOUND('File');
    if (!att.message_id && att.uploader_id !== a.id) return NOT_FOUND('File'); // unattached uploads are private to the uploader
    return true;
  },
  'avatar.read': (a, { owner, chat, member }) => {
    if (chat) return !!member || NOT_FOUND('File');
    return (owner && !contacts.isBlocked(owner.id, a.id)) || NOT_FOUND('File');
  },

  // --- reports & moderation ---
  'report.create.message': (a, { raw, chat, member }) => {
    if (!raw || !member) return NOT_FOUND('Message');
    if (chat.mode === 'e2e') return BAD('Messages in end-to-end encrypted chats cannot be reported: the server cannot read them. Report the user instead.');
    if (raw.sender_id === a.id) return BAD('You cannot report your own message');
    if (raw.deleted_at || !raw.sender_id) return BAD('Message was deleted');
    return true;
  },
  'report.create.user': (a, { target }) => (target && target.id !== a.id) || BAD('Invalid user'),
  'report.view': (a) => isStaffRole(a.role) || FORBIDDEN(),
  'report.handle': (a) => isStaffRole(a.role) || FORBIDDEN(),

  // --- self-service ---
  'me.manage': () => true, // actor == subject; every handler only touches req.user
};

function decide(action, actor, ctx = {}) {
  const rule = Object.prototype.hasOwnProperty.call(R, action) ? R[action] : null;
  if (!rule) return FORBIDDEN('Forbidden');           // default deny: unknown action
  if (!actor) return { status: 401, message: 'Not authenticated' };
  let r; try { r = rule(actor, ctx); } catch { r = FORBIDDEN(); } // a rule that errors denies
  return r === true ? true : (r && r.status ? r : FORBIDDEN());
}
const can = (action, actor, ctx) => decide(action, actor, ctx) === true;
function enforce(action, actor, ctx = {}) {
  const d = decide(action, actor, ctx);
  if (d !== true) throw new HttpError(d.status, d.message);
  return ctx;
}

// ---- object-level loaders ----
const nf = (what) => new HttpError(404, `${what} not found`);
function chatFor(actor, id) {
  const chat = Number.isInteger(id) ? chats.get(id) : null;
  const member = chat && chats.getMember(chat.id, actor.id);
  if (!chat || !member) throw nf('Chat');
  return { chat, member };
}
const membership = (actor, id) => { const chat = Number.isInteger(id) ? chats.get(id) : null; const member = chat && chats.getMember(chat.id, actor.id); return chat && member ? { chat, member } : null; };
function messageFor(actor, id) {
  const raw = Number.isInteger(id) ? messages.getRaw(id) : null;
  const chat = raw && chats.get(raw.chat_id);
  const member = chat && chats.getMember(chat.id, actor.id);
  if (!raw || !member) throw nf('Message');
  return { raw, chat, member };
}
function attachmentFor(actor, id) {
  const att = Number.isInteger(id) ? db.prepare('SELECT * FROM attachments WHERE id = ?').get(id) : null;
  const chat = att && chats.get(att.chat_id);
  const member = chat && chats.getMember(chat.id, actor.id);
  if (!att || !member) throw nf('File');
  return { att, chat, member };
}

module.exports = { can, enforce, decide, chatFor, membership, messageFor, attachmentFor, isLastAdmin, isStaffRole, RULES: Object.keys(R) };
