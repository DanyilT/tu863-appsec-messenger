// Creates sample users, chats and messages (made-up data). Safe to re-run: skips when users exist.
// Use `node src/db/seed.js --reset` to wipe and re-seed.
const pw = require('../lib/password');
const db = require('./index');
const users = require('../models/users');
const chats = require('../models/chats');
const messages = require('../models/messages');
const reports = require('../models/reports');

// Meets the password policy (>= 12 chars, not in the common list). Demo data only.
const PASSWORD = 'Messenger-Demo-2026';

async function seed() {
  if (process.argv.includes('--reset')) {
    for (const t of ['recovery_codes', 'auth_throttle', 'reports', 'audit_log', 'pins', 'reactions', 'attachments', 'messages', 'chat_members', 'chats', 'blocks', 'contacts', 'sessions', 'users']) db.exec(`DELETE FROM ${t}`);
    db.exec("DELETE FROM sqlite_sequence");
  }
  if (users.count.get().c > 0) { console.log('Users already exist; skipping seed (use --reset to wipe).'); return; }

  const def = [
    ['admin', 'Ada Admin', 'admin@example.test', 'admin', 'Keeping the lights on', 'Site administrator. Hello!'],
    ['mod', 'Max Moderator', 'mod@example.test', 'moderator', 'Reviewing reports', 'Community moderator.'],
    ['alice', 'Alice Johnson', 'alice@example.test', 'user', 'Coffee first', 'Designer who loves hiking and bad puns.'],
    ['bob', 'Bob Martin', 'bob@example.test', 'user', 'At the gym', 'Backend developer. Tabs, not spaces.'],
    ['carol', 'Carol Nguyen', 'carol@example.test', 'user', 'Out of office', 'Photographer and traveller.'],
    ['dave', 'Dave Okafor', 'dave@example.test', 'user', '', 'Just here for the memes.'],
    ['erin', 'Erin Kowalski', 'erin@example.test', 'user', 'Reading', 'Bookworm.'],
    ['troll', 'Terry Troll', 'troll@example.test', 'user', 'Here to cause trouble', 'Seeded account used to demo moderation.'],
  ];
  const U = {};
  for (const [username, display_name, email, role, status, bio] of def) {
    const u = users.create({ username, display_name, email, password_hash: await pw.hash(PASSWORD), role });
    users.update(u.id, { status_text: status, bio, last_seen: Date.now() - Math.floor(Math.random() * 7200000) });
    U[username] = u.id;
  }

  // contacts
  const c = require('../models/contacts');
  const link = (a, b, accepted = true) => { const id = c.request(U[a], U[b]); if (accepted) c.accept(id); };
  link('alice', 'bob'); link('alice', 'carol'); link('bob', 'carol'); link('alice', 'dave'); link('admin', 'alice'); link('erin', 'alice'); link('dave', 'bob', false);
  c.block(U.erin, U.troll);

  const ago = (min) => Date.now() - min * 60000;
  const say = (chat, who, text, minsAgo, opts = {}) => {
    const m = messages.create(chat, U[who], { body: text, replyTo: opts.replyTo });
    db.prepare('UPDATE messages SET created_at = ? WHERE id = ?').run(ago(minsAgo), m.id);
    return m;
  };

  const { chat: ab } = chats.createDirect(U.alice, U.bob, 'standard');
  say(ab, 'alice', 'Hey Bob, did you see the new design mockups?', 300);
  const m2 = say(ab, 'bob', 'Just opened them. The sidebar looks great!', 290);
  say(ab, 'alice', 'Thanks! I was worried the contrast was too low.', 285, { replyTo: m2.id });
  say(ab, 'bob', 'Nope, passes AA easily. Lunch later?', 120);
  const last = say(ab, 'alice', 'Sure, 12:30 at the usual place 🍜', 60);
  messages.toggleReaction(last.id, U.bob, '👍');
  messages.toggleReaction(last.id, U.bob, '🍜');
  messages.pin(ab.id, m2.id, U.alice);
  messages.markRead(ab.id, U.alice); 

  const { chat: ac } = chats.createDirect(U.alice, U.carol, 'standard');
  say(ac, 'carol', 'Photos from the trip are up!', 1500);
  say(ac, 'carol', 'The sunset one is my favourite.', 1498);

  const g = chats.createGroup({ name: 'Weekend Hikers', description: 'Planning trips, sharing trail photos.', owner: U.alice, mode: 'standard', memberIds: [U.bob, U.carol, U.dave] });
  chats.setRole(g.id, U.bob, 'admin');
  say(g, 'alice', 'Welcome to the hiking group! 🥾', 4000);
  say(g, 'bob', 'Saturday: Eagle Ridge, 8 km, moderate.', 3900);
  say(g, 'carol', 'I am in. Bringing the good camera.', 3880);
  const dm = say(g, 'dave', 'Can someone carry my pack? kidding', 3700);
  say(g, 'alice', 'Meeting at the trailhead at 8:00.', 200);
  messages.toggleReaction(dm.id, U.alice, '😂');

  const gen = chats.createGroup({ name: 'Open Lounge', description: 'Everyone is welcome.', owner: U.admin, mode: 'standard', memberIds: [U.alice, U.bob, U.carol, U.dave, U.erin, U.troll, U.mod] });
  say(gen, 'admin', 'Welcome! Please keep it friendly.', 5000);
  say(gen, 'erin', 'Hello everyone, new here.', 4990);
  const bad = say(gen, 'troll', 'You are all idiots and this chat is garbage.', 100);
  say(gen, 'bob', 'Hey, that is uncalled for.', 95);
  say(gen, 'alice', 'Reported.', 94);
  const r = reports.create({ reporterId: U.alice, reportedUserId: U.troll, messageId: bad.id, chatId: gen.id, snapshot: db.prepare('SELECT body FROM messages WHERE id = ?').get(bad.id).body, reason: 'Abusive language towards other members' });
  void r;
  db.prepare('UPDATE chat_members SET last_read_id = 0 WHERE chat_id = ? AND user_id = ?').run(gen.id, U.alice);
  db.prepare('UPDATE chats SET updated_at = ? WHERE id = ?').run(ago(60), ab.id);
  db.prepare('UPDATE chats SET updated_at = ? WHERE id = ?').run(ago(94), gen.id);
  db.prepare('UPDATE chats SET updated_at = ? WHERE id = ?').run(ago(200), g.id);
  db.prepare('UPDATE chats SET updated_at = ? WHERE id = ?').run(ago(1498), ac.id);

  console.log(`Seeded ${def.length} users. All passwords: ${PASSWORD}`);
  console.log('Accounts: admin (admin), mod (moderator), alice, bob, carol, dave, erin, troll');
}
seed().catch((e) => { console.error(e); process.exit(1); });
