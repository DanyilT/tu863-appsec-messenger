// SEC-04: server-side checks for signed end-to-end messages. The server cannot read them, but it can refuse
// messages that are unsigned, signed by the wrong key, replayed (counter not increasing) or stale.
const chats = require('../models/chats');
const messages = require('../models/messages');
const keys = require('./keys');
const { HttpError, bad } = require('./util');

const MAX_SKEW_MS = 10 * 60 * 1000;

/** Returns the parsed payload; throws HttpError otherwise. `kind` is 'msg' (new) or 'edit' (msgId = edited message). */
function checkSigned({ sender, chat, body, counter, ts, sig, kind, msgId = 0 }) {
  if (typeof body !== 'string' || !body || body.length > 400000) throw bad('Invalid encrypted payload');
  let p; try { p = JSON.parse(body); } catch { throw bad('Invalid encrypted payload'); }
  if (!p || p.v !== 2 || typeof p.iv !== 'string' || typeof p.ct !== 'string' || !p.keys || typeof p.keys !== 'object' || Array.isArray(p.keys)) throw bad('Invalid encrypted payload');
  if (Object.values(p.keys).some((v) => typeof v !== 'string' || v.length > 2000)) throw bad('Invalid encrypted payload');
  const members = chats.memberIds(chat.id);
  if (members.some((id) => !p.keys[id])) throw Object.assign(new HttpError(409, 'Chat membership changed; re-encrypting is required'), { code: 'members_changed' });
  if (!Number.isInteger(counter) || counter < 1 || counter > 2 ** 40) throw bad('Invalid message counter');
  if (!Number.isInteger(ts) || Math.abs(Date.now() - ts) > MAX_SKEW_MS) throw bad('Message timestamp is out of range; check your clock');
  if (typeof sig !== 'string' || sig.length < 64 || sig.length > 200) throw bad('Message signature is required');
  if (!sender.sign_key) throw bad('Set up your signing key first');
  const max = messages.maxCounter(chat.id, sender.id);
  if (counter <= max) throw Object.assign(new HttpError(409, 'Replayed or out-of-order message'), { code: 'bad_counter', next_counter: max + 1 });
  const data = keys.canonical({ kind, chatId: chat.id, senderId: sender.id, msgId, counter, ts, payload: p });
  if (!keys.verifySignature(JSON.parse(sender.sign_key), data, sig)) throw Object.assign(new HttpError(400, 'Invalid message signature'), { code: 'bad_signature' });
  return p;
}
module.exports = { checkSigned };
