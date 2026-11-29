/* Messenger main client: chat list, thread, composer, info panel, real-time updates. */
(() => {
  const S = {
    me: null, chats: [], chatMap: new Map(), cur: null /* chat detail */, msgs: [], hasMore: false, loadingOlder: false,
    online: new Set(), typing: new Map(), reply: null, pending: [], e2e: { state: 'unknown' }, keyWarn: [], searchMode: false,
    previews: new Map(), pins: [], trust: new Map(),
  };
  const EMOJI = ['👍', '❤️', '😂', '😮', '😢', '🙏', '🎉', '🔥'];
  const socket = io();

  // ---------- bootstrap ----------
  (async function init() {
    S.me = (await api('/api/me')).user;
    await refreshE2EState();
    await loadChats();
    bindStatic();
    showNotifications().catch(() => {});
    const m = location.hash.match(/^#c(\d+)/);
    if (m && S.chatMap.has(+m[1])) openChat(+m[1]);
  })().catch(fail);

  async function refreshE2EState() { S.e2e = await E2E.status(S.me.id, S.me); }

  // SEC-04: announcements (e.g. a contact changed their keys)
  async function showNotifications() {
    const { notifications } = await api('/api/me/notifications');
    if (!notifications.length) return;
    for (const n of notifications) if (n.type === 'key_changed') toast(`${n.data.display_name} (@${n.data.username}) changed their encryption keys. Review the new key before sending them encrypted messages.`);
    await api('/api/me/notifications/read', { method: 'POST', body: {} });
  }

  async function loadChats() {
    const { chats } = await api('/api/chats');
    S.chats = chats; S.chatMap = new Map(chats.map((c) => [c.id, c]));
    chats.forEach((c) => { if (c.other) setOnline(c.other.id, c.other.online); });
    renderList();
  }
  function setOnline(id, on) { if (on) S.online.add(id); else S.online.delete(id); }

  // ---------- chat list ----------
  const chatTitle = (c) => (c.type === 'group' ? c.name : (c.other ? c.other.display_name : 'Deleted user'));
  function previewText(c) {
    const m = c.last_message;
    if (!m) return 'No messages yet';
    if (m.deleted) return 'Message deleted';
    let t;
    if (c.mode === 'e2e') {
      // only text whose signature was verified is previewed (SEC-04)
      const known = S.cur && S.cur.id === c.id ? S.msgs.find((x) => x.id === m.id) : null;
      t = known && known._verify === 'verified' && known._plain ? (known._plain.t || '') : '🔒 Encrypted message';
    } else t = m.body;
    if (!t && m.has_attachments) t = '📎 Attachment';
    const mine = m.sender_id === S.me.id;
    return (mine ? 'You: ' : (c.type === 'group' && m.sender_id ? '' : '')) + (t || '');
  }
  function renderList() {
    const f = ($('#chat-filter').value || '').toLowerCase();
    const list = S.chats.slice().sort((a, b) => b.updated_at - a.updated_at).filter((c) => chatTitle(c).toLowerCase().includes(f));
    $('#chat-list').innerHTML = list.length ? list.map((c) => {
      const on = c.other && S.online.has(c.other.id);
      const av = c.type === 'group' ? avatarHtml(c.name, c.picture, { group: true }) : avatarHtml(chatTitle(c), c.other && c.other.avatar, { online: on });
      return `<div class="chat-item${S.cur && S.cur.id === c.id ? ' active' : ''}" role="listitem" tabindex="0" data-id="${c.id}">
        ${av}<div class="meta"><div class="top"><span class="name">${c.mode === 'e2e' ? '🔒 ' : ''}${esc(chatTitle(c))}</span><span class="time">${c.last_message ? fmtShort(c.last_message.created_at) : ''}</span></div>
        <div class="top"><span class="prev">${esc(previewText(c))}</span>${c.muted ? '<span title="Muted">🔕</span>' : ''}${c.unread ? `<span class="unread${c.muted ? ' muted' : ''}">${c.unread}</span>` : ''}</div></div></div>`;
    }).join('') : '<p class="muted pad">No chats yet. Use “＋ New” to start one.</p>';
  }

  // ---------- opening a chat ----------
  async function openChat(id) {
    try {
      const [{ chat }, page] = await Promise.all([api(`/api/chats/${id}`), api(`/api/chats/${id}/messages?limit=30`)]);
      S.cur = chat; S.msgs = page.messages; S.hasMore = page.has_more; S.reply = null; S.pending = []; S.searchMode = false; S.pins = [];
      location.hash = `c${id}`;
      $('#app').classList.add('in-chat');
      await refreshE2EState();
      await checkKeys();
      await decryptAll(S.msgs);
      renderThread();
      scrollBottom();
      markRead();
      renderList();
      loadPins();
    } catch (e) { fail(e); }
  }

  async function checkKeys() {
    S.keyWarn = []; S.trust = new Map();
    if (!S.cur || S.cur.mode !== 'e2e') return;
    for (const m of S.cur.members) {
      if (m.id === S.me.id) continue;
      // First sight is not pinned yet: settleFirstSight() pins it only if the chat history agrees with the key.
      const r = await E2E.pin(S.me.id, m, { dryRun: true });
      S.trust.set(m.id, r);
      if (r.state === 'changed') S.keyWarn.push(m);
    }
  }

  // SEC-04 / F-11: verify against keys this browser trusts (pinned, or accepted earlier), never only against the
  // key the server serves now; decrypt only verified messages. m._verify: 'verified' | 'held' | 'rejected'.
  function trustFor(senderId) {
    if (senderId !== S.me.id) return S.trust.get(senderId);
    const own = S.e2e && S.e2e.rec;
    return own ? { state: 'same', keys: [{ sign_key: own.signPub }] } : null;
  }
  async function processMsg(m, live) {
    if (m.deleted || m._done) return;
    m._done = true;
    const chatId = S.cur.id, sender = m.sender || {};
    const member = S.cur.members.find((x) => x.id === sender.id) || sender;
    const r = await E2E.verifyTrusted(chatId, m, trustFor(sender.id), member);
    m._verify = r.v; m._why = r.why;
    if (r.v !== 'verified') return;
    if (live && m.counter != null && !(await E2E.seenCheck(chatId, sender.id, m.id, m.counter))) { m._verify = 'rejected'; m._why = 'replayed message (counter already used)'; return; }
    try { m._plain = await E2E.open(m.body, S.me.id, m.id); } catch (e) { m._err = e.message === 'no-key' ? 'no-key' : 'unreadable'; }
    if (m.counter != null) E2E.seenRecord(chatId, sender.id, m.id, m.counter).catch(() => {});
  }
  // Repeated or backwards counters for one sender mean a replayed or reordered message: hide it.
  // Only messages that passed verification take part, so an injected invalid message cannot hide a genuine one (F-10).
  function applySequence(list) {
    const bad = E2E.sequenceViolations(list.filter((m) => m._verify === 'verified'));
    for (const m of list) if (bad.has(m.id)) { m._verify = 'rejected'; m._why = bad.get(m.id); m._plain = null; }
  }
  // A key seen for the first time in a chat whose history it does not match is not trusted silently (F-11, new
  // browser): the user has to review it, and messages signed with it stay hidden until then.
  async function settleFirstSight() {
    for (const [id, t] of S.trust) {
      if (t.state !== 'new') continue;
      const member = S.cur.members.find((x) => x.id === id);
      const mismatch = S.msgs.filter((m) => m.sender && m.sender.id === id && m._verify === 'rejected' && m._why === 'invalid signature').length;
      if (!mismatch) { S.trust.set(id, { ...(await E2E.pin(S.me.id, member)), state: 'same' }); continue; } // pinned now
      t.state = 'suspect'; t.mismatch = mismatch; t.keys = [];
      if (!S.keyWarn.includes(member)) S.keyWarn.push(member);
      for (const m of S.msgs) if (m.sender && m.sender.id === id && m._verify === 'verified') { m._verify = 'held'; m._why = 'its sender\'s key does not match their earlier messages: review the key'; m._plain = null; }
    }
  }
  async function decryptAll(list, live) {
    if (!S.cur || S.cur.mode !== 'e2e') return;
    await Promise.all(list.map((m) => processMsg(m, live)));
    applySequence(list);
    await settleFirstSight();
  }

  function markRead() {
    if (!S.cur || document.hidden) return;
    const last = S.msgs[S.msgs.length - 1];
    const c = S.chatMap.get(S.cur.id);
    if (c && c.unread) { c.unread = 0; renderList(); }
    if (last) socket.emit('chat:read', { chatId: S.cur.id, upTo: last.id });
  }

  // ---------- thread ----------
  const other = () => (S.cur.type === 'direct' ? S.cur.other : null);
  function subtitle() {
    const c = S.cur;
    if (c.type === 'group') {
      const t = [...S.typing.entries()].filter(([k]) => k.startsWith(c.id + ':')).length;
      const on = c.members.filter((m) => S.online.has(m.id) || m.id === S.me.id).length;
      return `${c.members.length} members · ${on} online`;
    }
    return c.other ? lastSeen(c.other, S.online.has(c.other.id)) : '';
  }
  function modeBanner() {
    if (S.cur.mode === 'e2e') {
      return `<div class="mode-banner e2e">🔒 <b>End-to-end encrypted.</b> Only people in this chat can read messages; the server stores ciphertext only. Server-side search and moderation are unavailable here, so you can only search messages loaded in this browser.
        ${S.e2e.state !== 'ok' ? '<button class="small" id="fix-keys">Set up your key</button>' : ''}</div>`;
    }
    return '<div class="mode-banner std">🔓 <b>Standard chat.</b> Encrypted at rest on the server, which can read messages (enables search, moderation and multi-device history).</div>';
  }
  function renderThread() {
    const c = S.cur;
    const title = chatTitle(c);
    const av = c.type === 'group' ? avatarHtml(c.name, c.picture, { group: true }) : avatarHtml(title, c.other && c.other.avatar, { online: c.other && S.online.has(c.other.id) });
    $('#thread').innerHTML = `
      <div class="thread-head"><button class="back icon" id="back" aria-label="Back to chats">←</button>${av}
        <div class="grow"><div class="title">${esc(title)} <span class="badge ${c.mode === 'e2e' ? 'e2e' : 'std'}">${c.mode === 'e2e' ? '🔒 End-to-end' : 'Standard'}</span></div><div class="sub" id="sub">${esc(subtitle())}</div></div>
        <button class="icon" id="btn-search" title="Search in chat" aria-label="Search in chat">🔍</button>
        <button class="icon" id="btn-mute" title="${c.muted ? 'Unmute' : 'Mute'}" aria-label="Mute">${c.muted ? '🔕' : '🔔'}</button>
        <button class="icon" id="btn-info" title="Chat info" aria-label="Chat info">ⓘ</button></div>
      ${modeBanner()}
      ${S.keyWarn.map((m) => (S.trust.get(m.id) || {}).state === 'suspect'
        ? `<div class="warnbar">⚠️ <b>${esc(m.display_name)}'s key does not match their earlier messages here</b> (${S.trust.get(m.id).mismatch} of them fail its check). Their messages stay hidden, and you cannot send end-to-end messages to them, until you compare safety numbers and accept the key. This can happen after they reset their keys, or if someone is interfering. <button class="small" data-review="${m.id}">Review key</button></div>`
        : `<div class="warnbar">⚠️ <b>${esc(m.display_name)}'s encryption keys have changed.</b> Messages signed with the new key stay hidden, and you cannot send end-to-end messages to them, until you review and accept it. This can happen if they reset their keys or switched browsers, or if someone is interfering. <button class="small" data-review="${m.id}">Review new key</button></div>`).join('')}
      <div id="searchbar" hidden class="row searchbar"><input id="search-q" type="search" placeholder="Search messages…" aria-label="Search messages"><button class="small" id="search-x">Close</button></div>
      <div id="pinbar" class="pinbar" hidden></div>
      <div class="messages" id="messages" aria-live="polite"></div>
      <div class="typing" id="typing"></div>
      <div class="composer" id="composer"></div>`;
    renderMessages();
    renderComposer();
    renderPinbar();
    bindThread();
    if (!$('#info').hidden) renderInfo();
  }

  async function reviewKey(member) {
    if (!member) return;
    await E2EUI.review(S.me, member, S.trust.get(member.id));
    await checkKeys(); await rebuildVerification(); renderThread();
  }
  // trust changed: re-evaluate every loaded message
  async function rebuildVerification() {
    for (const m of S.msgs) { m._done = false; m._verify = undefined; m._plain = undefined; m._err = undefined; }
    await decryptAll(S.msgs);
  }
  const rec = () => S.cur.receipts.filter((r) => r.user_id !== S.me.id);
  function status(m) {
    const r = rec();
    if (!r.length) return '✓';
    if (r.every((x) => x.last_read_id >= m.id)) return '<span class="read" title="Read">✓✓</span>';
    if (r.every((x) => x.last_delivered_id >= m.id)) return '<span title="Delivered">✓✓</span>';
    return '<span title="Sent">✓</span>';
  }
  function linkify(s) { return s.replace(/(https?:\/\/[^\s<]+)/g, '<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>'); }
  function msgText(m) {
    if (m.deleted) return null;
    if (S.cur.mode === 'e2e') {
      if (m._verify !== 'verified') return null;
      if (m._plain) return m._plain.t || '';
      return null;
    }
    return m.body;
  }
  function replyHtml(m) {
    if (!m.reply_to) return '';
    const r = m.reply_to;
    let snip = r.deleted ? 'Deleted message' : r.snippet;
    if (S.cur.mode === 'e2e' && !r.deleted) { const t = S.msgs.find((x) => x.id === r.id); snip = t && t._plain ? (t._plain.t || '📎 Attachment') : '🔒 Encrypted message'; }
    return `<div class="reply" data-goto="${r.id}"><b>${esc(r.sender_name || 'Deleted user')}</b>: ${esc((snip || '').slice(0, 100))}</div>`;
  }
  function attsHtml(m) {
    if (!m.attachments.length) return '';
    const e2e = S.cur.mode === 'e2e';
    return `<div class="atts">${m.attachments.map((a) => {
      let name = a.filename, type = a.mime, size = a.size, iv = '', hash = '';
      if (e2e) { const meta = m._plain && (m._plain.a || []).find((x) => x.id === a.id); if (!meta) return '<span class="att-file">🔒 Encrypted attachment</span>'; name = meta.name; type = meta.type; size = meta.size; iv = meta.iv; hash = meta.h || ''; }
      const isImg = /^image\/(png|jpeg|gif|webp)$/.test(type);
      if (isImg && !e2e) return `<a href="/api/attachments/${a.id}" target="_blank" rel="noopener"><img loading="lazy" src="/api/attachments/${a.id}" alt="${esc(name)}"></a><a class="att-file" href="/api/attachments/${a.id}?download=1">⬇ ${esc(name)} (${fmtSize(size)})</a>`;
      if (isImg && e2e) return `<img data-e2e-img="${a.id}" data-msg="${m.id}" data-iv="${esc(iv)}" data-h="${esc(hash)}" data-type="${esc(type)}" alt="${esc(name)}" class="e2e-img"><a class="att-file" data-e2e-dl="${a.id}" data-msg="${m.id}" data-iv="${esc(iv)}" data-h="${esc(hash)}" data-name="${esc(name)}" data-type="${esc(type)}">⬇ ${esc(name)} (${fmtSize(size)})</a>`;
      if (e2e) return `<a class="att-file" data-e2e-dl="${a.id}" data-msg="${m.id}" data-iv="${esc(iv)}" data-h="${esc(hash)}" data-name="${esc(name)}" data-type="${esc(type)}">📎 ${esc(name)} (${fmtSize(size)})</a>`;
      return `<a class="att-file" href="/api/attachments/${a.id}?download=1">📎 ${esc(name)} (${fmtSize(size)})</a>`;
    }).join('')}</div>`;
  }
  function msgHtml(m, showSender) {
    const mine = m.sender.id === S.me.id;
    const t = msgText(m);
    let body;
    if (m.deleted) body = '<span class="text">🚫 This message was deleted</span>';
    else if (m._verify === 'rejected') body = `<span class="text">⛔ This message failed verification (${esc(m._why)}) and was hidden.</span>`;
    else if (m._verify === 'held') body = `<span class="text">⏸ This message is hidden because ${esc(m._why)}.</span>`;
    else if (t === null) body = `<span class="text">${m._err === 'no-key' ? '🔒 Set up your encryption key (or import a backup) to read this message.' : '🔒 Cannot decrypt this message on this browser.'}</span>`;
    else body = t ? `<span class="text">${linkify(esc(t))}</span>` : '';
    const reacts = m.reactions.length ? `<div class="reacts">${m.reactions.map((r) => `<button class="react${r.users.includes(S.me.id) ? ' mine' : ''}" data-react="${esc(r.emoji)}" title="${r.users.length} reaction(s)">${esc(r.emoji)} ${r.count}</button>`).join('')}</div>` : '';
    const acts = m.deleted ? '' : `<div class="actions" role="toolbar">
      <button data-act="reply" title="Reply" aria-label="Reply">↩</button><button data-act="react" title="React" aria-label="React">😊</button>
      <button data-act="pin" title="${m.pinned ? 'Unpin' : 'Pin'}" aria-label="Pin">${m.pinned ? '📍' : '📌'}</button>
      ${mine ? '<button data-act="edit" title="Edit" aria-label="Edit">✏️</button><button data-act="delete" title="Delete" aria-label="Delete">🗑</button>' : (S.cur.mode === 'standard' ? '<button data-act="report" title="Report" aria-label="Report">🚩</button>' : '')}</div>`;
    const av = !mine && S.cur.type === 'group' ? avatarHtml(m.sender.display_name, m.sender.avatar, { cls: 'sm' }) : '';
    return `<div class="msg${mine ? ' mine' : ''}${m.deleted ? ' deleted' : ''}" data-id="${m.id}">${av}<div class="bubble">${acts}
      ${showSender && !mine ? `<div class="who">${esc(m.sender.display_name)}</div>` : ''}${m.deleted ? '' : replyHtml(m)}${body}${attsHtml(m)}${reacts}
      <div class="foot">${m.pinned ? '📌' : ''}${m.edited_at && !m.deleted ? '<span>edited</span>' : ''}${m._verify === 'verified' ? '<span title="Signature verified">🔏</span>' : ''}<span>${fmtTime(m.created_at)}</span>${mine && !m.deleted ? status(m) : ''}</div></div></div>`;
  }
  function renderMessages(mode = 'keep') {
    const box = $('#messages'); if (!box) return;
    const prevH = box.scrollHeight, prevTop = box.scrollTop, atBottom = prevH - prevTop - box.clientHeight < 80;
    let html = S.hasMore ? '<button class="small center" id="older">Load older messages</button>' : '<div class="day">Beginning of conversation</div>';
    let lastDay = '', lastSender = null;
    for (const m of S.msgs) {
      const d = fmtDate(m.created_at);
      if (d !== lastDay) { html += `<div class="day">${d}</div>`; lastDay = d; lastSender = null; }
      html += msgHtml(m, lastSender !== m.sender.id);
      lastSender = m.sender.id;
    }
    box.innerHTML = html;
    if (mode === 'bottom' || (mode === 'keep' && atBottom)) box.scrollTop = box.scrollHeight;
    else if (mode === 'prepend') box.scrollTop = box.scrollHeight - prevH + prevTop;
    else box.scrollTop = prevTop;
    loadE2EImages();
  }
  const scrollBottom = () => { const b = $('#messages'); if (b) b.scrollTop = b.scrollHeight; };

  async function fetchDecrypted(msgId, attId, iv, hash) {
    const res = await fetch(`/api/attachments/${attId}`, { credentials: 'same-origin' });
    if (!res.ok) throw new Error('Download failed');
    return E2E.decryptFile(msgId, await res.arrayBuffer(), iv, hash); // refuses blobs that differ from the signed hash
  }
  function loadE2EImages() {
    $$('img[data-e2e-img]').forEach(async (img) => {
      if (img.src || img.dataset.loading) return; img.dataset.loading = '1';
      try { const buf = await fetchDecrypted(+img.dataset.msg, +img.dataset.e2eImg, img.dataset.iv, img.dataset.h); img.src = URL.createObjectURL(new Blob([buf], { type: img.dataset.type })); img.style.cursor = 'zoom-in'; img.onclick = () => window.open(img.src, '_blank', 'noopener'); }
      catch { img.alt = '🔒 Could not decrypt image'; }
    });
  }

  function renderPinbar() {
    const bar = $('#pinbar'); if (!bar) return;
    if (!S.pins.length) { bar.hidden = true; return; }
    const p = S.pins[0];
    const t = S.cur.mode === 'e2e' ? '🔒 Encrypted message' : (p.body || '📎 Attachment');
    bar.hidden = false; bar.dataset.goto = p.id;
    bar.innerHTML = `📌 <b>${S.pins.length} pinned</b> <span class="grow ellipsis">${esc(t.slice(0, 100))}</span> <button class="small" id="pins-all">All</button>`;
  }
  async function loadPins() {
    if (!S.cur) return;
    try {
      const { messages } = await api(`/api/chats/${S.cur.id}/pins`);
      await decryptAll(messages);
      S.pins = messages;
      renderPinbar();
    } catch { /* ignore */ }
  }

  // ---------- composer ----------
  function renderComposer() {
    const c = $('#composer'); if (!c) return;
    const blocked = S.cur.type === 'direct' && !S.cur.other;
    if (blocked) { c.innerHTML = '<p class="muted">The other participant is no longer available.</p>'; return; }
    c.innerHTML = `${S.reply ? `<div class="replying"><span>Replying to <b>${esc(S.reply.sender.display_name)}</b></span><button class="link" id="reply-x" aria-label="Cancel reply">✕</button></div>` : ''}
      <div id="pending" class="row wrap">${S.pending.map((f, i) => `<span class="chip">📎 ${esc(f.name)} <button class="link" data-rm="${i}" aria-label="Remove">✕</button></span>`).join('')}</div>
      <div class="row"><label class="icon attach" title="Attach files">📎<input id="file" type="file" multiple hidden></label>
      <textarea id="text" rows="1" placeholder="${S.cur.mode === 'e2e' ? 'Write an encrypted message…' : 'Write a message…'}" aria-label="Message"></textarea>
      <button class="primary" id="send">Send</button></div>`;
    const t = $('#text'); t.focus();
  }

  let typingSent = 0;
  function bindThread() {
    const th = $('#thread');
    $('#back').onclick = () => { $('#app').classList.remove('in-chat'); };
    $('#btn-info').onclick = toggleInfo;
    const i2 = $('#btn-info2'); if (i2) i2.onclick = () => { $('#info').hidden = false; $('#app').classList.add('with-info'); renderInfo(); };
    $('#btn-mute').onclick = async () => { try { const r = await api(`/api/chats/${S.cur.id}/mute`, { method: 'PUT', body: { muted: !S.cur.muted } }); S.cur.muted = r.muted; S.chatMap.get(S.cur.id).muted = r.muted; renderThread(); renderList(); } catch (e) { fail(e); } };
    $('#btn-search').onclick = () => { $('#searchbar').hidden = false; $('#search-q').focus(); };
    $('#search-x').onclick = () => { $('#searchbar').hidden = true; $('#search-q').value = ''; S.searchMode = false; renderMessages('bottom'); };
    $('#search-q').oninput = debounce(runSearch, 300);
    const fk = $('#fix-keys'); if (fk) fk.onclick = () => e2eSetup();
    $$('[data-review]', th).forEach((b) => { b.onclick = () => reviewKey(S.cur.members.find((x) => x.id === +b.dataset.review)); });
    const pb = $('#pinbar'); pb.onclick = (e) => { if (e.target.id === 'pins-all') return showPins(); gotoMsg(+pb.dataset.goto); };
    const box = $('#messages');
    box.onscroll = () => { if (box.scrollTop < 60 && S.hasMore && !S.loadingOlder && !S.searchMode) loadOlder(); if (box.scrollHeight - box.scrollTop - box.clientHeight < 40) markRead(); };
    box.onclick = onMessageClick;
    th.onclick = (e) => {
      const t = e.target;
      if (t.id === 'send') send();
      if (t.id === 'reply-x') { S.reply = null; renderComposer(); }
      if (t.dataset.rm !== undefined) { S.pending.splice(+t.dataset.rm, 1); renderComposer(); }
    };
    th.onchange = (e) => {
      if (e.target.id === 'file') {
        for (const f of e.target.files) { if (f.size > 10 * 1024 * 1024) toast(`${f.name} is larger than 10 MB`, true); else if (S.pending.length < 5) S.pending.push(f); }
        const v = $('#text').value; renderComposer(); $('#text').value = v;
      }
    };
    th.oninput = (e) => {
      if (e.target.id === 'text') {
        e.target.style.height = 'auto'; e.target.style.height = Math.min(e.target.scrollHeight, 140) + 'px';
        if (Date.now() - typingSent > 2500) { typingSent = Date.now(); socket.emit('typing', { chatId: S.cur.id, typing: true }); }
      }
    };
    th.onkeydown = (e) => { if (e.target.id === 'text' && e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); send(); } };
    th.ondragover = (e) => e.preventDefault();
    th.ondrop = (e) => { e.preventDefault(); for (const f of e.dataTransfer.files) if (S.pending.length < 5 && f.size <= 10485760) S.pending.push(f); renderComposer(); };
  }

  async function loadOlder() {
    if (!S.msgs.length) return;
    S.loadingOlder = true;
    try {
      const page = await api(`/api/chats/${S.cur.id}/messages?limit=30&before=${S.msgs[0].id}`);
      await decryptAll(page.messages);
      S.msgs = [...page.messages, ...S.msgs]; S.hasMore = page.has_more;
      if (S.cur.mode === 'e2e') applySequence(S.msgs);
      renderMessages('prepend');
    } catch (e) { fail(e); } finally { S.loadingOlder = false; }
  }

  async function gotoMsg(id) {
    let el = $(`.msg[data-id="${id}"]`);
    while (!el && S.hasMore && S.msgs.length && S.msgs[0].id > id) { await loadOlder(); el = $(`.msg[data-id="${id}"]`); }
    if (!el) return toast('Message not loaded');
    el.scrollIntoView({ block: 'center' }); el.classList.add('flash'); setTimeout(() => el.classList.remove('flash'), 1500);
  }

  // ---------- sending ----------
  async function ensureE2E() {
    if (!E2E.supported) { toast('Your browser does not support the Web Crypto API required for end-to-end chats', true); return false; }
    await refreshE2EState();
    if (S.e2e.state === 'ok') return true;
    return e2eSetup();
  }
  function e2eSetup() {
    return new Promise((resolve) => {
      const st = S.e2e.state;
      const note = st === 'mismatch' || st === 'missing-published'
        ? '<p class="alert">Your account already has encryption keys, but this browser does not hold the matching private keys. Import your backup to read your history here, or create new keys (messages encrypted for your old keys will not be readable in this browser, and your contacts will be told your keys changed).</p>'
        : st === 'unpublished' ? '<p>The keys in this browser have not been published to your account yet.</p>'
          : '<p>End-to-end encryption needs two key pairs (one to decrypt, one to sign). They are generated in this browser; the private keys never leave it. You will make a passphrase-protected backup so you can use another browser.</p>';
      let done = false;
      const m = modal(`<h2>Set up encryption keys</h2>${note}<div class="stack">
        ${st === 'unpublished' ? '<button class="primary" id="k-pub">Publish keys…</button>' : `<button class="primary" id="k-gen">${st === 'missing' ? 'Create keys…' : 'Create new keys…'}</button>`}
        <button id="k-imp">Import backup…</button></div>`, { onClose: () => { if (!done) resolve(S.e2e.state === 'ok'); } });
      const finish = async (ok) => { done = true; if (ok) { S.me = (await api('/api/me')).user; await refreshE2EState(); toast('Encryption keys ready'); await reloadCur(); } resolve(ok); };
      const run = (btn, fn) => { const e = $(btn, m.el); if (e) e.onclick = async () => { try { m.close(); done = true; await finish(await fn()); } catch (e2) { fail(e2); resolve(false); } }; };
      run('#k-gen', () => E2EUI.setup(S.me, { replace: st !== 'missing' }));
      run('#k-imp', () => E2EUI.importBackup(S.me));
      run('#k-pub', async () => {
        const auth = await E2EUI.reauth(S.me); if (!auth) return false;
        await E2E.publish({ encPub: S.e2e.rec.encPub, signPub: S.e2e.rec.signPub }, auth); return true;
      });
    });
  }
  async function reloadCur() { if (S.cur) { await openChat(S.cur.id); } }

  // A changed contact key blocks sending until the user reviewed and accepted it (SEC-04).
  async function resolveKeyChanges() {
    await checkKeys();
    await rebuildVerification(); // also flags first-sight keys that do not match the history
    for (const m of [...S.keyWarn]) { await E2EUI.review(S.me, m, S.trust.get(m.id)); }
    await checkKeys(); await rebuildVerification(); renderThread();
    return S.keyWarn.length === 0;
  }

  async function send(retry) {
    const ta = $('#text'); if (!ta) return;
    const text = ta.value.trim();
    if (!text && !S.pending.length) return;
    const btn = $('#send'); btn.disabled = true;
    try {
      let payload;
      const files = S.pending.slice();
      if (S.cur.mode === 'e2e') {
        if (!(await ensureE2E())) return;
        const { chat } = await api(`/api/chats/${S.cur.id}`); S.cur.members = chat.members; // freshest keys and counter
        if (!(await resolveKeyChanges())) { toast('Review and accept the new key before sending', true); return; }
        const ctx = await E2E.newContext();
        const metas = []; const ids = [];
        if (files.length) {
          const form = new FormData();
          const encd = [];
          for (const f of files) { const e = await E2E.encryptFile(ctx, f); encd.push({ f, e }); form.append('files', e.blob, 'blob'); }
          const up = await api(`/api/chats/${S.cur.id}/uploads`, { method: 'POST', form });
          up.attachments.forEach((a, i) => { ids.push(a.id); metas.push({ id: a.id, name: encd[i].f.name, type: encd[i].f.type || 'application/octet-stream', size: encd[i].f.size, iv: encd[i].e.iv, h: encd[i].e.hash }); });
        }
        const sealed = await E2E.seal(ctx, { t: text, a: metas }, S.cur.members, { chatId: S.cur.id, senderId: S.me.id, counter: chat.next_counter });
        payload = { body: sealed.body, counter: sealed.counter, ts: sealed.ts, sig: sealed.sig, replyTo: S.reply && S.reply.id, attachmentIds: ids };
      } else {
        let ids = [];
        if (files.length) {
          const form = new FormData(); files.forEach((f) => form.append('files', f));
          ids = (await api(`/api/chats/${S.cur.id}/uploads`, { method: 'POST', form })).attachments.map((a) => a.id);
        }
        payload = { body: text, replyTo: S.reply && S.reply.id, attachmentIds: ids };
      }
      const { message } = await api(`/api/chats/${S.cur.id}/messages`, { method: 'POST', body: payload });
      S.pending = []; S.reply = null;
      renderComposer();
      addMessage(message, true);
    } catch (e) {
      if ((e.code === 'members_changed' || e.code === 'bad_counter') && !retry) { await reloadCur(); toast('Chat state changed — please send again'); return; }
      fail(e);
    } finally { const b = $('#send'); if (b) b.disabled = false; }
  }

  async function addMessage(m, mine) {
    if (!S.cur || m.chat_id !== S.cur.id) return;
    if (S.msgs.some((x) => x.id === m.id)) return;
    await decryptAll([m], !mine); // live messages from others are also checked against the highest counter seen
    // F-17: the send response and the socket event can both deliver the same message while the await above runs;
    // check again, or it is added twice and the replay check then hides both copies as a "repeated counter"
    if (!S.cur || m.chat_id !== S.cur.id || S.msgs.some((x) => x.id === m.id)) return;
    S.msgs.push(m);
    if (S.cur.mode === 'e2e') applySequence(S.msgs);
    renderMessages(mine ? 'bottom' : 'keep');
  }

  // ---------- message actions ----------
  function onMessageClick(e) {
    const t = e.target;
    if (t.id === 'older') return loadOlder();
    const rp = t.closest('[data-goto]'); if (rp && rp.classList.contains('reply')) return gotoMsg(+rp.dataset.goto);
    const dl = t.closest('[data-e2e-dl]');
    if (dl) { e.preventDefault(); return downloadE2E(dl); }
    const el = t.closest('.msg'); if (!el) return;
    const m = S.msgs.find((x) => x.id === +el.dataset.id); if (!m) return;
    const react = t.closest('[data-react]');
    if (react) return toggleReaction(m, react.dataset.react);
    const act = t.closest('[data-act]'); if (!act) return;
    ({ reply: () => { S.reply = m; renderComposer(); }, react: () => emojiPop(act, m), pin: () => togglePin(m), edit: () => editMsg(m), delete: () => deleteMsg(m), report: () => reportMsg(m) })[act.dataset.act]();
  }
  async function downloadE2E(a) {
    try {
      const buf = await fetchDecrypted(+a.dataset.msg, +a.dataset.e2eDl, a.dataset.iv, a.dataset.h);
      const url = URL.createObjectURL(new Blob([buf], { type: a.dataset.type }));
      const l = document.createElement('a'); l.href = url; l.download = a.dataset.name; l.click(); setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (e) { fail(new Error(/integrity/.test(e.message) ? e.message : 'Could not decrypt attachment')); }
  }
  function emojiPop(anchor, m) {
    $$('.emoji-pop').forEach((x) => x.remove());
    const r = anchor.getBoundingClientRect();
    const pop = document.createElement('div'); pop.className = 'emoji-pop';
    pop.style.top = Math.min(r.bottom + 4, innerHeight - 110) + 'px'; pop.style.left = Math.max(8, Math.min(r.left, innerWidth - 240)) + 'px';
    pop.innerHTML = EMOJI.map((x) => `<button>${x}</button>`).join('');
    pop.onclick = (e) => { if (e.target.tagName === 'BUTTON') { toggleReaction(m, e.target.textContent); pop.remove(); } };
    document.body.appendChild(pop);
    setTimeout(() => document.addEventListener('click', () => pop.remove(), { once: true }), 0);
  }
  const toggleReaction = (m, emoji) => api(`/api/messages/${m.id}/reactions`, { method: 'POST', body: { emoji } }).catch(fail);
  const togglePin = (m) => api(`/api/messages/${m.id}/pin`, { method: m.pinned ? 'DELETE' : 'PUT' }).catch(fail);
  async function deleteMsg(m) { if (await confirmBox('Delete this message for everyone?', 'Delete')) api(`/api/messages/${m.id}`, { method: 'DELETE' }).catch(fail); }
  async function editMsg(m) {
    const cur = msgText(m) || '';
    const v = await promptBox('Edit message', 'Message', { value: cur, multiline: true, okLabel: 'Save' });
    if (v === null || (!v.trim() && !(m.attachments && m.attachments.length))) return;
    try {
      let body = v;
      if (S.cur.mode === 'e2e') {
        if (!(await ensureE2E())) return;
        const { chat } = await api(`/api/chats/${S.cur.id}`); S.cur.members = chat.members;
        if (!(await resolveKeyChanges())) throw new Error('Review and accept the new key before editing');
        const ctx = await E2E.newContext();
        // Attachments were encrypted with the old message key, so re-sealing keeps only text; attachments metadata would break.
        if (m.attachments.length) throw new Error('Messages with encrypted attachments cannot be edited. Delete and resend instead.');
        const sealed = await E2E.seal(ctx, { t: v, a: [] }, S.cur.members, { chatId: S.cur.id, senderId: S.me.id, counter: chat.next_counter, kind: 'edit', msgId: m.id });
        await api(`/api/messages/${m.id}`, { method: 'PATCH', body: { body: sealed.body, counter: sealed.counter, ts: sealed.ts, sig: sealed.sig } });
        return;
      }
      await api(`/api/messages/${m.id}`, { method: 'PATCH', body: { body } });
    } catch (e) { fail(e); }
  }
  async function reportMsg(m) {
    const reason = await promptBox('Report message', 'Why are you reporting this message?', { multiline: true, okLabel: 'Send report' });
    if (!reason || reason.trim().length < 3) return;
    try { await api('/api/reports', { method: 'POST', body: { messageId: m.id, reason } }); toast('Report sent to moderators'); } catch (e) { fail(e); }
  }
  async function showPins() {
    await loadPins();
    const m = modal(`<h2>Pinned messages</h2>${S.pins.length ? S.pins.map((p) => `<div class="search-hit" data-goto="${p.id}"><b>${esc(p.sender.display_name)}</b> · ${fmtShort(p.created_at)}<br>${esc(S.cur.mode === 'e2e' ? (p._plain ? p._plain.t : '🔒 Encrypted') : (p.body || '📎'))}</div>`).join('') : '<p class="muted">Nothing pinned.</p>'}<div class="btns"><button>Close</button></div>`);
    m.el.onclick = (e) => { const g = e.target.closest('[data-goto]'); if (g) { m.close(); gotoMsg(+g.dataset.goto); } if (e.target.tagName === 'BUTTON') m.close(); };
  }

  // ---------- search ----------
  async function runSearch() {
    const q = $('#search-q').value.trim();
    if (q.length < 2) { S.searchMode = false; renderMessages('bottom'); return; }
    S.searchMode = true;
    let hits;
    try {
      if (S.cur.mode === 'e2e') {
        const t = q.toLowerCase();
        hits = S.msgs.filter((m) => !m.deleted && m._plain && (m._plain.t || '').toLowerCase().includes(t));
      } else hits = (await api(`/api/chats/${S.cur.id}/search?q=${encodeURIComponent(q)}`)).messages;
    } catch (e) { return fail(e); }
    const box = $('#messages');
    box.innerHTML = `<div class="day">${hits.length} result(s)${S.cur.mode === 'e2e' ? ' — searched only in messages loaded in this browser (the server cannot search encrypted chats)' : ''}</div>` +
      hits.map((m) => `<div class="search-hit" data-id="${m.id}"><b>${esc(m.sender.display_name)}</b> · ${fmtShort(m.created_at)}<br>${esc(S.cur.mode === 'e2e' ? m._plain.t : m.body)}</div>`).join('');
    box.onclick = (e) => {
      const h = e.target.closest('.search-hit'); if (!h) return;
      const id = +h.dataset.id; $('#search-x').click(); setTimeout(() => (S.msgs.some((x) => x.id === id) ? gotoMsg(id) : jumpTo(id)), 50);
    };
  }
  async function jumpTo(id) {
    // Message outside the loaded window: load pages until it is present
    try {
      while (S.hasMore && S.msgs[0].id > id) { const page = await api(`/api/chats/${S.cur.id}/messages?limit=100&before=${S.msgs[0].id}`); await decryptAll(page.messages); S.msgs = [...page.messages, ...S.msgs]; S.hasMore = page.has_more; }
      renderMessages('none'); bindThread(); gotoMsg(id);
    } catch (e) { fail(e); }
  }

  // ---------- info panel ----------
  function toggleInfo() {
    const info = $('#info'); info.hidden = !info.hidden;
    $('#app').classList.toggle('with-info', !info.hidden);
    if (!info.hidden) renderInfo();
  }
  function trustBadge(m) {
    if (m.id === S.me.id) return '';
    const t = S.trust.get(m.id) || {};
    const badge = t.state === 'changed' ? '<span class="badge">⚠ key changed</span>' : t.verified ? '<span class="badge ok">✔ verified</span>' : '<span class="badge gray">not verified</span>';
    return `${badge} <button class="small" data-verify="${m.id}">Verify…</button>`;
  }
  const canManage = () => S.cur.type === 'group' && ['owner', 'admin'].includes(S.cur.my_role);
  async function renderInfo() {
    const c = S.cur, info = $('#info');
    const e2e = c.mode === 'e2e';
    const fps = e2e ? await Promise.all(c.members.map(async (m) => [m.id, await E2E.fingerprint(m)])) : [];
    const fp = Object.fromEntries(fps);
    const isOwner = c.my_role === 'owner';
    info.innerHTML = `<div class="row"><h2 class="grow">${c.type === 'group' ? 'Group info' : 'Chat info'}</h2><button class="icon" id="info-x" aria-label="Close">✕</button></div>
      <p><span class="badge ${e2e ? 'e2e' : 'std'}">${e2e ? '🔒 End-to-end' : 'Standard'}</span></p>
      <p class="hint">${e2e ? 'Messages and files are encrypted in your browser with a fresh key per message, wrapped for each member. The server cannot read them, so search and moderation are not available.' : 'Messages are encrypted at rest with a server-managed key. The server can read them, which enables search, moderation and multi-device history.'}</p>
      ${c.type === 'group' ? `<h3>${esc(c.name)}</h3><p>${esc(c.description || 'No description')}</p>${canManage() ? '<div class="row wrap"><button class="small" id="g-edit">Edit</button><label class="small pic-label"><span class="muted">Picture </span><input type="file" id="g-pic" accept="image/*" hidden><span class="react">Upload</span></label></div>' : ''}` : ''}
      <h3>${c.type === 'group' ? `Members (${c.members.length})` : 'Participants'}</h3>
      ${c.members.map((m) => `<div class="member" data-uid="${m.id}">${avatarHtml(m.display_name, m.avatar, { cls: 'sm', online: S.online.has(m.id) || m.id === S.me.id })}
        <div class="grow"><a href="/u/${esc(m.username)}">${esc(m.display_name)}</a>${m.id === S.me.id ? ' (you)' : ''} ${m.role !== 'member' ? `<span class="badge gray">${esc(m.role)}</span>` : ''}
        ${e2e ? `<div class="fp" title="Key fingerprint">${fp[m.id] ? esc(fp[m.id]) : 'No keys yet'}</div>${trustBadge(m)}` : ''}</div>
        ${canManage() && m.id !== S.me.id && m.role !== 'owner' && (isOwner || m.role === 'member') ? `<button class="small" data-role="${m.role === 'admin' ? 'member' : 'admin'}">${m.role === 'admin' ? 'Demote' : 'Make admin'}</button><button class="small danger" data-kick="1">Remove</button>` : ''}</div>`).join('')}
      ${e2e ? '<p class="hint">Use “Verify…” to compare a safety number with each contact over another channel (in person or by phone). If it matches, nobody is intercepting your chat. A changed key blocks sending until you accept it.</p>' : ''}
      ${canManage() ? '<button class="small" id="g-add">＋ Add members</button>' : ''}
      ${c.type === 'group' ? `<h3>Group actions</h3><div class="row wrap">${isOwner ? '<button class="small" id="g-transfer">Transfer ownership</button><button class="small danger" id="g-delete">Delete group</button>' : ''}${isOwner && c.members.length > 1 ? '' : '<button class="small danger" id="g-leave">Leave group</button>'}</div>` : (c.other ? `<h3>Actions</h3><div class="row wrap"><button class="small danger" id="d-block">Block user</button><button class="small danger" id="d-report">Report user</button></div>` : '')}`;
    $('#info-x').onclick = toggleInfo;
    bindInfo();
  }
  function bindInfo() {
    const c = S.cur;
    const on = (id, fn) => { const e = $('#' + id); if (e) e.onclick = fn; };
    $$('#info [data-verify]').forEach((b) => b.onclick = () => reviewKey(c.members.find((x) => x.id === +b.dataset.verify)));
    $$('#info [data-role]').forEach((b) => b.onclick = () => api(`/api/chats/${c.id}/members/${b.closest('.member').dataset.uid}/role`, { method: 'PUT', body: { role: b.dataset.role } }).catch(fail));
    $$('#info [data-kick]').forEach((b) => b.onclick = async () => { if (await confirmBox('Remove this member from the group?', 'Remove')) api(`/api/chats/${c.id}/members/${b.closest('.member').dataset.uid}`, { method: 'DELETE' }).catch(fail); });
    on('g-edit', async () => {
      const m = modal(`<h2>Edit group</h2><form class="stack"><label>Name<input name="name" value="${esc(c.name)}" required maxlength="60"></label><label>Description<textarea name="description" rows="3" maxlength="300">${esc(c.description)}</textarea></label><div class="btns"><button type="button" data-x>Cancel</button><button class="primary">Save</button></div></form>`);
      $('[data-x]', m.el).onclick = m.close;
      $('form', m.el).onsubmit = async (e) => { e.preventDefault(); try { await api(`/api/chats/${c.id}`, { method: 'PATCH', body: { name: e.target.name.value, description: e.target.description.value } }); m.close(); } catch (err) { fail(err); } };
    });
    const pic = $('#g-pic'); if (pic) pic.onchange = async () => { const f = new FormData(); f.append('picture', pic.files[0]); try { await api(`/api/chats/${c.id}/picture`, { method: 'POST', form: f }); } catch (e) { fail(e); } };
    on('g-add', () => pickUsers('Add members', (c.members.map((m) => m.id)), async (ids) => { await api(`/api/chats/${c.id}/members`, { method: 'POST', body: { userIds: ids } }); }));
    on('g-leave', async () => { if (await confirmBox('Leave this group?', 'Leave')) { try { await api(`/api/chats/${c.id}/leave`, { method: 'POST' }); closeChat(c.id); } catch (e) { fail(e); } } });
    on('g-delete', async () => { if (await confirmBox('Delete this group and all its messages for everyone? This cannot be undone.', 'Delete group')) { try { await api(`/api/chats/${c.id}`, { method: 'DELETE' }); } catch (e) { fail(e); } } });
    on('g-transfer', () => {
      const m = modal(`<h2>Transfer ownership</h2><form class="stack"><label>New owner<select name="u">${c.members.filter((x) => x.id !== S.me.id).map((x) => `<option value="${x.id}">${esc(x.display_name)}</option>`).join('')}</select></label><p class="hint">You will become a group admin.</p><div class="btns"><button type="button" data-x>Cancel</button><button class="primary">Transfer</button></div></form>`);
      $('[data-x]', m.el).onclick = m.close;
      $('form', m.el).onsubmit = async (e) => { e.preventDefault(); try { await api(`/api/chats/${c.id}/transfer`, { method: 'POST', body: { userId: +e.target.u.value } }); m.close(); } catch (err) { fail(err); } };
    });
    on('d-block', async () => { if (await confirmBox(`Block ${c.other.display_name}? They will no longer be able to message you.`, 'Block')) { try { await api(`/api/users/${c.other.id}/block`, { method: 'POST' }); toast('User blocked'); } catch (e) { fail(e); } } });
    on('d-report', async () => { const r = await promptBox('Report user', 'Reason', { multiline: true, okLabel: 'Send report' }); if (r) try { await api('/api/reports', { method: 'POST', body: { userId: c.other.id, reason: r } }); toast('Report sent'); } catch (e) { fail(e); } });
  }
  function closeChat(id) {
    S.chats = S.chats.filter((c) => c.id !== id); S.chatMap.delete(id);
    if (S.cur && S.cur.id === id) { S.cur = null; $('#thread').innerHTML = '<div class="empty"><h2>Chat closed</h2><p>Select another chat.</p></div>'; $('#info').hidden = true; $('#app').classList.remove('with-info', 'in-chat'); location.hash = ''; }
    renderList();
  }

  // ---------- new chat / pickers ----------
  async function pickUsers(title, exclude, onOk) {
    const { contacts } = await api('/api/contacts');
    const m = modal(`<h2>${esc(title)}</h2><form class="stack"><input id="pk-q" type="search" placeholder="Search everyone by name…"><div class="pick" id="pk-list"></div><div class="btns"><button type="button" data-x>Cancel</button><button class="primary">Add</button></div></form>`);
    const chosen = new Map();
    const draw = (list) => { $('#pk-list', m.el).innerHTML = list.filter((u) => !exclude.includes(u.id)).map((u) => `<label><input type="checkbox" value="${u.id}" ${chosen.has(u.id) ? 'checked' : ''}> ${esc(u.display_name)} <span class="muted">@${esc(u.username)}</span></label>`).join('') || '<p class="muted">No one found</p>'; };
    draw(contacts);
    $('#pk-list', m.el).onchange = (e) => { chosen.set(+e.target.value, e.target.checked); if (!e.target.checked) chosen.delete(+e.target.value); };
    $('#pk-q', m.el).oninput = debounce(async (e) => { const q = e.target.value.trim(); draw(q.length < 2 ? contacts : (await api(`/api/users/search?q=${encodeURIComponent(q)}`)).users); }, 250);
    $('[data-x]', m.el).onclick = m.close;
    $('form', m.el).onsubmit = async (e) => { e.preventDefault(); try { await onOk([...chosen.keys()]); m.close(); } catch (err) { fail(err); } };
  }

  async function newChat() {
    const { contacts } = await api('/api/contacts');
    const m = modal(`<h2>New chat</h2><form class="stack" id="nc">
      <div class="seg"><label><input type="radio" name="type" value="direct" checked> Direct message</label><label><input type="radio" name="type" value="group"> Group</label></div>
      <div id="g-fields" hidden><label>Group name<input name="name" maxlength="60"></label><label>Description<input name="description" maxlength="300"></label></div>
      <div><b>Encryption</b><div class="seg mt"><label><input type="radio" name="mode" value="standard" checked> <b>Standard</b><br><span class="muted">Server can read messages (encrypted at rest). Search, moderation and multi-device history work.</span></label>
      <label><input type="radio" name="mode" value="e2e"> <b>🔒 End-to-end</b><br><span class="muted">Encrypted in your browser. The server only sees ciphertext. No server search or moderation.</span></label></div></div>
      <label>People<input id="nc-q" type="search" placeholder="Search by name or username…"></label>
      <div class="pick" id="nc-list"></div><p class="error" id="nc-err"></p>
      <div class="btns"><button type="button" data-x>Cancel</button><button class="primary">Create</button></div></form>`);
    const form = $('#nc', m.el); const chosen = new Set();
    const draw = (list) => {
      const direct = form.type.value === 'direct';
      $('#nc-list', m.el).innerHTML = list.map((u) => `<label><input type="${direct ? 'radio' : 'checkbox'}" name="pick" value="${u.id}" ${chosen.has(u.id) ? 'checked' : ''}> ${esc(u.display_name)} <span class="muted">@${esc(u.username)}</span></label>`).join('') || '<p class="muted">No one found. Add contacts on the People page or search by name.</p>';
    };
    let list = contacts; draw(list);
    form.onchange = (e) => {
      if (e.target.name === 'type') { $('#g-fields', m.el).hidden = e.target.value === 'direct'; chosen.clear(); draw(list); }
      if (e.target.name === 'pick') { if (form.type.value === 'direct') { chosen.clear(); } if (e.target.checked) chosen.add(+e.target.value); else chosen.delete(+e.target.value); }
    };
    $('#nc-q', m.el).oninput = debounce(async (e) => { const q = e.target.value.trim(); list = q.length < 2 ? contacts : (await api(`/api/users/search?q=${encodeURIComponent(q)}`)).users; draw(list); }, 250);
    $('[data-x]', m.el).onclick = m.close;
    form.onsubmit = async (e) => {
      e.preventDefault();
      const err = $('#nc-err', m.el); err.textContent = '';
      try {
        const type = form.type.value, mode = form.mode.value;
        if (mode === 'e2e' && !(await ensureE2E())) return;
        const ids = [...chosen];
        let body;
        if (type === 'direct') { if (!ids.length) throw new Error('Choose a person'); body = { type, userId: ids[0], mode }; }
        else body = { type, mode, name: form.name.value, description: form.description.value, memberIds: ids };
        const { chat } = await api('/api/chats', { method: 'POST', body });
        m.close(); await loadChats(); openChat(chat.id);
      } catch (ex) { err.textContent = ex.message; }
    };
  }

  // ---------- static bindings ----------
  function bindStatic() {
    $('#chat-filter').oninput = renderList;
    $('#new-chat').onclick = () => newChat().catch(fail);
    $('#chat-list').onclick = (e) => { const i = e.target.closest('.chat-item'); if (i) openChat(+i.dataset.id); };
    $('#chat-list').onkeydown = (e) => { if (e.key === 'Enter') { const i = e.target.closest('.chat-item'); if (i) openChat(+i.dataset.id); } };
    document.addEventListener('visibilitychange', markRead);
    window.addEventListener('focus', markRead);
    window.addEventListener('hashchange', () => { const m = location.hash.match(/^#c(\d+)/); if (m && (!S.cur || S.cur.id !== +m[1]) && S.chatMap.has(+m[1])) openChat(+m[1]); });
  }

  // ---------- real-time ----------
  async function refreshCur() {
    if (!S.cur) return;
    try {
      const { chat } = await api(`/api/chats/${S.cur.id}`); S.cur = chat; await checkKeys();
      if (S.cur.mode === 'e2e') await rebuildVerification();
      renderThread();
    } catch { /* removed */ }
  }
  function touchList(m) {
    const c = S.chatMap.get(m.chat_id); if (!c) return false;
    c.updated_at = m.created_at;
    c.last_message = { id: m.id, sender_id: m.sender.id, created_at: m.created_at, deleted: false, encrypted: m.encrypted, body: m.body, has_attachments: m.attachments.length > 0 };
    return c;
  }
  socket.on('message:new', async (m) => {
    const c = touchList(m);
    if (!c) { await loadChats(); return; }
    const mine = m.sender.id === S.me.id;
    const open = S.cur && S.cur.id === m.chat_id;
    if (open) {
      await addMessage(m, mine);
      if (!mine) { S.typing.delete(`${m.chat_id}:${m.sender.id}`); updateTyping(); markRead(); }
    } else if (!mine) {
      c.unread = (c.unread || 0) + 1;
      if (!c.muted) { const body = c.mode === 'e2e' ? 'Encrypted message' : (m.body || 'Attachment'); toast(`${chatTitle(c)}: ${body.slice(0, 60)}`); }
    }
    renderList();
  });
  socket.on('message:updated', async (m) => {
    if (!S.cur || S.cur.id !== m.chat_id) { const c = S.chatMap.get(m.chat_id); if (c && c.last_message && c.last_message.id === m.id) { c.last_message.body = m.body; S.previews.delete(m.id); renderList(); } return; }
    const i = S.msgs.findIndex((x) => x.id === m.id);
    await decryptAll([m]);
    if (i >= 0) { S.msgs[i] = m; if (S.cur.mode === 'e2e') applySequence(S.msgs); renderMessages('keep'); }
    S.previews.delete(m.id);
    const c = S.chatMap.get(m.chat_id); if (c && c.last_message && c.last_message.id === m.id) { c.last_message.body = m.body; renderList(); }
    loadPins();
  });
  socket.on('message:deleted', ({ id, chat_id }) => {
    const c = S.chatMap.get(chat_id); if (c && c.last_message && c.last_message.id === id) { c.last_message.deleted = true; renderList(); }
    if (!S.cur || S.cur.id !== chat_id) return;
    const m = S.msgs.find((x) => x.id === id);
    if (m) { m.deleted = true; m.body = null; m._plain = null; m.attachments = []; m.reactions = []; m.pinned = false; renderMessages('keep'); }
    loadPins();
  });
  socket.on('receipt', (r) => {
    if (!S.cur || S.cur.id !== r.chat_id) return;
    const x = S.cur.receipts.find((y) => y.user_id === r.user_id);
    if (x) { if (r.last_read_id != null) x.last_read_id = Math.max(x.last_read_id, r.last_read_id); if (r.last_delivered_id != null) x.last_delivered_id = Math.max(x.last_delivered_id, r.last_delivered_id); renderMessages('keep'); }
  });
  function updateTyping() {
    const el = $('#typing'); if (!el || !S.cur) return;
    const names = [...S.typing.keys()].filter((k) => k.startsWith(S.cur.id + ':')).map((k) => { const u = S.cur.members.find((m) => m.id === +k.split(':')[1]); return u ? u.display_name : 'Someone'; });
    el.textContent = names.length ? `${names.join(', ')} ${names.length > 1 ? 'are' : 'is'} typing…` : '';
  }
  socket.on('typing', (t) => {
    const k = `${t.chat_id}:${t.user_id}`;
    clearTimeout(S.typing.get(k));
    if (t.typing) S.typing.set(k, setTimeout(() => { S.typing.delete(k); updateTyping(); }, 4000)); else S.typing.delete(k);
    updateTyping();
  });
  socket.on('presence', (p) => {
    setOnline(p.user_id, p.online);
    const c = S.chats.find((x) => x.other && x.other.id === p.user_id); if (c && p.last_seen) c.other.last_seen = p.last_seen;
    if (S.cur) { const m = S.cur.members.find((x) => x.id === p.user_id); if (m && p.last_seen) m.last_seen = p.last_seen; if (S.cur.other && S.cur.other.id === p.user_id && p.last_seen) S.cur.other.last_seen = p.last_seen; const s = $('#sub'); if (s) s.textContent = subtitle(); }
    renderList();
  });
  socket.on('chat:new', async () => { await loadChats(); });
  socket.on('chat:updated', async ({ chat_id }) => { await loadChats(); if (S.cur && S.cur.id === chat_id) await refreshCur(); });
  socket.on('chat:removed', ({ chat_id }) => { closeChat(chat_id); if (S.cur === null) toast('A chat was removed or you left it'); });
  socket.on('user:updated', async (u) => { await loadChats(); if (S.cur && S.cur.members.some((m) => m.id === u.id)) await refreshCur(); });
  socket.on('user:key', async ({ user_id }) => { if (S.cur && S.cur.members.some((m) => m.id === user_id)) await refreshCur(); });
  socket.on('user:removed', async () => { await loadChats(); });
  socket.on('notification', () => showNotifications().catch(() => {}));
  socket.on('connect_error', () => {});
})();
