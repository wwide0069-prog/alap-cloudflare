// আলাপ — WhatsApp-এর আদলে বাংলা চ্যাট অ্যাপ, Cloudflare Workers সংস্করণ (ফ্রি, কার্ড ছাড়া)
// Storage: KV binding "DB" থাকলে সব তথ্য KV-তে স্থায়ী থাকে; না থাকলে মেমোরিতে (রিস্টার্টে মুছে যাবে)।
// One-time owner setup code: stored ONLY as a PBKDF2 hash. Plaintext is never in any file.
const OWNER_SETUP = { salt: '3e5e0dfb6c3f7e90df4c206bd3d958d9', hash: 'c6ea3924e3057a5ecd66b968a54a71940f491513ffbeb8d973cd16704456f6b4bc59effa921f6f0e24b51f20dba7ab61d1571f005420252565e387efdb5ba24d' };

let memoryDb = null;
const emptyDb = () => ({ members: [], messages: [], groups: [], statuses: [], calls: [], owner: null, sessions: {}, pendingAuth: {}, qrSessions: {} });

async function loadDb(env) {
  if (env && env.DB) {
    try { const raw = await env.DB.get('db'); if (raw) return Object.assign(emptyDb(), JSON.parse(raw)); } catch (e) {}
    return emptyDb();
  }
  if (!memoryDb) memoryDb = emptyDb();
  return memoryDb;
}
async function saveDb(env, db) {
  if (env && env.DB) { try { await env.DB.put('db', JSON.stringify(db)); } catch (e) {} }
  else memoryDb = db;
}

// --- crypto helpers (WebCrypto PBKDF2) ---
const enc = new TextEncoder();
function hex(buf) { return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join(''); }
function unhex(s) { const a = new Uint8Array(s.length / 2); for (let i = 0; i < a.length; i++) a[i] = parseInt(s.substr(i * 2, 2), 16); return a; }
function randHex(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return hex(a.buffer); }
function timingEq(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
function id() { return Date.now().toString(36) + randHex(4); }
function token() { return randHex(24); }

async function pbkdf2(pw, saltHex, iterations = 100000) {
  const key = await crypto.subtle.importKey('raw', enc.encode(String(pw)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(saltHex), iterations }, key, 512);
  return hex(bits);
}
async function newPw(pw) { const salt = randHex(16); return { salt, hash: await pbkdf2(pw, salt), algo: 'pbkdf2' }; }
async function checkPw(pw, rec) { if (!rec) return false; return timingEq(await pbkdf2(pw, rec.salt), rec.hash); }
async function checkSetupCode(code) {
  return timingEq(await pbkdf2(String(code || '').trim().toUpperCase(), OWNER_SETUP.salt), OWNER_SETUP.hash);
}

// --- on-screen verification code (shown in the UI, typed back by the user) ---
// The owner asked for a WhatsApp-style code step without SMS: the server
// generates a 6-digit code, the UI shows it clearly on screen
// ("এই কোডটি বসান: 123456"), and the user types it to enter.
// Only a SHA-256 hash of the code is stored, with a 5-minute expiry and
// a maximum of 5 attempts.
const CODE_TTL_MS = 5 * 60 * 1000;
const CODE_MAX_ATTEMPTS = 5;
function newCode() {
  const a = new Uint32Array(1); crypto.getRandomValues(a);
  return String(a[0] % 1000000).padStart(6, '0');
}
async function codeHash(challengeId, code) {
  const bits = await crypto.subtle.digest('SHA-256', enc.encode(challengeId + ':' + String(code || '').trim()));
  return hex(bits);
}
async function makeChallenge(db, data) {
  const now = Date.now();
  // drop expired challenges so pendingAuth does not grow forever
  for (const k of Object.keys(db.pendingAuth)) if (db.pendingAuth[k].expiresAt <= now) delete db.pendingAuth[k];
  const challengeId = token();
  const code = newCode();
  db.pendingAuth[challengeId] = { ...data, codeHash: await codeHash(challengeId, code), attempts: 0, expiresAt: now + CODE_TTL_MS, createdAt: now };
  return { challengeId, code, expiresInSeconds: CODE_TTL_MS / 1000 };
}
// Returns { pending } on success, or { error, status } on failure.
// Consumes/deletes the challenge on success, expiry, or too many attempts.
async function verifyChallenge(db, challengeId, code, type) {
  const pending = challengeId ? db.pendingAuth[challengeId] : null;
  if (!pending || pending.type !== type) return { status: 400, error: 'কোডের মেয়াদ শেষ বা কোড পাওয়া যায়নি। আবার শুরু করুন।' };
  if (pending.expiresAt <= Date.now()) { delete db.pendingAuth[challengeId]; return { status: 400, error: 'কোডের মেয়াদ শেষ হয়ে গেছে। নতুন কোড নিন।' }; }
  if (!timingEq(await codeHash(challengeId, code), pending.codeHash)) {
    pending.attempts += 1;
    if (pending.attempts >= CODE_MAX_ATTEMPTS) { delete db.pendingAuth[challengeId]; return { status: 429, error: 'অনেকবার ভুল কোড দেওয়া হয়েছে। আবার শুরু করে নতুন কোড নিন।' }; }
    return { status: 401, error: 'কোড ভুল। স্ক্রিনে দেখানো কোডটি ঠিকমতো বসান।' };
  }
  delete db.pendingAuth[challengeId];
  return { pending };
}

function json(code, obj) { return new Response(JSON.stringify(obj), { status: code, headers: { 'Content-Type': 'application/json; charset=utf-8' } }); }
function publicMember(m) { return { id: m.id, name: m.name, identifier: m.identifier, blocked: !!m.blocked, createdAt: m.createdAt }; }

async function handleApi(request, env, url) {
  const p = url.pathname;
  const db = await loadDb(env);
  const save = () => saveDb(env, db);
  let b = {};
  if (request.method === 'POST') { try { b = await request.json(); } catch (e) { b = {}; } }
  const authToken = (request.headers.get('authorization') || '').replace('Bearer ', '');
  const me = db.sessions[authToken] || null;
  const isOwner = me && me.role === 'owner';
  const member = me && me.role === 'member' ? db.members.find(m => m.id === me.id) : null;
  const nameOf = (mid) => (db.members.find(m => m.id === mid) || {}).name || 'মেম্বার';

  try {
    // --- member auth: mobile number -> on-screen code shown -> type code -> enter ---
    // Step 1 (signup): validate + show a code. Step 2: type the code to create the account.
    if (p === '/api/signup/start' && request.method === 'POST') {
      const { name, identifier, password } = b;
      if (!name || !identifier || !password || password.length < 6) return json(400, { error: 'নাম, মোবাইল/ইমেইল আর কমপক্ষে ৬ অক্ষরের পাসওয়ার্ড লাগবে।' });
      if (db.members.some(m => m.identifier.toLowerCase() === String(identifier).toLowerCase())) return json(400, { error: 'এই মোবাইল/ইমেইল দিয়ে আগেই অ্যাকাউন্ট আছে। লগইন করুন।' });
      const ch = await makeChallenge(db, { type: 'signup', name: String(name).slice(0, 60), identifier: String(identifier).slice(0, 80), pw: await newPw(password) });
      await save();
      return json(200, ch);
    }
    if (p === '/api/signup/verify' && request.method === 'POST') {
      const v = await verifyChallenge(db, b.challengeId, b.code, 'signup');
      if (v.error) { await save(); return json(v.status, { error: v.error }); }
      if (db.members.some(m => m.identifier.toLowerCase() === v.pending.identifier.toLowerCase())) { await save(); return json(400, { error: 'এই মোবাইল/ইমেইল দিয়ে আগেই অ্যাকাউন্ট আছে। লগইন করুন।' }); }
      const m = { id: id(), name: v.pending.name, identifier: v.pending.identifier, pw: v.pending.pw, blocked: false, createdAt: Date.now() };
      db.members.push(m);
      const t = token(); db.sessions[t] = { role: 'member', id: m.id }; await save();
      return json(200, { token: t, member: publicMember(m) });
    }
    // Step 1 (login): check mobile + password, then show a code. Step 2: type the code to enter.
    if (p === '/api/login/start' && request.method === 'POST') {
      const m = db.members.find(x => x.identifier.toLowerCase() === String(b.identifier || '').toLowerCase());
      if (!m || !(await checkPw(b.password || '', m.pw))) return json(401, { error: 'মোবাইল/ইমেইল বা পাসওয়ার্ড ভুল।' });
      if (m.blocked) return json(403, { error: 'আপনার অ্যাকাউন্ট বন্ধ করা হয়েছে।' });
      const ch = await makeChallenge(db, { type: 'login', memberId: m.id });
      await save();
      return json(200, ch);
    }
    if (p === '/api/login/verify' && request.method === 'POST') {
      const v = await verifyChallenge(db, b.challengeId, b.code, 'login');
      if (v.error) { await save(); return json(v.status, { error: v.error }); }
      const m = db.members.find(x => x.id === v.pending.memberId);
      if (!m) { await save(); return json(401, { error: 'অ্যাকাউন্ট পাওয়া যায়নি। আবার লগইন করুন।' }); }
      if (m.blocked) { await save(); return json(403, { error: 'আপনার অ্যাকাউন্ট বন্ধ করা হয়েছে।' }); }
      const t = token(); db.sessions[t] = { role: 'member', id: m.id }; await save();
      return json(200, { token: t, member: publicMember(m) });
    }
    // Old direct endpoints no longer bypass the code step.
    if ((p === '/api/signup' || p === '/api/login') && request.method === 'POST') {
      return json(400, { error: 'আগে মোবাইল নম্বর দিন, স্ক্রিনে কোড দেখাবে — সেই কোড বসিয়ে ঢুকুন।' });
    }

    // --- QR scan login (WhatsApp Web style) ---
    // Web shows a QR + short manual code; a logged-in member scans/enters it
    // on their phone to approve. Sessions expire in 2 minutes, one-time use.
    const QR_TTL_MS = 2 * 60 * 1000;
    const cleanQr = () => { const now = Date.now(); db.qrSessions = db.qrSessions || {};
      for (const k of Object.keys(db.qrSessions)) if (db.qrSessions[k].expiresAt <= now) delete db.qrSessions[k]; };
    if (p === '/api/qr/start' && request.method === 'POST') {
      cleanQr();
      const qrId = token();
      const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
      const rb = new Uint8Array(8); crypto.getRandomValues(rb);
      const code = [...rb].map(x => alphabet[x % alphabet.length]).join('');
      const pollToken = token();
      db.qrSessions[qrId] = { codeHash: await codeHash(qrId, code), pollHash: await codeHash(qrId, pollToken),
        status: 'pending', memberId: null, createdAt: Date.now(), expiresAt: Date.now() + QR_TTL_MS };
      await save();
      return json(200, { qrId, code, pollToken, qrText: 'ALAP-QR:' + qrId + ':' + code, expiresInSeconds: QR_TTL_MS / 1000 });
    }
    if (p === '/api/qr/poll' && request.method === 'POST') {
      cleanQr();
      const sess = b.qrId ? (db.qrSessions || {})[b.qrId] : null;
      if (!sess) { await save(); return json(400, { error: 'QR কোডের মেয়াদ শেষ। নতুন QR নিন।', expired: true }); }
      if (!timingEq(await codeHash(b.qrId, b.pollToken || ''), sess.pollHash)) return json(401, { error: 'ভুল অনুরোধ।' });
      if (sess.status !== 'approved') { await save(); return json(200, { status: 'pending' }); }
      const m = db.members.find(x => x.id === sess.memberId);
      delete db.qrSessions[b.qrId]; // one-time use
      if (!m || m.blocked) { await save(); return json(403, { error: 'অ্যাকাউন্ট পাওয়া যায়নি বা বন্ধ আছে।' }); }
      const t = token(); db.sessions[t] = { role: 'member', id: m.id }; await save();
      return json(200, { status: 'approved', token: t, member: publicMember(m) });
    }
    if (p === '/api/qr/approve' && request.method === 'POST') {
      if (!member) return json(401, { error: 'আগে মোবাইলে লগইন করুন, তারপর QR স্ক্যান করুন।' });
      if (member.blocked) return json(403, { error: 'আপনার অ্যাকাউন্ট বন্ধ করা হয়েছে।' });
      cleanQr();
      let qrId = b.qrId || null, code = String(b.code || '').trim().toUpperCase().replace(/[\s-]/g, '');
      const text = String(b.qrText || '').trim();
      if (text.startsWith('ALAP-QR:')) { const parts = text.split(':'); qrId = parts[1] || null; code = (parts[2] || '').toUpperCase(); }
      let foundId = null;
      if (qrId && db.qrSessions[qrId] && timingEq(await codeHash(qrId, code), db.qrSessions[qrId].codeHash)) foundId = qrId;
      else if (code) { for (const k of Object.keys(db.qrSessions)) {
        if (timingEq(await codeHash(k, code), db.qrSessions[k].codeHash)) { foundId = k; break; } } }
      if (!foundId) { await save(); return json(400, { error: 'QR কোড ভুল বা মেয়াদ শেষ। ওয়েবসাইটে নতুন QR নিন।' }); }
      const sess = db.qrSessions[foundId];
      if (sess.status === 'approved') { await save(); return json(400, { error: 'এই QR কোড আগেই ব্যবহার হয়েছে।' }); }
      sess.status = 'approved'; sess.memberId = member.id; await save();
      return json(200, { ok: true, message: 'ওয়েবসাইটে লগইন অনুমোদন দেওয়া হয়েছে।' });
    }

    if (p === '/api/logout' && request.method === 'POST') { delete db.sessions[authToken]; await save(); return json(200, { ok: true }); }
    if (p === '/api/me') {
      if (isOwner) return json(200, { role: 'owner' });
      if (member) return json(200, { role: 'member', member: publicMember(member) });
      return json(401, { error: 'লগইন করুন।' });
    }

    // --- owner master login ---
    if (p === '/api/owner/status') return json(200, { setupDone: !!db.owner });
    if (p === '/api/owner/setup' && request.method === 'POST') {
      if (db.owner) return json(400, { error: 'মাস্টার পাসওয়ার্ড আগেই বসানো আছে।' });
      if (!(await checkSetupCode(b.setupCode))) return json(401, { error: 'সেটআপ কোড ভুল। শুধু অ্যাপের মালিকই মাস্টার পাসওয়ার্ড বসাতে পারবেন।' });
      if (!b.password || b.password.length < 8) return json(400, { error: 'কমপক্ষে ৮ অক্ষরের মাস্টার পাসওয়ার্ড দিন।' });
      db.owner = { pw: await newPw(b.password), createdAt: Date.now() };
      const t = token(); db.sessions[t] = { role: 'owner' }; await save();
      return json(200, { token: t });
    }
    if (p === '/api/owner/login' && request.method === 'POST') {
      if (!db.owner) return json(400, { error: 'আগে মাস্টার পাসওয়ার্ড বসান।' });
      if (!(await checkPw(b.password || '', db.owner.pw))) return json(401, { error: 'মাস্টার পাসওয়ার্ড ভুল।' });
      const t = token(); db.sessions[t] = { role: 'owner' }; await save();
      return json(200, { token: t });
    }

    // --- admin ---
    if (p.startsWith('/api/admin/')) {
      if (!isOwner) return json(403, { error: 'শুধু মালিকের জন্য।' });
      if (p === '/api/admin/data') return json(200, {
        counts: { members: db.members.length, messages: db.messages.length, groups: db.groups.length, statuses: db.statuses.length, calls: db.calls.length },
        members: db.members.map(publicMember),
        groups: db.groups.map(g => ({ id: g.id, name: g.name, memberCount: g.memberIds.length, createdAt: g.createdAt })),
        messages: db.messages.slice(-100).reverse().map(m => ({ ...m, fromName: nameOf(m.from), toName: m.groupId ? ((db.groups.find(g => g.id === m.groupId) || {}).name || 'গ্রুপ') : nameOf(m.to) })),
        statuses: db.statuses.slice().reverse().map(s => ({ ...s, authorName: nameOf(s.authorId) }))
      });
      if (p === '/api/admin/delete-member') {
        db.members = db.members.filter(x => x.id !== b.id);
        Object.keys(db.sessions).forEach(t => { if (db.sessions[t].id === b.id) delete db.sessions[t]; });
        await save(); return json(200, { ok: true });
      }
      if (p === '/api/admin/block-member') {
        const m = db.members.find(x => x.id === b.id);
        if (m) { m.blocked = !m.blocked; if (m.blocked) Object.keys(db.sessions).forEach(t => { if (db.sessions[t].id === m.id) delete db.sessions[t]; }); }
        await save(); return json(200, { ok: true });
      }
      if (p === '/api/admin/delete-message') { db.messages = db.messages.filter(x => x.id !== b.id); await save(); return json(200, { ok: true }); }
      if (p === '/api/admin/delete-status') { db.statuses = db.statuses.filter(x => x.id !== b.id); await save(); return json(200, { ok: true }); }
      if (p === '/api/admin/delete-group') { db.groups = db.groups.filter(x => x.id !== b.id); db.messages = db.messages.filter(x => x.groupId !== b.id); await save(); return json(200, { ok: true }); }
      if (p === '/api/admin/change-password') {
        if (!(await checkPw(b.current || '', db.owner.pw))) return json(401, { error: 'বর্তমান পাসওয়ার্ড ভুল।' });
        if (!b.next || b.next.length < 8) return json(400, { error: 'নতুন পাসওয়ার্ড কমপক্ষে ৮ অক্ষরের হতে হবে।' });
        db.owner.pw = await newPw(b.next); await save(); return json(200, { ok: true });
      }
      return json(404, { error: 'পাওয়া যায়নি।' });
    }

    // everything below needs a logged-in member
    if (!member) return json(401, { error: 'লগইন করুন।' });
    if (member.blocked) return json(403, { error: 'আপনার অ্যাকাউন্ট বন্ধ করা হয়েছে।' });

    if (p === '/api/members') {
      return json(200, { members: db.members.filter(m => m.id !== member.id && !m.blocked).map(publicMember) });
    }

    // chat list: other members + my groups, with last message and unread count
    if (p === '/api/chats') {
      const chats = db.members.filter(m => m.id !== member.id && !m.blocked).map(m => {
        const msgs = db.messages.filter(x => !x.groupId && ((x.from === member.id && x.to === m.id) || (x.from === m.id && x.to === member.id)));
        const last = msgs[msgs.length - 1] || null;
        return { type: 'member', id: m.id, name: m.name, lastText: last ? last.text : '', lastAt: last ? last.createdAt : 0, unread: msgs.filter(x => x.to === member.id && !x.read).length };
      });
      const groups = db.groups.filter(g => g.memberIds.includes(member.id)).map(g => {
        const msgs = db.messages.filter(x => x.groupId === g.id);
        const last = msgs[msgs.length - 1] || null;
        return { type: 'group', id: g.id, name: g.name, memberCount: g.memberIds.length, lastText: last ? last.text : '', lastAt: last ? last.createdAt : g.createdAt, unread: msgs.filter(x => x.from !== member.id && !(x.readBy || []).includes(member.id)).length };
      });
      return json(200, { chats: chats.concat(groups).sort((a, b2) => b2.lastAt - a.lastAt) });
    }

    if (p === '/api/messages' && request.method === 'GET') {
      const other = url.searchParams.get('with');
      const groupId = url.searchParams.get('group');
      let msgs;
      if (groupId) {
        const g = db.groups.find(x => x.id === groupId);
        if (!g || !g.memberIds.includes(member.id)) return json(403, { error: 'আপনি এই গ্রুপে নেই।' });
        msgs = db.messages.filter(x => x.groupId === groupId);
        let changed = false;
        msgs.forEach(x => { x.readBy = x.readBy || []; if (x.from !== member.id && !x.readBy.includes(member.id)) { x.readBy.push(member.id); changed = true; } });
        if (changed) await save();
      } else {
        msgs = db.messages.filter(x => !x.groupId && ((x.from === member.id && x.to === other) || (x.from === other && x.to === member.id)));
        let changed = false;
        msgs.forEach(x => { if (x.to === member.id && !x.read) { x.read = true; changed = true; } });
        if (changed) await save();
      }
      return json(200, { messages: msgs.map(x => ({ ...x, fromName: nameOf(x.from) })) });
    }
    if (p === '/api/messages' && request.method === 'POST') {
      if (!b.text || !String(b.text).trim()) return json(400, { error: 'বার্তা লিখুন।' });
      let msg;
      if (b.groupId) {
        const g = db.groups.find(x => x.id === b.groupId);
        if (!g || !g.memberIds.includes(member.id)) return json(403, { error: 'আপনি এই গ্রুপে নেই।' });
        msg = { id: id(), from: member.id, to: null, groupId: b.groupId, text: String(b.text).slice(0, 2000), readBy: [member.id], createdAt: Date.now() };
      } else {
        const other = db.members.find(x => x.id === b.to);
        if (!other) return json(404, { error: 'মেম্বার পাওয়া যায়নি।' });
        msg = { id: id(), from: member.id, to: b.to, groupId: null, text: String(b.text).slice(0, 2000), read: false, createdAt: Date.now() };
      }
      db.messages.push(msg); await save();
      return json(200, { message: { ...msg, fromName: member.name } });
    }

    // groups
    if (p === '/api/groups' && request.method === 'POST') {
      if (!b.name || !String(b.name).trim()) return json(400, { error: 'গ্রুপের নাম দিন।' });
      const memberIds = [...new Set([member.id, ...(Array.isArray(b.memberIds) ? b.memberIds : [])])].filter(mid => db.members.some(m => m.id === mid));
      const g = { id: id(), name: String(b.name).slice(0, 60), creatorId: member.id, memberIds, createdAt: Date.now() };
      db.groups.push(g); await save();
      return json(200, { group: { id: g.id, name: g.name, memberCount: g.memberIds.length } });
    }

    // status (24h)
    if (p === '/api/statuses' && request.method === 'GET') {
      const cutoff = Date.now() - 24 * 3600 * 1000;
      const list = db.statuses.filter(s => s.createdAt > cutoff).slice().reverse()
        .map(s => ({ ...s, authorName: nameOf(s.authorId), mine: s.authorId === member.id }));
      return json(200, { statuses: list });
    }
    if (p === '/api/statuses' && request.method === 'POST') {
      if (!b.text || !String(b.text).trim()) return json(400, { error: 'স্ট্যাটাস লিখুন।' });
      const s = { id: id(), authorId: member.id, text: String(b.text).slice(0, 500), createdAt: Date.now() };
      db.statuses.push(s); await save();
      return json(200, { status: { ...s, authorName: member.name, mine: true } });
    }

    // --- calls: WebRTC signaling via polling ---
    // call record: {id, from, to, kind:'audio'|'video', status:'ringing'|'active'|'ended'|'declined', offer, answer, candidates:[{from, candidate}], createdAt, updatedAt}
    if (p === '/api/call/start' && request.method === 'POST') {
      const other = db.members.find(x => x.id === b.to);
      if (!other) return json(404, { error: 'মেম্বার পাওয়া যায়নি।' });
      const call = { id: id(), from: member.id, to: b.to, kind: b.kind === 'video' ? 'video' : 'audio', status: 'ringing', offer: b.offer || null, answer: null, candidates: [], createdAt: Date.now(), updatedAt: Date.now() };
      db.calls.push(call); await save();
      return json(200, { callId: call.id });
    }
    if (p === '/api/call/poll') {
      const now = Date.now();
      // expire stale ringing calls
      let changed = false;
      db.calls.forEach(c => { if (c.status === 'ringing' && now - c.createdAt > 60000) { c.status = 'ended'; c.updatedAt = now; changed = true; } });
      if (changed) await save();
      const mine = db.calls.filter(c => (c.from === member.id || c.to === member.id) && (c.status === 'ringing' || c.status === 'active'))
        .map(c => ({ ...c, fromName: nameOf(c.from), toName: nameOf(c.to), incoming: c.to === member.id }));
      const history = db.calls.filter(c => c.from === member.id || c.to === member.id).slice(-30).reverse()
        .map(c => ({ id: c.id, kind: c.kind, status: c.status, createdAt: c.createdAt, otherName: nameOf(c.from === member.id ? c.to : c.from), outgoing: c.from === member.id }));
      return json(200, { active: mine, history });
    }
    if (p.startsWith('/api/call/') && request.method === 'POST') {
      const call = db.calls.find(c => c.id === b.callId);
      if (!call || (call.from !== member.id && call.to !== member.id)) return json(404, { error: 'কল পাওয়া যায়নি।' });
      if (p === '/api/call/answer') { call.answer = b.answer || null; call.status = 'active'; }
      else if (p === '/api/call/candidate') { if (b.candidate) call.candidates.push({ from: member.id, candidate: b.candidate }); }
      else if (p === '/api/call/decline') { call.status = 'declined'; }
      else if (p === '/api/call/end') { call.status = 'ended'; }
      else return json(404, { error: 'পাওয়া যায়নি।' });
      call.updatedAt = Date.now(); await save();
      return json(200, { ok: true, status: call.status });
    }

    return json(404, { error: 'পাওয়া যায়নি।' });
  } catch (e) { return json(500, { error: 'সার্ভারে সমস্যা হয়েছে।' }); }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) return handleApi(request, env, url);
    if (env && env.ASSETS) return env.ASSETS.fetch(request);
    return new Response('আলাপ', { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
  }
};
// exported for local tests only
export const _test = { checkSetupCode, handleApi };
