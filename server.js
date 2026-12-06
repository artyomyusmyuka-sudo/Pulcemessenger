// Pulse server: HTTP API + WebSocket + static web client.
// Requires Node >= 22.5 (built-in node:sqlite). Only dependency: ws.
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'pulse.db');
// "Flat" layout (server.js + index.html side by side) is used for one-step hosting; then ONLY index.html is public.
const FLAT = !fs.existsSync(path.join(__dirname, '..', 'web', 'index.html')) && fs.existsSync(path.join(__dirname, 'index.html'));
const WEB_DIR = path.resolve(process.env.WEB_DIR || (FLAT ? __dirname : path.join(__dirname, '..', 'web')));

const db = new DatabaseSync(DB_FILE);
db.exec(`
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE,
  display TEXT NOT NULL, email TEXT UNIQUE COLLATE NOCASE, phone TEXT UNIQUE,
  salt TEXT NOT NULL, hash TEXT NOT NULL, bio TEXT DEFAULT '', created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, device TEXT, ip TEXT,
  created INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY, chat TEXT NOT NULL, sender INTEGER NOT NULL, recipient INTEGER NOT NULL,
  text TEXT NOT NULL, created INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'sent');
CREATE TABLE IF NOT EXISTS codes(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, kind TEXT NOT NULL, code_hash TEXT NOT NULL,
  expires INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_msg_chat ON messages(chat, id);
CREATE INDEX IF NOT EXISTS idx_msg_rcpt ON messages(recipient, status);
`);
try { db.exec('ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0'); } catch {}
for (const sql of [
  'ALTER TABLE users ADD COLUMN is_bot INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE users ADD COLUMN bot_token TEXT',
  'ALTER TABLE users ADD COLUMN bot_owner INTEGER',
  'ALTER TABLE users ADD COLUMN webapp_url TEXT',
  'ALTER TABLE users ADD COLUMN builtin INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE users ADD COLUMN verified INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE users ADD COLUMN banned INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE messages ADD COLUMN group_id INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE messages ADD COLUMN file_id TEXT',
  'ALTER TABLE messages ADD COLUMN file_name TEXT',
  'ALTER TABLE messages ADD COLUMN file_mime TEXT',
  'ALTER TABLE messages ADD COLUMN file_size INTEGER',
]) { try { db.exec(sql); } catch {} }
db.exec(`
CREATE TABLE IF NOT EXISTS groups(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, owner INTEGER NOT NULL, invite TEXT UNIQUE, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS group_members(
  group_id INTEGER NOT NULL, user_id INTEGER NOT NULL, role INTEGER NOT NULL DEFAULT 1,
  last_read INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(group_id,user_id));
CREATE INDEX IF NOT EXISTS idx_gm_user ON group_members(user_id);
CREATE TABLE IF NOT EXISTS bot_updates(
  id INTEGER PRIMARY KEY, bot_id INTEGER NOT NULL, payload TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_bu_bot ON bot_updates(bot_id, id);
CREATE TABLE IF NOT EXISTS files(
  id TEXT PRIMARY KEY, owner INTEGER NOT NULL, name TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_msg_group ON messages(group_id, id);
`);
const PUB = 'id,username,display,bio,created,is_bot,webapp_url,builtin,verified';
const q = {
  selfUser: db.prepare('SELECT id,username,display,bio,created,email,email_verified,is_bot,webapp_url,verified,is_admin FROM users WHERE id=?'),
  userByEmail: db.prepare('SELECT * FROM users WHERE email=?'),
  setVerified: db.prepare('UPDATE users SET email_verified=1 WHERE id=?'),
  delCodes: db.prepare('DELETE FROM codes WHERE user_id=? AND kind=?'),
  insCode: db.prepare('INSERT INTO codes(user_id,kind,code_hash,expires) VALUES(?,?,?,?)'),
  getCode: db.prepare('SELECT * FROM codes WHERE user_id=? AND kind=?'),
  bumpCode: db.prepare('UPDATE codes SET attempts=attempts+1 WHERE id=?'),
  delCode: db.prepare('DELETE FROM codes WHERE id=?'),
  delAllSess: db.prepare('DELETE FROM sessions WHERE user_id=?'),
  userById: db.prepare(`SELECT ${PUB} FROM users WHERE id=?`),
  userByUsername: db.prepare(`SELECT ${PUB} FROM users WHERE username=?`),
  userFull: db.prepare('SELECT * FROM users WHERE id=?'),
  userByLogin: db.prepare('SELECT * FROM users WHERE username=? OR email=? OR phone=?'),
  userByName: db.prepare('SELECT id FROM users WHERE username=?'),
  insUser: db.prepare('INSERT INTO users(username,display,email,phone,salt,hash,created) VALUES(?,?,?,?,?,?,?)'),
  setPw: db.prepare('UPDATE users SET salt=?, hash=? WHERE id=?'),
  setProfile: db.prepare('UPDATE users SET display=?, bio=? WHERE id=?'),
  insSess: db.prepare('INSERT INTO sessions(token,user_id,device,ip,created,last_seen) VALUES(?,?,?,?,?,?)'),
  sess: db.prepare('SELECT * FROM sessions WHERE token=?'),
  touch: db.prepare('UPDATE sessions SET last_seen=? WHERE token=?'),
  delSess: db.prepare('DELETE FROM sessions WHERE token=?'),
  delOthers: db.prepare('DELETE FROM sessions WHERE user_id=? AND token<>?'),
  listSess: db.prepare('SELECT token,device,ip,created,last_seen FROM sessions WHERE user_id=? ORDER BY last_seen DESC'),
  search: db.prepare('SELECT id,username,display,is_bot,webapp_url,verified FROM users WHERE (username LIKE ? OR display LIKE ?) AND id<>? LIMIT 20'),
  insMsg: db.prepare('INSERT INTO messages(chat,sender,recipient,text,created,group_id,file_id,file_name,file_mime,file_size) VALUES(?,?,?,?,?,?,?,?,?,?)'),
  msgById: db.prepare('SELECT * FROM messages WHERE id=?'),
  history: db.prepare('SELECT * FROM messages WHERE chat=? AND (? IS NULL OR id<?) ORDER BY id DESC LIMIT 50'),
  setStatus: db.prepare('UPDATE messages SET status=? WHERE id=?'),
  undelivered: db.prepare("SELECT * FROM messages WHERE recipient=? AND status='sent'"),
  markRead: db.prepare("UPDATE messages SET status='read' WHERE chat=? AND recipient=? AND status<>'read'"),
  unreadIds: db.prepare("SELECT id FROM messages WHERE chat=? AND recipient=? AND status<>'read'"),
  chats: db.prepare(`
    SELECT m.* FROM messages m
    JOIN (SELECT chat, MAX(id) mid FROM messages WHERE group_id=0 AND (sender=? OR recipient=?) GROUP BY chat) t ON t.mid=m.id
    ORDER BY m.id DESC`),
  unreadCount: db.prepare("SELECT COUNT(*) c FROM messages WHERE chat=? AND recipient=? AND status<>'read'"),
};
Object.assign(q, {
  insGroup: db.prepare('INSERT INTO groups(name,owner,created) VALUES(?,?,?)'),
  group: db.prepare('SELECT * FROM groups WHERE id=?'),
  groupByInvite: db.prepare('SELECT * FROM groups WHERE invite=?'),
  setGroupName: db.prepare('UPDATE groups SET name=? WHERE id=?'),
  setInvite: db.prepare('UPDATE groups SET invite=? WHERE id=?'),
  delGroup: db.prepare('DELETE FROM groups WHERE id=?'),
  delGroupMembers: db.prepare('DELETE FROM group_members WHERE group_id=?'),
  delGroupMsgs: db.prepare('DELETE FROM messages WHERE group_id=?'),
  addMember: db.prepare('INSERT OR IGNORE INTO group_members(group_id,user_id,role) VALUES(?,?,?)'),
  member: db.prepare('SELECT * FROM group_members WHERE group_id=? AND user_id=?'),
  members: db.prepare('SELECT u.id,u.username,u.display,u.is_bot,u.verified,gm.role FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=? ORDER BY gm.role DESC, u.display'),
  memberIds: db.prepare('SELECT user_id FROM group_members WHERE group_id=?'),
  memberCount: db.prepare('SELECT COUNT(*) c FROM group_members WHERE group_id=?'),
  rmMember: db.prepare('DELETE FROM group_members WHERE group_id=? AND user_id=?'),
  setRole: db.prepare('UPDATE group_members SET role=? WHERE group_id=? AND user_id=?'),
  myGroups: db.prepare('SELECT g.*, gm.last_read, gm.role FROM groups g JOIN group_members gm ON gm.group_id=g.id WHERE gm.user_id=?'),
  groupHistory: db.prepare('SELECT * FROM messages WHERE group_id=? AND (? IS NULL OR id<?) ORDER BY id DESC LIMIT 50'),
  groupLast: db.prepare('SELECT * FROM messages WHERE group_id=? ORDER BY id DESC LIMIT 1'),
  groupUnread: db.prepare('SELECT COUNT(*) c FROM messages WHERE group_id=? AND id>? AND sender<>?'),
  groupMaxId: db.prepare('SELECT COALESCE(MAX(id),0) m FROM messages WHERE group_id=?'),
  setLastRead: db.prepare('UPDATE group_members SET last_read=? WHERE group_id=? AND user_id=?'),
  userBots: db.prepare('SELECT id,username,display,bot_token,webapp_url FROM users WHERE is_bot=1 AND bot_owner=?'),
  botById: db.prepare('SELECT id,username,display,builtin,bot_token FROM users WHERE is_bot=1 AND id=?'),
  botOwned: db.prepare('SELECT * FROM users WHERE is_bot=1 AND id=? AND bot_owner=?'),
  insBotUser: db.prepare("INSERT INTO users(username,display,salt,hash,created,is_bot,bot_token,bot_owner,webapp_url) VALUES(?,?,'-','-',?,1,?,?,?)"),
  updBot: db.prepare('UPDATE users SET display=?, webapp_url=? WHERE id=?'),
  delUser: db.prepare('DELETE FROM users WHERE id=?'),
  insUpdate: db.prepare('INSERT INTO bot_updates(bot_id,payload) VALUES(?,?)'),
  getUpdates: db.prepare('SELECT id,payload FROM bot_updates WHERE bot_id=? AND id>=? ORDER BY id LIMIT 100'),
  ackUpdates: db.prepare('DELETE FROM bot_updates WHERE bot_id=? AND id<?'),
  delBotUpdates: db.prepare('DELETE FROM bot_updates WHERE bot_id=?'),
  botSpoke: db.prepare('SELECT 1 FROM messages WHERE sender=? AND recipient=? AND group_id=0 LIMIT 1'),
  insFile: db.prepare('INSERT INTO files(id,owner,name,mime,size,created) VALUES(?,?,?,?,?,?)'),
  file: db.prepare('SELECT * FROM files WHERE id=?'),
  fileMsgs: db.prepare('SELECT group_id,sender,recipient FROM messages WHERE file_id=?'),
});
const chatId = (a, b) => (a < b ? `${a}:${b}` : `${b}:${a}`);

// ---------- helpers ----------
function hashPw(pw, salt = crypto.randomBytes(16).toString('hex')) {
  return { salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') };
}
function checkPw(pw, salt, hash) {
  const a = Buffer.from(crypto.scryptSync(pw, salt, 64).toString('hex'));
  const b = Buffer.from(hash);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const buckets = new Map();
function limited(key, max, windowMs) {
  const now = Date.now();
  const b = (buckets.get(key) || []).filter((t) => now - t < windowMs);
  b.push(now);
  buckets.set(key, b);
  return b.length > max;
}
setInterval(() => { const n = Date.now(); for (const [k, v] of buckets) if (!v.some((t) => n - t < 3600e3)) buckets.delete(k); }, 600e3).unref();

// ---------- email codes ----------
// Mail goes out through Resend's HTTP API (no extra dependency). Set RESEND_API_KEY and MAIL_FROM.
// Without a key the code is only printed to the server log (development mode).
const RESEND_API_KEY = process.env.RESEND_API_KEY || '';
const MAIL_FROM = process.env.MAIL_FROM || 'Pulse <onboarding@resend.dev>';
const sha = (x) => crypto.createHash('sha256').update(x).digest('hex');
async function sendMail(to, subject, text) {
  if (!RESEND_API_KEY) { console.log(`[mail:dev] to=${to} subject="${subject}" :: ${text}`); return true; }
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + RESEND_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: MAIL_FROM, to: [to], subject, text }),
    });
    if (!r.ok) console.error('[mail] provider error', r.status, (await r.text()).slice(0, 200));
    return r.ok;
  } catch (e) { console.error('[mail] failed', e.message); return false; }
}
async function issueCode(user, kind) {
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  q.delCodes.run(user.id, kind);
  q.insCode.run(user.id, kind, sha(code + ':' + user.id), Date.now() + 10 * 60e3);
  const what = kind === 'verify' ? 'Код подтверждения email' : 'Код для сброса пароля';
  return sendMail(user.email, `Pulse: ${what}`, `${what}: ${code}\n\nКод действует 10 минут. Если вы не запрашивали его, просто проигнорируйте это письмо.`);
}
function checkCode(userId, kind, code) {
  const row = q.getCode.get(userId, kind);
  if (!row || row.expires < Date.now() || row.attempts >= 5) return false;
  q.bumpCode.run(row.id);
  const a = Buffer.from(sha(String(code).trim() + ':' + userId)), b = Buffer.from(row.code_hash);
  if (!crypto.timingSafeEqual(a, b)) return false;
  q.delCode.run(row.id);
  return true;
}

const USERNAME_RE = /^[a-zA-Z][a-zA-Z0-9_]{2,19}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PHONE_RE = /^\+?[0-9]{7,15}$/;

function json(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks)) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}
function authOf(req, urlObj) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : urlObj.searchParams.get('token');
  if (!token) return null;
  const s = q.sess.get(token);
  if (!s) return null;
  const bn = q.isBanned.get(s.user_id);
  if (!bn || bn.banned) return null;
  q.touch.run(Date.now(), token);
  return { token, userId: s.user_id };
}
function newSession(userId, req) {
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  q.insSess.run(token, userId, String(req.headers['user-agent'] || '').slice(0, 120), req.socket.remoteAddress || '', now, now);
  return token;
}
const nameOf = (id) => q.userById.get(id)?.display || '?';
const pubMsg = (m) => ({
  id: m.id, chat: m.chat, from: m.sender, to: m.recipient, group: m.group_id || 0, text: m.text, ts: m.created, status: m.status,
  fromName: nameOf(m.sender),
  file: m.file_id ? { id: m.file_id, name: m.file_name, mime: m.file_mime, size: m.file_size } : null,
});

// ---------- realtime ----------
const online = new Map(); // userId -> Set<ws>
function pushTo(userId, payload) {
  const set = online.get(userId);
  if (!set || !set.size) return false;
  const s = JSON.stringify(payload);
  for (const w of set) if (w.readyState === 1) w.send(s);
  return true;
}


// ---------- message delivery (humans, groups, bots) ----------
const GAME_URL = process.env.GAME_URL || 'https://jocular-taffy-f5e1ce.netlify.app';
const CHESS_BOT = 'm0r1chess_bot';
const waiters = new Map(); // botId -> Set<{res, off, timer}>
function botUpdatePayload(m) {
  const u = q.userById.get(m.sender);
  return { message: { message_id: m.id, from: { id: u.id, username: u.username, display: u.display }, chat_id: m.group_id ? -m.group_id : m.sender, text: m.text, date: m.created, file: m.file_id ? { name: m.file_name, mime: m.file_mime, size: m.file_size } : null } };
}
function enqueueUpdate(botId, payload) {
  q.insUpdate.run(botId, JSON.stringify(payload));
  const set = waiters.get(botId);
  if (!set) return;
  for (const w of [...set]) {
    const rows = q.getUpdates.all(botId, w.off);
    if (!rows.length) continue;
    clearTimeout(w.timer); set.delete(w);
    if (!w.res.writableEnded && !w.res.destroyed) json(w.res, 200, { ok: true, result: rows.map((r) => ({ update_id: r.id, ...JSON.parse(r.payload) })) });
  }
}
// The single place where a message is stored and fanned out.
function sendMessage({ from, to, group, text, file }) {
  const now = Date.now();
  const cid = group ? 'g' + group : chatId(from, to);
  const id = Number(q.insMsg.run(cid, from, group ? 0 : to, text, now, group || 0, file?.id || null, file?.name || null, file?.mime || null, file?.size || null).lastInsertRowid);
  let m = q.msgById.get(id);
  if (group) {
    for (const { user_id } of q.memberIds.all(group)) {
      if (user_id === from) continue;
      const u = q.userById.get(user_id);
      if (u && u.is_bot) { if (!u.builtin) enqueueUpdate(user_id, botUpdatePayload(m)); }
      else pushTo(user_id, { type: 'message', message: pubMsg(m) });
    }
  } else {
    const target = q.userById.get(to);
    if (target.is_bot) {
      q.setStatus.run('read', id); m = q.msgById.get(id);
      if (target.builtin) setImmediate(() => builtinReply(target, from, m));
      else enqueueUpdate(to, botUpdatePayload(m));
    } else if (pushTo(to, { type: 'message', message: pubMsg({ ...m, status: 'delivered' }) })) {
      q.setStatus.run('delivered', id); m = q.msgById.get(id);
    }
  }
  return m;
}
const WELCOME = '♟ Это официальное приложение m0r1 chess — шахматы прямо в Pulse: 16 соперников, тренер, задачи, дебюты и школа.\n\nНажмите «▶ Играть» вверху или кнопку под сообщениями.\nНовости игры — Telegram-канал m0r1game.\nКоманды: /play, /help';
function builtinReply(bot, userId, m) {
  const t = (m.text || '').trim().toLowerCase();
  let text;
  if (t.startsWith('/start')) text = WELCOME;
  else if (t.startsWith('/play')) text = '▶ Нажмите «Играть» над полем ввода — игра откроется на весь экран.';
  else if (t.startsWith('/help')) text = 'Я открываю игру m0r1 chess. Команды: /start, /play, /help. Идеи и баги — в Telegram: m0r1game.';
  else text = 'Я умею запускать шахматы. Нажмите «▶ Играть» или отправьте /help.';
  sendMessage({ from: bot.id, to: userId, text });
}
const OFFICIAL_BIO = '✓ Официальное приложение m0r1 chess. Шахматы: 16 соперников, тренер, задачи, дебюты. Новости — Telegram: m0r1game';
function seedBots() {
  const ex = q.userByUsername.get(CHESS_BOT);
  if (!ex) db.prepare("INSERT INTO users(username,display,bio,salt,hash,created,is_bot,builtin,webapp_url) VALUES(?,?,?,'-','-',?,1,1,?)")
    .run(CHESS_BOT, 'm0r1 chess', OFFICIAL_BIO, Date.now(), GAME_URL);
  db.prepare("UPDATE users SET webapp_url=?, display='m0r1 chess', bio=?, builtin=1, is_bot=1, verified=1 WHERE username=?").run(GAME_URL, OFFICIAL_BIO, CHESS_BOT);
}
seedBots();
const ROLE = { member: 1, admin: 2, owner: 3 };
const ROLE_NAME = { 1: 'member', 2: 'admin', 3: 'owner' };
function notifyGroup(gid, extra = []) {
  for (const { user_id } of q.memberIds.all(gid)) pushTo(user_id, { type: 'chats_changed' });
  for (const id of extra) pushTo(id, { type: 'chats_changed' });
}
function groupInfo(gid, myRole) {
  const g = q.group.get(gid);
  return { id: g.id, name: g.name, owner: g.owner, created: g.created, my_role: ROLE_NAME[myRole], invite: myRole >= 2 ? g.invite : null,
    members: q.members.all(gid).map((x) => ({ id: x.id, username: x.username, display: x.display, is_bot: x.is_bot, verified: x.verified, role: ROLE_NAME[x.role] })) };
}
const UPLOAD_DIR = process.env.UPLOAD_DIR || path.join(path.dirname(DB_FILE), 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
const MAX_FILE = 20 * 1024 * 1024;
const BLOCKED_EXT = /\.(exe|bat|cmd|scr|msi|com|vbs|ps1|jar|apk)$/i;
const INLINE_MIME = /^(image\/(png|jpeg|gif|webp)|audio\/(mpeg|ogg|wav|mp4|webm|aac)|video\/(mp4|webm))$/;
function sniffMime(head, declared) {
  if (head.length >= 8 && head.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47]))) return 'image/png';
  if (head.length >= 3 && head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) return 'image/jpeg';
  if (head.length >= 4 && head.subarray(0, 4).toString() === 'GIF8') return 'image/gif';
  if (head.length >= 12 && head.subarray(0, 4).toString() === 'RIFF' && head.subarray(8, 12).toString() === 'WEBP') return 'image/webp';
  if (/^(audio\/(mpeg|ogg|wav|mp4|webm|aac)|video\/(mp4|webm))$/.test(declared)) return declared; // media: served only as sandboxed inline
  return 'application/octet-stream';
}

// ---------- voice/video calls: signalling only (media goes peer-to-peer via WebRTC) ----------
// For calls over mobile networks/NAT a TURN server is required: set ICE_SERVERS to a JSON array, e.g.
// [{"urls":"stun:stun.l.google.com:19302"},{"urls":"turn:turn.example.com:3478","username":"u","credential":"p"}]
const ICE = (() => { try { const v = JSON.parse(process.env.ICE_SERVERS || ''); if (Array.isArray(v) && v.length) return v; } catch {} return [{ urls: 'stun:stun.l.google.com:19302' }]; })();
const calls = new Map(); // callId -> {caller, callee, answered, started}
const busy = new Map();  // userId -> callId
function endCall(callId, by, reason) {
  const c = calls.get(callId); if (!c) return;
  calls.delete(callId); busy.delete(c.caller); busy.delete(c.callee);
  for (const id of [c.caller, c.callee]) if (id !== by) pushTo(id, { type: 'call_end', callId, reason });
  let text;
  if (c.answered) { const sec = Math.round((Date.now() - c.started) / 1000); text = `📞 Звонок · ${String(Math.floor(sec / 60)).padStart(2, '0')}:${String(sec % 60).padStart(2, '0')}`; }
  else text = reason === 'reject' ? '📞 Звонок отклонён' : '📞 Пропущенный звонок';
  const m = sendMessage({ from: c.caller, to: c.callee, text });
  pushTo(c.caller, { type: 'message', message: pubMsg(m) });
}

// ---------- admin ----------
// Anyone who enters the admin password becomes an administrator. The password lives ONLY on the server
// (never in the app). Default is 123qwe; set ADMIN_PASSWORD to change it.
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '123qwe';
if (!process.env.ADMIN_PASSWORD) console.warn('[admin] ADMIN_PASSWORD is not set: using the default "123qwe". Anyone who knows it can become an admin. Set ADMIN_PASSWORD before going public.');
Object.assign(q, {
  isBanned: db.prepare('SELECT banned FROM users WHERE id=?'),
  setAdmin: db.prepare('UPDATE users SET is_admin=? WHERE id=?'),
  setVerifiedFlag: db.prepare('UPDATE users SET verified=? WHERE id=?'),
  setBanned: db.prepare('UPDATE users SET banned=? WHERE id=?'),
  adminUsers: db.prepare('SELECT id,username,display,created,is_admin,verified,banned,is_bot,builtin FROM users WHERE username LIKE ? OR display LIKE ? ORDER BY id DESC LIMIT 50'),
  humanIds: db.prepare('SELECT id FROM users WHERE is_bot=0 AND banned=0'),
  cnt: (sql) => db.prepare(sql),
});
const adminCount = {
  users: db.prepare('SELECT COUNT(*) c FROM users WHERE is_bot=0'), bots: db.prepare('SELECT COUNT(*) c FROM users WHERE is_bot=1 AND builtin=0'),
  groups: db.prepare('SELECT COUNT(*) c FROM groups'), msgs: db.prepare('SELECT COUNT(*) c FROM messages'),
  files: db.prepare('SELECT COUNT(*) c, COALESCE(SUM(size),0) s FROM files'), admins: db.prepare('SELECT COUNT(*) c FROM users WHERE is_admin=1'),
  banned: db.prepare('SELECT COUNT(*) c FROM users WHERE banned=1'),
};

// ---------- HTTP ----------
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.png': 'image/png', '.json': 'application/json', '.ico': 'image/x-icon' };
const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; frame-src https:; media-src 'self' blob:; img-src 'self' data: blob:",
};
function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? '/index.html' : decodeURIComponent(pathname);
  if (FLAT && rel !== '/index.html') { res.writeHead(404); return res.end('Not found'); }
  const file = path.normalize(path.join(WEB_DIR, rel));
  if (!file.startsWith(WEB_DIR + path.sep)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', ...SEC_HEADERS });
    res.end(data);
  });
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  const p = u.pathname;
  // CORS: the Android app loads the UI from its own origin and talks to this server.
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,DELETE,OPTIONS');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  const bm = p.match(/^\/bot([^/]+)\/(\w+)$/);
  if (bm) {
    const [tid, tsec = ''] = decodeURIComponent(bm[1]).split(':');
    let bot = q.botById.get(Number(tid) || 0);
    if (bot && (!bot.bot_token || bot.bot_token.length !== tsec.length || !crypto.timingSafeEqual(Buffer.from(bot.bot_token), Buffer.from(tsec)))) bot = null;
    if (!bot || bot.builtin) return json(res, 401, { ok: false, error: 'Неверный токен' });
    if (limited('bot:' + bot.id, 240, 60e3)) return json(res, 429, { ok: false, error: 'Слишком много запросов' });
    try {
      const method = bm[2];
      if (method === 'getMe') return json(res, 200, { ok: true, result: { id: bot.id, username: bot.username, display: bot.display } });
      if (method === 'getUpdates') {
        const off = Number(u.searchParams.get('offset') || 0), timeout = Math.min(25, Number(u.searchParams.get('timeout') || 0));
        if (off) q.ackUpdates.run(bot.id, off);
        const rows = q.getUpdates.all(bot.id, off);
        const out = () => ({ ok: true, result: q.getUpdates.all(bot.id, off).map((r) => ({ update_id: r.id, ...JSON.parse(r.payload) })) });
        if (rows.length || !timeout) return json(res, 200, out());
        const set = waiters.get(bot.id) || new Set(); waiters.set(bot.id, set);
        const w = { res, off, timer: setTimeout(() => { set.delete(w); if (!res.writableEnded) json(res, 200, { ok: true, result: [] }); }, timeout * 1000) };
        set.add(w); req.on('close', () => { clearTimeout(w.timer); set.delete(w); });
        return;
      }
      if (method === 'sendMessage') {
        const b = req.method === 'POST' ? await readBody(req) : Object.fromEntries(u.searchParams);
        const text = String(b.text || '').trim().slice(0, 4000), cid = Number(b.chat_id);
        if (!text || !cid) return json(res, 400, { ok: false, error: 'Нужны chat_id и text' });
        let m;
        if (cid < 0) {
          if (!q.member.get(-cid, bot.id)) return json(res, 403, { ok: false, error: 'Бот не состоит в этой группе' });
          m = sendMessage({ from: bot.id, group: -cid, text });
        } else {
          const target = q.userById.get(cid);
          if (!target || target.is_bot) return json(res, 400, { ok: false, error: 'Нет такого пользователя' });
          if (!q.botSpoke.get(cid, bot.id)) return json(res, 403, { ok: false, error: 'Пользователь ещё не писал боту' });
          m = sendMessage({ from: bot.id, to: cid, text });
        }
        return json(res, 200, { ok: true, result: { message_id: m.id } });
      }
      return json(res, 404, { ok: false, error: 'Неизвестный метод' });
    } catch { return json(res, 400, { ok: false, error: 'Некорректный запрос' }); }
  }
  if (!p.startsWith('/api/')) return serveStatic(req, res, p);

  const ip = req.socket.remoteAddress || '?';
  if (limited('ip:' + ip, 300, 60e3)) return json(res, 429, { error: 'Слишком много запросов' });

  try {
    if (p === '/api/username-available' && req.method === 'GET') {
      const name = u.searchParams.get('u') || '';
      if (!USERNAME_RE.test(name)) return json(res, 200, { available: false, reason: 'Формат: 3–20 символов, латиница/цифры/_, начинается с буквы' });
      if (/bot$/i.test(name)) return json(res, 200, { available: false, reason: 'Имена, оканчивающиеся на «bot», зарезервированы для ботов' });
      return json(res, 200, { available: !q.userByName.get(name) });
    }
    if (p === '/api/register' && req.method === 'POST') {
      if (limited('reg:' + ip, 10, 3600e3)) return json(res, 429, { error: 'Слишком много регистраций' });
      const b = await readBody(req);
      const username = String(b.username || '');
      const display = String(b.display || '').trim().slice(0, 50) || username;
      const email = b.email ? String(b.email).trim() : null;
      const phone = b.phone ? String(b.phone).replace(/[\s()-]/g, '') : null;
      const password = String(b.password || '');
      if (!USERNAME_RE.test(username)) return json(res, 400, { error: 'Неверный username' });
      if (/bot$/i.test(username)) return json(res, 400, { error: 'Имена на «bot» зарезервированы для ботов' });
      if (!email && !phone) return json(res, 400, { error: 'Нужен email или телефон' });
      if (email && !EMAIL_RE.test(email)) return json(res, 400, { error: 'Неверный email' });
      if (phone && !PHONE_RE.test(phone)) return json(res, 400, { error: 'Неверный телефон' });
      if (password.length < 8) return json(res, 400, { error: 'Пароль минимум 8 символов' });
      if (q.userByName.get(username)) return json(res, 409, { error: 'Username занят' });
      const { salt, hash } = hashPw(password);
      let id;
      try { id = Number(q.insUser.run(username, display, email, phone, salt, hash, Date.now()).lastInsertRowid); }
      catch { return json(res, 409, { error: 'Email или телефон уже используются' }); }
      if (email) issueCode({ id, email }, 'verify');
      sendMessage({ from: q.userByUsername.get(CHESS_BOT).id, to: id, text: WELCOME });
      return json(res, 200, { token: newSession(id, req), user: q.selfUser.get(id) });
    }
    if (p === '/api/login' && req.method === 'POST') {
      if (limited('login:' + ip, 15, 600e3)) return json(res, 429, { error: 'Слишком много попыток входа' });
      const b = await readBody(req);
      const login = String(b.login || '').trim();
      const row0 = q.userByLogin.get(login, login, login.replace(/[\s()-]/g, ''));
      const row = row0 && !row0.is_bot ? row0 : null;
      const ok = row ? checkPw(String(b.password || ''), row.salt, row.hash) : (hashPw('x'), false);
      if (!ok) return json(res, 401, { error: 'Неверный логин или пароль' });
      if (row.banned) return json(res, 403, { error: 'Аккаунт заблокирован администратором' });
      return json(res, 200, { token: newSession(row.id, req), user: q.selfUser.get(row.id) });
    }

    if (p === '/api/password/forgot' && req.method === 'POST') {
      const b = await readBody(req);
      const email = String(b.email || '').trim();
      if (limited('forgot:' + ip, 5, 3600e3) || limited('forgot:' + email.toLowerCase(), 3, 3600e3)) return json(res, 429, { error: 'Слишком много запросов, попробуйте позже' });
      const row = EMAIL_RE.test(email) ? q.userByEmail.get(email) : null;
      if (row) issueCode(row, 'reset');
      return json(res, 200, { ok: true }); // same answer whether or not the account exists
    }
    if (p === '/api/password/reset' && req.method === 'POST') {
      const b = await readBody(req);
      const email = String(b.email || '').trim();
      if (limited('reset:' + ip, 20, 3600e3)) return json(res, 429, { error: 'Слишком много попыток' });
      if (String(b.new || '').length < 8) return json(res, 400, { error: 'Пароль минимум 8 символов' });
      const row = EMAIL_RE.test(email) ? q.userByEmail.get(email) : null;
      if (!row || !checkCode(row.id, 'reset', b.code)) return json(res, 400, { error: 'Неверный или просроченный код' });
      const { salt, hash } = hashPw(String(b.new));
      q.setPw.run(salt, hash, row.id);
      q.setVerified.run(row.id); // the code proved mailbox ownership
      q.delAllSess.run(row.id);
      return json(res, 200, { ok: true });
    }

    const auth = authOf(req, u);
    if (!auth) return json(res, 401, { error: 'Требуется вход' });
    const me = auth.userId;

    if (p === '/api/ice') return json(res, 200, { iceServers: ICE });
    if (p === '/api/me') return json(res, 200, { user: q.selfUser.get(me) });
    if (p === '/api/email/send-code' && req.method === 'POST') {
      const row = q.userFull.get(me);
      if (!row.email) return json(res, 400, { error: 'У аккаунта нет email' });
      if (row.email_verified) return json(res, 400, { error: 'Email уже подтверждён' });
      if (limited('vsend:' + me, 3, 600e3)) return json(res, 429, { error: 'Подождите несколько минут перед новым кодом' });
      const sent = await issueCode(row, 'verify');
      return sent ? json(res, 200, { ok: true }) : json(res, 502, { error: 'Не удалось отправить письмо' });
    }
    if (p === '/api/email/verify' && req.method === 'POST') {
      const b = await readBody(req);
      if (!checkCode(me, 'verify', b.code)) return json(res, 400, { error: 'Неверный или просроченный код' });
      q.setVerified.run(me);
      return json(res, 200, { user: q.selfUser.get(me) });
    }
    if (p === '/api/logout' && req.method === 'POST') { q.delSess.run(auth.token); return json(res, 200, { ok: true }); }
    if (p === '/api/sessions' && req.method === 'GET')
      return json(res, 200, { sessions: q.listSess.all(me).map((s) => ({ current: s.token === auth.token, device: s.device, ip: s.ip, created: s.created, last_seen: s.last_seen })) });
    if (p === '/api/sessions/others' && req.method === 'DELETE') {
      q.delOthers.run(me, auth.token);
      const set = online.get(me);
      if (set) for (const w of set) if (w.token !== auth.token) w.close(4001, 'revoked');
      return json(res, 200, { ok: true });
    }
    if (p === '/api/password' && req.method === 'POST') {
      const b = await readBody(req);
      const row = q.userFull.get(me);
      if (!checkPw(String(b.old || ''), row.salt, row.hash)) return json(res, 403, { error: 'Старый пароль неверен' });
      if (String(b.new || '').length < 8) return json(res, 400, { error: 'Пароль минимум 8 символов' });
      const { salt, hash } = hashPw(String(b.new));
      q.setPw.run(salt, hash, me);
      q.delOthers.run(me, auth.token);
      return json(res, 200, { ok: true });
    }
    if (p === '/api/profile' && req.method === 'POST') {
      const b = await readBody(req);
      q.setProfile.run(String(b.display || '').trim().slice(0, 50) || 'User', String(b.bio || '').slice(0, 200), me);
      return json(res, 200, { user: q.selfUser.get(me) });
    }
    if (p === '/api/users/search') {
      const s = (u.searchParams.get('q') || '').replace(/^@/, '').replace(/[%_]/g, '').trim();
      if (!s) return json(res, 200, { users: [] });
      return json(res, 200, { users: q.search.all(s + '%', '%' + s + '%', me) });
    }
    if (p.startsWith('/api/users/') && req.method === 'GET') {
      const user = q.userById.get(Number(p.split('/')[3]));
      return user ? json(res, 200, { user }) : json(res, 404, { error: 'Не найден' });
    }
    if (p === '/api/chats') {
      const out = q.chats.all(me, me).map((m) => {
        const other = m.sender === me ? m.recipient : m.sender;
        return { kind: 'user', user: q.userById.get(other), last: pubMsg(m), unread: q.unreadCount.get(m.chat, me).c, ts: m.created };
      });
      for (const g of q.myGroups.all(me)) {
        const last = q.groupLast.get(g.id);
        out.push({ kind: 'group', group: { id: g.id, name: g.name, owner: g.owner, count: q.memberCount.get(g.id).c, my_role: ROLE_NAME[g.role] }, last: last ? pubMsg(last) : null, unread: q.groupUnread.get(g.id, g.last_read, me).c, ts: last ? last.created : g.created });
      }
      out.sort((a, b) => b.ts - a.ts);
      return json(res, 200, { chats: out });
    }
    if (p === '/api/messages') {
      const before = u.searchParams.get('before') ? Number(u.searchParams.get('before')) : null;
      if (u.searchParams.get('group')) {
        const gid = Number(u.searchParams.get('group'));
        if (!q.member.get(gid, me)) return json(res, 403, { error: 'Вы не участник группы' });
        return json(res, 200, { messages: q.groupHistory.all(gid, before, before).reverse().map(pubMsg) });
      }
      const other = Number(u.searchParams.get('with'));
      if (!q.userById.get(other)) return json(res, 404, { error: 'Не найден' });
      return json(res, 200, { messages: q.history.all(chatId(me, other), before, before).reverse().map(pubMsg) });
    }

    // ----- groups -----
    if (p === '/api/groups' && req.method === 'POST') {
      if (limited('mkgroup:' + me, 10, 3600e3)) return json(res, 429, { error: 'Слишком много групп за час' });
      const b = await readBody(req);
      const name = String(b.name || '').trim().slice(0, 60);
      if (!name) return json(res, 400, { error: 'Укажите название группы' });
      const gid = Number(q.insGroup.run(name, me, Date.now()).lastInsertRowid);
      q.addMember.run(gid, me, ROLE.owner);
      for (const un of (Array.isArray(b.members) ? b.members : []).slice(0, 199)) {
        const mu = q.userByUsername.get(String(un).replace(/^@/, '').trim());
        if (mu && mu.id !== me) q.addMember.run(gid, mu.id, ROLE.member);
      }
      notifyGroup(gid);
      return json(res, 200, { group: groupInfo(gid, ROLE.owner) });
    }
    if (p === '/api/groups/join' && req.method === 'POST') {
      const b = await readBody(req);
      if (limited('join:' + me, 20, 3600e3)) return json(res, 429, { error: 'Слишком много попыток' });
      const g = q.groupByInvite.get(String(b.code || ''));
      if (!g) return json(res, 404, { error: 'Приглашение недействительно' });
      if (q.memberCount.get(g.id).c >= 200) return json(res, 400, { error: 'Группа заполнена' });
      q.addMember.run(g.id, me, ROLE.member);
      notifyGroup(g.id);
      return json(res, 200, { group: groupInfo(g.id, q.member.get(g.id, me).role) });
    }
    const gm = p.match(/^\/api\/groups\/(\d+)(?:\/(members|role|invite))?(?:\/(\d+))?$/);
    if (gm) {
      const gid = Number(gm[1]), sub = gm[2], target = gm[3] ? Number(gm[3]) : null;
      const g = q.group.get(gid), mem = g && q.member.get(gid, me);
      if (!g || !mem) return json(res, 404, { error: 'Группа не найдена' });
      const myRole = mem.role;
      if (!sub && req.method === 'GET') return json(res, 200, { group: groupInfo(gid, myRole) });
      if (!sub && req.method === 'POST') {
        if (myRole < ROLE.admin) return json(res, 403, { error: 'Нужны права администратора' });
        const name = String((await readBody(req)).name || '').trim().slice(0, 60);
        if (!name) return json(res, 400, { error: 'Пустое название' });
        q.setGroupName.run(name, gid); notifyGroup(gid);
        return json(res, 200, { group: groupInfo(gid, myRole) });
      }
      if (!sub && req.method === 'DELETE') {
        if (myRole < ROLE.owner) return json(res, 403, { error: 'Удалить группу может только владелец' });
        const ids = q.memberIds.all(gid).map((r) => r.user_id);
        q.delGroupMsgs.run(gid); q.delGroupMembers.run(gid); q.delGroup.run(gid);
        for (const id of ids) pushTo(id, { type: 'chats_changed' });
        return json(res, 200, { ok: true });
      }
      if (sub === 'members' && req.method === 'POST') {
        if (myRole < ROLE.admin) return json(res, 403, { error: 'Нужны права администратора' });
        const b = await readBody(req);
        const mu = q.userByUsername.get(String(b.username || '').replace(/^@/, '').trim());
        if (!mu) return json(res, 404, { error: 'Пользователь не найден' });
        if (q.memberCount.get(gid).c >= 200) return json(res, 400, { error: 'Группа заполнена' });
        q.addMember.run(gid, mu.id, ROLE.member); notifyGroup(gid);
        return json(res, 200, { group: groupInfo(gid, myRole) });
      }
      if (sub === 'members' && req.method === 'DELETE' && target) {
        const tm = q.member.get(gid, target);
        if (!tm) return json(res, 404, { error: 'Не участник' });
        if (target === me) { if (myRole === ROLE.owner) return json(res, 400, { error: 'Владелец не может выйти: удалите группу' }); }
        else if (myRole < ROLE.admin || tm.role >= myRole) return json(res, 403, { error: 'Недостаточно прав' });
        q.rmMember.run(gid, target); notifyGroup(gid, [target]);
        return json(res, 200, { ok: true });
      }
      if (sub === 'role' && req.method === 'POST') {
        if (myRole < ROLE.owner) return json(res, 403, { error: 'Роли назначает только владелец' });
        const b = await readBody(req);
        const role = ROLE[b.role];
        if (!role || role >= ROLE.owner || !q.member.get(gid, Number(b.user_id)) || Number(b.user_id) === me) return json(res, 400, { error: 'Неверные данные' });
        q.setRole.run(role, gid, Number(b.user_id)); notifyGroup(gid);
        return json(res, 200, { group: groupInfo(gid, myRole) });
      }
      if (sub === 'invite' && req.method === 'POST') {
        if (myRole < ROLE.admin) return json(res, 403, { error: 'Нужны права администратора' });
        q.setInvite.run(crypto.randomBytes(9).toString('base64url'), gid);
        return json(res, 200, { group: groupInfo(gid, myRole) });
      }
    }

    // ----- bots (create and manage your own) -----
    if (p === '/api/bots' && req.method === 'GET')
      return json(res, 200, { bots: q.userBots.all(me).map((b) => ({ id: b.id, username: b.username, display: b.display, token: b.id + ':' + b.bot_token, webapp_url: b.webapp_url })) });
    if (p === '/api/bots' && req.method === 'POST') {
      const b = await readBody(req);
      const username = String(b.username || '').trim(), display = String(b.display || '').trim().slice(0, 50) || username;
      if (!/^[a-zA-Z][a-zA-Z0-9_]{1,26}bot$/i.test(username)) return json(res, 400, { error: 'Username бота должен оканчиваться на «bot» (например, mychess_bot)' });
      const wurl = b.webapp_url ? String(b.webapp_url).trim() : null;
      if (wurl && !/^https:\/\/[^\s]+$/.test(wurl)) return json(res, 400, { error: 'Адрес мини-приложения должен начинаться с https://' });
      if (q.userByName.get(username)) return json(res, 409, { error: 'Username занят' });
      if (q.userBots.all(me).length >= 5) return json(res, 400, { error: 'Максимум 5 ботов' });
      const bt = crypto.randomBytes(24).toString('hex');
      const id = Number(q.insBotUser.run(username, display, Date.now(), bt, me, wurl).lastInsertRowid);
      return json(res, 200, { bot: { id, username, display, token: id + ':' + bt, webapp_url: wurl } });
    }
    const bt2 = p.match(/^\/api\/bots\/(\d+)$/);
    if (bt2) {
      const bot = q.botOwned.get(Number(bt2[1]), me);
      if (!bot) return json(res, 404, { error: 'Бот не найден' });
      if (req.method === 'DELETE') { q.delBotUpdates.run(bot.id); q.delUser.run(bot.id); return json(res, 200, { ok: true }); }
      if (req.method === 'POST') {
        const b = await readBody(req);
        const wurl = b.webapp_url ? String(b.webapp_url).trim() : null;
        if (wurl && !/^https:\/\/[^\s]+$/.test(wurl)) return json(res, 400, { error: 'Адрес должен начинаться с https://' });
        q.updBot.run(String(b.display || bot.display).trim().slice(0, 50), wurl, bot.id);
        return json(res, 200, { ok: true });
      }
    }

    // ----- files -----
    if (p === '/api/upload' && req.method === 'POST') {
      if (limited('up:' + me, 30, 60e3)) return json(res, 429, { error: 'Слишком много загрузок' });
      const name = String(u.searchParams.get('name') || 'file').replace(/[\\/\u0000-\u001f"]/g, '_').slice(0, 120);
      if (BLOCKED_EXT.test(name)) return json(res, 415, { error: 'Этот тип файлов запрещён' });
      const declared = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      const fid = crypto.randomBytes(16).toString('hex'), fp = path.join(UPLOAD_DIR, fid);
      const out = fs.createWriteStream(fp);
      out.on('error', () => { fs.unlink(fp, () => {}); }); // never let a broken upload crash the server
      let size = 0, head = Buffer.alloc(0), tooBig = false;
      req.on('data', (c) => {
        size += c.length;
        if (size > MAX_FILE) { if (!tooBig) { tooBig = true; out.destroy(); fs.unlink(fp, () => {}); json(res, 413, { error: 'Файл больше 20 МБ' }); setTimeout(() => req.destroy(), 50); } return; }
        if (head.length < 16) head = Buffer.concat([head, c]).subarray(0, 16);
        out.write(c);
      });
      req.on('end', () => {
        if (tooBig) return;
        out.end(() => {
          if (!size) { fs.unlink(fp, () => {}); return json(res, 400, { error: 'Пустой файл' }); }
          const mime = sniffMime(head, declared);
          q.insFile.run(fid, me, name, mime, size, Date.now());
          json(res, 200, { file: { id: fid, name, mime, size } });
        });
      });
      req.on('error', () => { out.destroy(); fs.unlink(fp, () => {}); });
      return;
    }
    const fm = p.match(/^\/api\/files\/([0-9a-f]{32})$/);
    if (fm && req.method === 'GET') {
      const f = q.file.get(fm[1]);
      if (!f) return json(res, 404, { error: 'Файл не найден' });
      const refs = q.fileMsgs.all(f.id);
      let ok = f.owner === me && refs.length === 0;
      for (const r of refs) if (r.group_id ? q.member.get(r.group_id, me) : (r.sender === me || r.recipient === me)) { ok = true; break; }
      if (!ok) return json(res, 403, { error: 'Нет доступа' });
      const inline = INLINE_MIME.test(f.mime);
      res.writeHead(200, {
        'Content-Type': f.mime, 'Content-Length': f.size, 'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': 'sandbox', 'Cache-Control': 'private, max-age=3600',
        'Content-Disposition': `${inline ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(f.name)}`,
      });
      return fs.createReadStream(path.join(UPLOAD_DIR, f.id)).pipe(res);
    }
    // ----- admin -----
    if (p === '/api/admin/claim' && req.method === 'POST') {
      if (limited('claim:' + me, 5, 900e3) || limited('claimip:' + ip, 15, 900e3)) return json(res, 429, { error: 'Слишком много попыток, подождите 15 минут' });
      const b = await readBody(req);
      const given = Buffer.from(sha(String(b.password || ''))), want = Buffer.from(sha(ADMIN_PASSWORD));
      if (!crypto.timingSafeEqual(given, want)) return json(res, 403, { error: 'Неверный пароль' });
      q.setAdmin.run(1, me);
      console.log(`[admin] user ${me} became an administrator`);
      return json(res, 200, { user: q.selfUser.get(me) });
    }
    if (p.startsWith('/api/admin/')) {
      if (!q.userFull.get(me).is_admin) return json(res, 403, { error: 'Нужны права администратора' });
      if (p === '/api/admin/resign' && req.method === 'POST') { q.setAdmin.run(0, me); return json(res, 200, { user: q.selfUser.get(me) }); }
      if (p === '/api/admin/stats') {
        const f = adminCount.files.get();
        return json(res, 200, { stats: { users: adminCount.users.get().c, bots: adminCount.bots.get().c, groups: adminCount.groups.get().c, messages: adminCount.msgs.get().c,
          files: f.c, file_bytes: f.s, admins: adminCount.admins.get().c, banned: adminCount.banned.get().c, online: online.size } });
      }
      if (p === '/api/admin/users' && req.method === 'GET') {
        const s2 = '%' + (u.searchParams.get('q') || '').replace(/[%_]/g, '').trim() + '%';
        return json(res, 200, { users: q.adminUsers.all(s2, s2) });
      }
      const au = p.match(/^\/api\/admin\/users\/(\d+)$/);
      if (au && req.method === 'POST') {
        const id = Number(au[1]), t = q.userFull.get(id), b = await readBody(req);
        if (!t) return json(res, 404, { error: 'Пользователь не найден' });
        if (b.verified !== undefined) q.setVerifiedFlag.run(b.verified ? 1 : 0, id);
        if (b.banned !== undefined) {
          if (id === me || t.is_admin || t.builtin) return json(res, 400, { error: 'Этот аккаунт заблокировать нельзя' });
          q.setBanned.run(b.banned ? 1 : 0, id);
          if (b.banned) { db.prepare('DELETE FROM sessions WHERE user_id=?').run(id); const set = online.get(id); if (set) for (const w of set) w.close(4001, 'banned'); }
        }
        return json(res, 200, { ok: true });
      }
      if (p === '/api/admin/broadcast' && req.method === 'POST') {
        if (limited('bc:' + me, 5, 3600e3)) return json(res, 429, { error: 'Не больше 5 объявлений в час' });
        const text = String((await readBody(req)).text || '').trim().slice(0, 1000);
        if (!text) return json(res, 400, { error: 'Пустое объявление' });
        const botId = q.userByUsername.get(CHESS_BOT).id;
        let n = 0;
        for (const { id } of q.humanIds.all()) { sendMessage({ from: botId, to: id, text: '📢 ' + text }); n++; }
        return json(res, 200, { sent: n });
      }
    }
    return json(res, 404, { error: 'Нет такого метода' });
  } catch (e) {
    return json(res, e.message === 'too large' ? 413 : 400, { error: 'Некорректный запрос' });
  }
});

// ---------- WebSocket ----------
const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });
server.on('upgrade', (req, socket, head) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname !== '/ws') return socket.destroy();
  const auth = authOf(req, u);
  if (!auth) { socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n'); return socket.destroy(); }
  wss.handleUpgrade(req, socket, head, (ws) => { ws.userId = auth.userId; ws.token = auth.token; wss.emit('connection', ws); });
});

wss.on('connection', (ws) => {
  const me = ws.userId;
  if (!online.has(me)) online.set(me, new Set());
  online.get(me).add(ws);
  ws.alive = true;
  ws.on('pong', () => (ws.alive = true));
  ws.send(JSON.stringify({ type: 'hello', user: q.selfUser.get(me) }));

  // deliver everything that arrived while this user was offline
  for (const m of q.undelivered.all(me)) {
    q.setStatus.run('delivered', m.id);
    ws.send(JSON.stringify({ type: 'message', message: pubMsg({ ...m, status: 'delivered' }) }));
    pushTo(m.sender, { type: 'status', ids: [m.id], status: 'delivered', chat: m.chat });
  }
  if (online.get(me).size === 1) broadcastPresence(me, true);

  ws.on('message', (raw) => {
    let d; try { d = JSON.parse(raw); } catch { return; }
    if (limited('ws:' + me, 120, 60e3)) return ws.send(JSON.stringify({ type: 'error', error: 'rate_limit', tmp: d.tmp }));
    const bad = () => ws.send(JSON.stringify({ type: 'error', error: 'bad_message', tmp: d.tmp }));
    if (d.type === 'send') {
      const text = String(d.text || '').trim().slice(0, 4000);
      let file = null;
      if (d.file) {
        const f = q.file.get(String(d.file));
        if (!f || f.owner !== me) return bad();
        file = { id: f.id, name: f.name, mime: f.mime, size: f.size };
      }
      if (!text && !file) return bad();
      let m;
      if (d.group) {
        const gid = Number(d.group);
        if (!q.member.get(gid, me)) return bad();
        m = sendMessage({ from: me, group: gid, text, file });
      } else {
        const to = Number(d.to);
        if (!to || to === me || !q.userById.get(to)) return bad();
        m = sendMessage({ from: me, to, text, file });
      }
      pushTo(me, { type: 'ack', tmp: d.tmp, message: pubMsg(m) });
    } else if (d.type === 'read') {
      if (d.group) {
        const gid = Number(d.group);
        if (q.member.get(gid, me)) q.setLastRead.run(q.groupMaxId.get(gid).m, gid, me);
      } else {
        const other = Number(d.with);
        const cid = chatId(me, other);
        const ids = q.unreadIds.all(cid, me).map((r) => r.id);
        if (ids.length) { q.markRead.run(cid, me); pushTo(other, { type: 'status', ids, status: 'read', chat: cid }); }
      }
    } else if (d.type === 'typing') {
      if (d.group) {
        const gid = Number(d.group);
        if (q.member.get(gid, me)) for (const { user_id } of q.memberIds.all(gid)) if (user_id !== me) pushTo(user_id, { type: 'typing', from: me, group: gid, name: nameOf(me) });
      } else pushTo(Number(d.to), { type: 'typing', from: me });
    } else if (typeof d.type === 'string' && d.type.startsWith('call_')) {
      const callId = String(d.callId || '').slice(0, 40);
      if (!callId) return;
      if (d.type === 'call_offer') {
        let c = calls.get(callId), peer;
        if (!c) {
          const to = Number(d.to), target = q.userById.get(to);
          if (!target || target.is_bot || to === me) return;
          if (busy.has(me)) return ws.send(JSON.stringify({ type: 'call_end', callId, reason: 'busy' }));
          if (!online.get(to) || !online.get(to).size) return ws.send(JSON.stringify({ type: 'call_end', callId, reason: 'offline' }));
          if (busy.has(to)) return ws.send(JSON.stringify({ type: 'call_end', callId, reason: 'busy' }));
          calls.set(callId, { caller: me, callee: to, answered: false, started: 0 }); busy.set(me, callId); busy.set(to, callId);
          setTimeout(() => { const cc = calls.get(callId); if (cc && !cc.answered) endCall(callId, 0, 'timeout'); }, 45000).unref();
          peer = to;
        } else if (c.caller === me || c.callee === me) peer = c.caller === me ? c.callee : c.caller;
        else return;
        pushTo(peer, { type: 'call_offer', callId, from: me, fromName: nameOf(me), sdp: d.sdp, video: !!d.video });
      } else {
        const c = calls.get(callId);
        if (!c || (c.caller !== me && c.callee !== me)) return;
        const peer = c.caller === me ? c.callee : c.caller;
        if (d.type === 'call_answer') { if (!c.answered && me === c.callee) { c.answered = true; c.started = Date.now(); } pushTo(peer, { type: 'call_answer', callId, sdp: d.sdp }); }
        else if (d.type === 'call_ice') pushTo(peer, { type: 'call_ice', callId, candidate: d.candidate });
        else if (d.type === 'call_end') endCall(callId, me, d.reason === 'reject' ? 'reject' : 'hangup');
      }
    } else if (d.type === 'who_online') {
      const ids = Array.isArray(d.ids) ? d.ids.map(Number) : [];
      ws.send(JSON.stringify({ type: 'presence', online: ids.filter((id) => online.has(id)) }));
    }
  });
  ws.on('close', () => {
    const set = online.get(me);
    if (set) { set.delete(ws); if (!set.size) { online.delete(me); broadcastPresence(me, false); if (busy.has(me)) endCall(busy.get(me), me, 'hangup'); } }
  });
});
function broadcastPresence(userId, isOn) {
  for (const uid of online.keys()) if (uid !== userId) pushTo(uid, { type: 'presence_change', id: userId, online: isOn });
}
setInterval(() => { for (const ws of wss.clients) { if (!ws.alive) { ws.terminate(); continue; } ws.alive = false; ws.ping(); } }, 30e3).unref();

process.on('uncaughtException', (e) => console.error('[uncaught]', e));
process.on('unhandledRejection', (e) => console.error('[unhandled]', e));
if (require.main === module) server.listen(PORT, () => console.log(`Pulse server on :${PORT}`));
module.exports = { server, db };
