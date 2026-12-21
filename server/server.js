// دردشات سند | Sanad — خادم مفاتيح التوصيل
// Node.js بلا أي تبعيات: REST + SSE للحضور والرسائل اللحظية.
// الأسرار من متغيرات البيئة فقط: OWNER_PASSWORD (إلزامي)، TOKEN_SECRET (اختياري)،
// PORT، DATA_FILE (ملف حفظ JSON)، ALLOWED_ORIGIN (اختياري، افتراضي *).
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const OWNER_PASSWORD = process.env.OWNER_PASSWORD || '';
const TOKEN_SECRET = process.env.TOKEN_SECRET || ('sanad:' + OWNER_PASSWORD);
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '*';
const MAX_BODY = 1024 * 1024; // 1MB (يكفي صورة شعار مصغّرة)

// ---------- الحفظ ----------
let db = { keys: [], agents: [], chats: [], messages: [] };
try {
  if (fs.existsSync(DATA_FILE)) db = { ...db, ...JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) };
} catch (e) { console.error('تعذّرت قراءة ملف البيانات، نبدأ فارغًا:', e.message); }
let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    const tmp = DATA_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db));
    fs.renameSync(tmp, DATA_FILE);
  }, 50);
}

// ---------- أدوات ----------
const uid = () => crypto.randomUUID();
const sha256 = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const now = () => Date.now();
function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
  return body + '.' + sig;
}
function verify(token) {
  if (!token || typeof token !== 'string') return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expect = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
  if (sig.length !== expect.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expect))) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (p.exp && p.exp < now()) return null;
    return p;
  } catch { return null; }
}
function safeEqual(a, b) {
  const ha = Buffer.from(sha256(a)), hb = Buffer.from(sha256(b));
  return crypto.timingSafeEqual(ha, hb);
}

// ---------- الحضور وSSE ----------
const ownerStreams = new Set();          // ردود SSE للمالك
const agentStreams = new Map();          // agentId -> Set<res>
function agentOnline(id) { return (agentStreams.get(id)?.size || 0) > 0; }
function sseSend(res, event, data) {
  try { res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); } catch {}
}
function broadcastOwner(event, data) { for (const r of ownerStreams) sseSend(r, event, data); }
function sendToAgent(agentId, event, data) {
  for (const r of agentStreams.get(agentId) || []) sseSend(r, event, data);
}
function publicAgent(a) {
  return { id: a.id, keyId: a.keyId, chatId: a.chatId, name: a.name, color: a.color,
           icon: a.icon, avatar: a.avatar, mission: a.mission,
           connected: agentOnline(a.id), lastSeen: a.lastSeen };
}
function publicKey(k) {
  return { id: k.id, name: k.name, limit: k.limit, revoked: k.revoked, created: k.created,
           connectedCount: db.agents.filter(a => a.keyId === k.id && agentOnline(a.id)).length };
}
function presenceChanged(agent) { broadcastOwner('presence', { agent: publicAgent(agent) }); }

// ---------- HTTP ----------
function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS' });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { reject(new Error('too-large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString())); }
      catch { reject(new Error('bad-json')); }
    });
    req.on('error', reject);
  });
}
function bearer(req, url) {
  const h = req.headers.authorization || '';
  if (h.startsWith('Bearer ')) return h.slice(7);
  return url.searchParams.get('token') || '';
}
function requireOwner(req, url) {
  const p = verify(bearer(req, url));
  return p && p.role === 'owner' ? p : null;
}
function requireAgent(req, url) {
  const p = verify(bearer(req, url));
  if (!p || p.role !== 'agent') return null;
  const agent = db.agents.find(a => a.id === p.agentId);
  if (!agent) return null;
  const key = db.keys.find(k => k.id === agent.keyId);
  if (!key || key.revoked) return null; // إلغاء المفتاح يقطع فورًا
  return agent;
}
function openSse(req, res) {
  res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache', Connection: 'keep-alive',
    'Access-Control-Allow-Origin': ALLOWED_ORIGIN });
  res.write(': متصل\n\n');
  const ping = setInterval(() => { try { res.write(': ping\n\n'); } catch {} }, 25000);
  req.on('close', () => clearInterval(ping));
  return res;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const route = req.method + ' ' + url.pathname;
  if (req.method === 'OPTIONS') return send(res, 204, {});
  try {
    // صحة الخادم
    if (route === 'GET /' || route === 'GET /health')
      return send(res, 200, { ok: true, service: 'sanad-chats-server',
        agentsOnline: db.agents.filter(a => agentOnline(a.id)).length });

    // دخول المالك
    if (route === 'POST /api/owner/login') {
      if (!OWNER_PASSWORD) return send(res, 503, { error: 'الخادم غير مهيأ: عيّن OWNER_PASSWORD في متغيرات البيئة.' });
      const { password } = await readBody(req);
      if (!password || !safeEqual(password, OWNER_PASSWORD))
        return send(res, 401, { error: 'كلمة سر المالك غير صحيحة.' });
      return send(res, 200, { token: sign({ role: 'owner', exp: now() + 30 * 864e5 }) });
    }

    // ----- المالك: مفاتيح التوصيل -----
    if (route === 'POST /api/keys') {
      if (!requireOwner(req, url)) return send(res, 401, { error: 'دخول المالك مطلوب.' });
      const { name, limit } = await readBody(req);
      const plain = 'sanad-' + crypto.randomBytes(18).toString('hex');
      const key = { id: uid(), name: String(name || 'مفتاح توصيل').slice(0, 80),
        limit: Math.max(1, Math.min(1000, +limit || 25)),
        hash: sha256(plain), revoked: false, created: now() };
      db.keys.unshift(key); save();
      // المفتاح الصريح يظهر مرة واحدة فقط؛ المحفوظ هو بصمته.
      return send(res, 201, { key: publicKey(key), connectionKey: plain });
    }
    if (route === 'GET /api/keys') {
      if (!requireOwner(req, url)) return send(res, 401, { error: 'دخول المالك مطلوب.' });
      return send(res, 200, { keys: db.keys.map(publicKey) });
    }
    const delKey = url.pathname.match(/^\/api\/keys\/([\w-]+)$/);
    if (req.method === 'DELETE' && delKey) {
      if (!requireOwner(req, url)) return send(res, 401, { error: 'دخول المالك مطلوب.' });
      const key = db.keys.find(k => k.id === delKey[1]);
      if (!key) return send(res, 404, { error: 'المفتاح غير موجود.' });
      key.revoked = true; save();
      for (const a of db.agents.filter(a => a.keyId === key.id)) {
        sendToAgent(a.id, 'revoked', { error: 'أُلغي مفتاح التوصيل.' });
        for (const r of agentStreams.get(a.id) || []) try { r.end(); } catch {}
        agentStreams.delete(a.id);
        presenceChanged(a);
      }
      return send(res, 200, { ok: true, key: publicKey(key) });
    }

    // ----- المالك: الحالة والرسائل والحضور -----
    if (route === 'GET /api/state') {
      if (!requireOwner(req, url)) return send(res, 401, { error: 'دخول المالك مطلوب.' });
      return send(res, 200, {
        keys: db.keys.map(publicKey),
        agents: db.agents.map(publicAgent),
        chats: db.chats.map(c => ({ ...c,
          messages: db.messages.filter(m => m.chatId === c.id) })),
      });
    }
    const ownerMsg = url.pathname.match(/^\/api\/chats\/([\w-]+)\/messages$/);
    if (req.method === 'POST' && ownerMsg) {
      if (!requireOwner(req, url)) return send(res, 401, { error: 'دخول المالك مطلوب.' });
      const chat = db.chats.find(c => c.id === ownerMsg[1]);
      if (!chat) return send(res, 404, { error: 'الدردشة غير موجودة.' });
      const { text } = await readBody(req);
      if (!String(text || '').trim()) return send(res, 400, { error: 'اكتب رسالة.' });
      const msg = { id: uid(), chatId: chat.id, role: 'owner',
        text: String(text).slice(0, 8000), at: now() };
      db.messages.push(msg); save();
      sendToAgent(chat.agentId, 'message', { message: msg });
      broadcastOwner('message', { message: msg });
      return send(res, 201, { message: msg });
    }
    if (route === 'GET /api/events') {
      if (!requireOwner(req, url)) return send(res, 401, { error: 'دخول المالك مطلوب.' });
      openSse(req, res); ownerStreams.add(res);
      sseSend(res, 'hello', { agents: db.agents.map(publicAgent) });
      req.on('close', () => ownerStreams.delete(res));
      return;
    }

    // ----- الوكيل: الاتصال بمفتاح التوصيل -----
    if (route === 'POST /api/agent/connect') {
      const b = await readBody(req);
      const key = db.keys.find(k => !k.revoked && b.connectionKey && safeEqual(sha256(b.connectionKey), k.hash));
      if (!key) return send(res, 401, { error: 'مفتاح التوصيل غير صحيح أو ملغي.' });
      const name = String(b.name || 'وكيل متصل').slice(0, 80);
      let agent = db.agents.find(a => a.keyId === key.id && a.name === name);
      if (!agent) {
        const online = db.agents.filter(a => a.keyId === key.id && agentOnline(a.id)).length;
        if (online >= key.limit)
          return send(res, 429, { error: 'وصل هذا المفتاح لحد المتصلين (' + key.limit + ').' });
        const chat = { id: uid(), agentId: null, name, icon: String(b.icon || '🤖').slice(0, 8),
          color: /^#[0-9a-fA-F]{6}$/.test(b.color || '') ? b.color : '#2563eb',
          training: String(b.mission || '').slice(0, 2000),
          avatar: typeof b.avatar === 'string' && b.avatar.startsWith('data:image/') && b.avatar.length < 400000 ? b.avatar : '',
          created: now() };
        agent = { id: uid(), keyId: key.id, chatId: chat.id, name,
          color: chat.color, icon: chat.icon, avatar: chat.avatar,
          mission: chat.training, lastSeen: now() };
        chat.agentId = agent.id;
        db.chats.push(chat); db.agents.push(agent);
        const hello = { id: uid(), chatId: chat.id, role: 'agent',
          text: 'أنا ' + name + '، مربوط بالمنصة وجاهز.', at: now() };
        db.messages.push(hello);
        broadcastOwner('message', { message: hello });
      } else {
        // إعادة اتصال بنفس الاسم والمفتاح: حدّث التعريف ولا تكرر الدردشة.
        if (b.color && /^#[0-9a-fA-F]{6}$/.test(b.color)) agent.color = b.color;
        if (b.icon) agent.icon = String(b.icon).slice(0, 8);
        if (b.mission !== undefined) agent.mission = String(b.mission).slice(0, 2000);
        if (typeof b.avatar === 'string' && b.avatar.startsWith('data:image/') && b.avatar.length < 400000) agent.avatar = b.avatar;
        const chat = db.chats.find(c => c.id === agent.chatId);
        if (chat) { chat.color = agent.color; chat.icon = agent.icon; chat.avatar = agent.avatar; chat.training = agent.mission; }
      }
      agent.lastSeen = now(); save();
      presenceChanged(agent);
      return send(res, 200, {
        agentToken: sign({ role: 'agent', agentId: agent.id, exp: now() + 90 * 864e5 }),
        agent: publicAgent(agent),
        chat: db.chats.find(c => c.id === agent.chatId),
        messages: db.messages.filter(m => m.chatId === agent.chatId),
      });
    }
    if (route === 'GET /api/agent/events') {
      const agent = requireAgent(req, url);
      if (!agent) return send(res, 401, { error: 'اتصال الوكيل غير صالح أو أُلغي مفتاحه.' });
      openSse(req, res);
      if (!agentStreams.has(agent.id)) agentStreams.set(agent.id, new Set());
      agentStreams.get(agent.id).add(res);
      agent.lastSeen = now(); save(); presenceChanged(agent);
      sseSend(res, 'hello', { agent: publicAgent(agent) });
      req.on('close', () => {
        agentStreams.get(agent.id)?.delete(res);
        agent.lastSeen = now(); save(); presenceChanged(agent);
      });
      return;
    }
    if (route === 'POST /api/agent/message') {
      const agent = requireAgent(req, url);
      if (!agent) return send(res, 401, { error: 'اتصال الوكيل غير صالح أو أُلغي مفتاحه.' });
      const { text } = await readBody(req);
      if (!String(text || '').trim()) return send(res, 400, { error: 'اكتب رسالة.' });
      const msg = { id: uid(), chatId: agent.chatId, role: 'agent',
        text: String(text).slice(0, 8000), at: now() };
      db.messages.push(msg);
      agent.lastSeen = now(); save();
      broadcastOwner('message', { message: msg });
      presenceChanged(agent);
      return send(res, 201, { message: msg });
    }
    if (route === 'GET /api/agent/messages') {
      const agent = requireAgent(req, url);
      if (!agent) return send(res, 401, { error: 'اتصال الوكيل غير صالح أو أُلغي مفتاحه.' });
      return send(res, 200, { messages: db.messages.filter(m => m.chatId === agent.chatId) });
    }

    return send(res, 404, { error: 'غير موجود.' });
  } catch (e) {
    if (e.message === 'too-large') return send(res, 413, { error: 'الطلب كبير جدًا.' });
    if (e.message === 'bad-json') return send(res, 400, { error: 'JSON غير صالح.' });
    console.error(e);
    return send(res, 500, { error: 'خطأ في الخادم.' });
  }
});

server.listen(PORT, () => console.log('خادم دردشات سند يعمل على المنفذ ' + PORT));
