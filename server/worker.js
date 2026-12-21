// دردشات سند | Sanad — خادم مفاتيح التوصيل على Cloudflare Workers
// نفس API خادم Node (server.js): مفاتيح توصيل، وكلاء، حضور لحظي، رسائل، إلغاء فوري.
// البيانات في Durable Object واحد (SanadHub) بتخزين دائم، والبث اللحظي SSE من نفس الكائن.
// الأسرار من متغيرات البيئة/الأسرار فقط: OWNER_PASSWORD (إلزامي)، TOKEN_SECRET (اختياري)،
// ALLOWED_ORIGIN (اختياري، افتراضي *). لا مفاتيح حقيقية في الكود.

const MAX_BODY = 1024 * 1024; // 1MB (يكفي صورة شعار مصغّرة)
const enc = new TextEncoder();

async function sha256hex(s) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(String(s)));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function b64url(bytes) {
  let bin = '';
  for (const b of new Uint8Array(bytes)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}
async function hmac(secret, body) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(await crypto.subtle.sign('HMAC', key, enc.encode(body)));
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function safeEqual(a, b) {
  return timingSafeEqual(await sha256hex(a), await sha256hex(b));
}

export class SanadHub {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.db = null;
    this.ownerStreams = new Set();   // متحكمات SSE للمالك
    this.agentStreams = new Map();   // agentId -> Set<controller>
    this.secret = env.TOKEN_SECRET || ('sanad:' + (env.OWNER_PASSWORD || ''));
    this.origin = env.ALLOWED_ORIGIN || '*';
  }

  async load() {
    if (!this.db) {
      this.db = (await this.ctx.storage.get('db')) ||
        { keys: [], agents: [], chats: [], messages: [] };
    }
    return this.db;
  }
  async save() { await this.ctx.storage.put('db', this.db); }

  // ---------- توكنات ----------
  async sign(payload) {
    const body = b64url(enc.encode(JSON.stringify(payload)));
    return body + '.' + (await hmac(this.secret, body));
  }
  async verify(token) {
    if (!token || typeof token !== 'string') return null;
    const [body, sig] = token.split('.');
    if (!body || !sig) return null;
    if (!timingSafeEqual(sig, await hmac(this.secret, body))) return null;
    try {
      const p = JSON.parse(new TextDecoder().decode(b64urlDecode(body)));
      if (p.exp && p.exp < Date.now()) return null;
      return p;
    } catch { return null; }
  }
  bearer(req, url) {
    const h = req.headers.get('Authorization') || '';
    if (h.startsWith('Bearer ')) return h.slice(7);
    return url.searchParams.get('token') || '';
  }
  async requireOwner(req, url) {
    const p = await this.verify(this.bearer(req, url));
    return p && p.role === 'owner' ? p : null;
  }
  async requireAgent(req, url) {
    const p = await this.verify(this.bearer(req, url));
    if (!p || p.role !== 'agent') return null;
    const agent = this.db.agents.find(a => a.id === p.agentId);
    if (!agent) return null;
    const key = this.db.keys.find(k => k.id === agent.keyId);
    if (!key || key.revoked) return null; // إلغاء المفتاح يقطع فورًا
    return agent;
  }

  // ---------- حضور وبث ----------
  agentOnline(id) { return (this.agentStreams.get(id)?.size || 0) > 0; }
  publicAgent(a) {
    return { id: a.id, keyId: a.keyId, chatId: a.chatId, name: a.name, color: a.color,
             icon: a.icon, avatar: a.avatar, mission: a.mission,
             connected: this.agentOnline(a.id), lastSeen: a.lastSeen };
  }
  publicKey(k) {
    return { id: k.id, name: k.name, limit: k.limit, revoked: k.revoked, created: k.created,
             connectedCount: this.db.agents.filter(a => a.keyId === k.id && this.agentOnline(a.id)).length };
  }
  sseSend(controller, event, data) {
    try { controller.enqueue(enc.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)); } catch {}
  }
  broadcastOwner(event, data) { for (const c of this.ownerStreams) this.sseSend(c, event, data); }
  sendToAgent(agentId, event, data) {
    for (const c of this.agentStreams.get(agentId) || []) this.sseSend(c, event, data);
  }
  presenceChanged(agent) { this.broadcastOwner('presence', { agent: this.publicAgent(agent) }); }

  openSse(onOpen, onClose) {
    let controllerRef;
    let ping;
    const stream = new ReadableStream({
      start: (controller) => {
        controllerRef = controller;
        controller.enqueue(enc.encode(': متصل\n\n'));
        ping = setInterval(() => {
          try { controller.enqueue(enc.encode(': ping\n\n')); } catch {}
        }, 25000);
        onOpen(controller);
      },
      cancel: () => { clearInterval(ping); onClose(controllerRef); },
    });
    return new Response(stream, { headers: {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache', Connection: 'keep-alive',
      'Access-Control-Allow-Origin': this.origin } });
  }

  json(code, obj) {
    return new Response(JSON.stringify(obj), { status: code, headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': this.origin,
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS' } });
  }
  async readBody(req) {
    const text = await req.text();
    if (text.length > MAX_BODY) throw new Error('too-large');
    if (!text) return {};
    try { return JSON.parse(text); } catch { throw new Error('bad-json'); }
  }

  async fetch(req) {
    await this.load();
    const db = this.db;
    const url = new URL(req.url);
    const route = req.method + ' ' + url.pathname;
    const now = () => Date.now();
    if (req.method === 'OPTIONS') return this.json(204, {});
    try {
      if (route === 'GET /' || route === 'GET /health')
        return this.json(200, { ok: true, service: 'sanad-chats-server',
          agentsOnline: db.agents.filter(a => this.agentOnline(a.id)).length });

      if (route === 'POST /api/owner/login') {
        if (!this.env.OWNER_PASSWORD)
          return this.json(503, { error: 'الخادم غير مهيأ: عيّن سر OWNER_PASSWORD.' });
        const { password } = await this.readBody(req);
        if (!password || !(await safeEqual(password, this.env.OWNER_PASSWORD)))
          return this.json(401, { error: 'كلمة سر المالك غير صحيحة.' });
        return this.json(200, { token: await this.sign({ role: 'owner', exp: now() + 30 * 864e5 }) });
      }

      // ----- المالك: مفاتيح التوصيل -----
      if (route === 'POST /api/keys') {
        if (!(await this.requireOwner(req, url))) return this.json(401, { error: 'دخول المالك مطلوب.' });
        const { name, limit } = await this.readBody(req);
        const plain = 'sanad-' + [...crypto.getRandomValues(new Uint8Array(18))]
          .map(b => b.toString(16).padStart(2, '0')).join('');
        const key = { id: crypto.randomUUID(), name: String(name || 'مفتاح توصيل').slice(0, 80),
          limit: Math.max(1, Math.min(1000, +limit || 25)),
          hash: await sha256hex(plain), revoked: false, created: now() };
        db.keys.unshift(key); await this.save();
        return this.json(201, { key: this.publicKey(key), connectionKey: plain });
      }
      if (route === 'GET /api/keys') {
        if (!(await this.requireOwner(req, url))) return this.json(401, { error: 'دخول المالك مطلوب.' });
        return this.json(200, { keys: db.keys.map(k => this.publicKey(k)) });
      }
      const delKey = url.pathname.match(/^\/api\/keys\/([\w-]+)$/);
      if (req.method === 'DELETE' && delKey) {
        if (!(await this.requireOwner(req, url))) return this.json(401, { error: 'دخول المالك مطلوب.' });
        const key = db.keys.find(k => k.id === delKey[1]);
        if (!key) return this.json(404, { error: 'المفتاح غير موجود.' });
        key.revoked = true; await this.save();
        for (const a of db.agents.filter(a => a.keyId === key.id)) {
          this.sendToAgent(a.id, 'revoked', { error: 'أُلغي مفتاح التوصيل.' });
          for (const c of this.agentStreams.get(a.id) || []) try { c.close(); } catch {}
          this.agentStreams.delete(a.id);
          this.presenceChanged(a);
        }
        return this.json(200, { ok: true, key: this.publicKey(key) });
      }

      // ----- المالك: الحالة والرسائل والحضور -----
      if (route === 'GET /api/state') {
        if (!(await this.requireOwner(req, url))) return this.json(401, { error: 'دخول المالك مطلوب.' });
        return this.json(200, {
          keys: db.keys.map(k => this.publicKey(k)),
          agents: db.agents.map(a => this.publicAgent(a)),
          chats: db.chats.map(c => ({ ...c,
            messages: db.messages.filter(m => m.chatId === c.id) })),
        });
      }
      const ownerMsg = url.pathname.match(/^\/api\/chats\/([\w-]+)\/messages$/);
      if (req.method === 'POST' && ownerMsg) {
        if (!(await this.requireOwner(req, url))) return this.json(401, { error: 'دخول المالك مطلوب.' });
        const chat = db.chats.find(c => c.id === ownerMsg[1]);
        if (!chat) return this.json(404, { error: 'الدردشة غير موجودة.' });
        const { text } = await this.readBody(req);
        if (!String(text || '').trim()) return this.json(400, { error: 'اكتب رسالة.' });
        const msg = { id: crypto.randomUUID(), chatId: chat.id, role: 'owner',
          text: String(text).slice(0, 8000), at: now() };
        db.messages.push(msg); await this.save();
        this.sendToAgent(chat.agentId, 'message', { message: msg });
        this.broadcastOwner('message', { message: msg });
        return this.json(201, { message: msg });
      }
      if (route === 'GET /api/events') {
        if (!(await this.requireOwner(req, url))) return this.json(401, { error: 'دخول المالك مطلوب.' });
        return this.openSse(
          (c) => { this.ownerStreams.add(c);
                   this.sseSend(c, 'hello', { agents: db.agents.map(a => this.publicAgent(a)) }); },
          (c) => this.ownerStreams.delete(c));
      }

      // ----- الوكيل: الاتصال بمفتاح التوصيل -----
      if (route === 'POST /api/agent/connect') {
        const b = await this.readBody(req);
        let key = null;
        if (b.connectionKey) {
          const hash = await sha256hex(b.connectionKey);
          key = db.keys.find(k => !k.revoked && timingSafeEqual(hash, k.hash)) || null;
        }
        if (!key) return this.json(401, { error: 'مفتاح التوصيل غير صحيح أو ملغي.' });
        const name = String(b.name || 'وكيل متصل').slice(0, 80);
        let agent = db.agents.find(a => a.keyId === key.id && a.name === name);
        if (!agent) {
          const online = db.agents.filter(a => a.keyId === key.id && this.agentOnline(a.id)).length;
          if (online >= key.limit)
            return this.json(429, { error: 'وصل هذا المفتاح لحد المتصلين (' + key.limit + ').' });
          const chat = { id: crypto.randomUUID(), agentId: null, name,
            icon: String(b.icon || '🤖').slice(0, 8),
            color: /^#[0-9a-fA-F]{6}$/.test(b.color || '') ? b.color : '#2563eb',
            training: String(b.mission || '').slice(0, 2000),
            avatar: typeof b.avatar === 'string' && b.avatar.startsWith('data:image/') && b.avatar.length < 400000 ? b.avatar : '',
            created: now() };
          agent = { id: crypto.randomUUID(), keyId: key.id, chatId: chat.id, name,
            color: chat.color, icon: chat.icon, avatar: chat.avatar,
            mission: chat.training, lastSeen: now() };
          chat.agentId = agent.id;
          db.chats.push(chat); db.agents.push(agent);
          const hello = { id: crypto.randomUUID(), chatId: chat.id, role: 'agent',
            text: 'أنا ' + name + '، مربوط بالمنصة وجاهز.', at: now() };
          db.messages.push(hello);
          this.broadcastOwner('message', { message: hello });
        } else {
          if (b.color && /^#[0-9a-fA-F]{6}$/.test(b.color)) agent.color = b.color;
          if (b.icon) agent.icon = String(b.icon).slice(0, 8);
          if (b.mission !== undefined) agent.mission = String(b.mission).slice(0, 2000);
          if (typeof b.avatar === 'string' && b.avatar.startsWith('data:image/') && b.avatar.length < 400000) agent.avatar = b.avatar;
          const chat = db.chats.find(c => c.id === agent.chatId);
          if (chat) { chat.color = agent.color; chat.icon = agent.icon; chat.avatar = agent.avatar; chat.training = agent.mission; }
        }
        agent.lastSeen = now(); await this.save();
        this.presenceChanged(agent);
        return this.json(200, {
          agentToken: await this.sign({ role: 'agent', agentId: agent.id, exp: now() + 90 * 864e5 }),
          agent: this.publicAgent(agent),
          chat: db.chats.find(c => c.id === agent.chatId),
          messages: db.messages.filter(m => m.chatId === agent.chatId),
        });
      }
      if (route === 'GET /api/agent/events') {
        const agent = await this.requireAgent(req, url);
        if (!agent) return this.json(401, { error: 'اتصال الوكيل غير صالح أو أُلغي مفتاحه.' });
        return this.openSse(
          async (c) => {
            if (!this.agentStreams.has(agent.id)) this.agentStreams.set(agent.id, new Set());
            this.agentStreams.get(agent.id).add(c);
            agent.lastSeen = now(); await this.save(); this.presenceChanged(agent);
            this.sseSend(c, 'hello', { agent: this.publicAgent(agent) });
          },
          async (c) => {
            this.agentStreams.get(agent.id)?.delete(c);
            agent.lastSeen = now(); await this.save(); this.presenceChanged(agent);
          });
      }
      if (route === 'POST /api/agent/message') {
        const agent = await this.requireAgent(req, url);
        if (!agent) return this.json(401, { error: 'اتصال الوكيل غير صالح أو أُلغي مفتاحه.' });
        const { text } = await this.readBody(req);
        if (!String(text || '').trim()) return this.json(400, { error: 'اكتب رسالة.' });
        const msg = { id: crypto.randomUUID(), chatId: agent.chatId, role: 'agent',
          text: String(text).slice(0, 8000), at: now() };
        db.messages.push(msg);
        agent.lastSeen = now(); await this.save();
        this.broadcastOwner('message', { message: msg });
        this.presenceChanged(agent);
        return this.json(201, { message: msg });
      }
      if (route === 'GET /api/agent/messages') {
        const agent = await this.requireAgent(req, url);
        if (!agent) return this.json(401, { error: 'اتصال الوكيل غير صالح أو أُلغي مفتاحه.' });
        return this.json(200, { messages: db.messages.filter(m => m.chatId === agent.chatId) });
      }

      return this.json(404, { error: 'غير موجود.' });
    } catch (e) {
      if (e.message === 'too-large') return this.json(413, { error: 'الطلب كبير جدًا.' });
      if (e.message === 'bad-json') return this.json(400, { error: 'JSON غير صالح.' });
      console.error(e);
      return this.json(500, { error: 'خطأ في الخادم.' });
    }
  }
}

export default {
  async fetch(req, env) {
    // كل الطلبات لكائن واحد حتى تبقى البيانات والحضور في مكان واحد.
    const id = env.SANAD_HUB.idFromName('main');
    return env.SANAD_HUB.get(id).fetch(req);
  },
};
