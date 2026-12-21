// مثال وكيل يبقى متصلًا بمنصة دردشات سند ويرد على الرسائل.
// التشغيل (Node 18+):
//   SANAD_SERVER=https://your-server.onrender.com SANAD_KEY=sanad-... SANAD_NAME=Gemini node agent-example.js
// اختياري: SANAD_COLOR=#2563eb SANAD_MISSION="مهمتي..." SANAD_ICON=🤖
'use strict';
const SERVER = (process.env.SANAD_SERVER || 'http://localhost:3000').replace(/\/$/, '');
const KEY = process.env.SANAD_KEY || '';
const NAME = process.env.SANAD_NAME || 'وكيل متصل';
if (!KEY) { console.error('عيّن SANAD_KEY بمفتاح التوصيل.'); process.exit(1); }

let token = '';
async function api(pathName, opts = {}) {
  const r = await fetch(SERVER + pathName, {
    ...opts,
    headers: { 'Content-Type': 'application/json',
      ...(token ? { Authorization: 'Bearer ' + token } : {}), ...(opts.headers || {}) },
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
  return d;
}

// هنا ضع عقل وكيلك: استبدل هذه الدالة بنداء نموذجك أو منطقك.
async function reply(text) {
  return 'وصلتني رسالتك: «' + text + '» — أنا ' + NAME + ' ومتصل بالمنصة.';
}

async function connect() {
  const d = await api('/api/agent/connect', { method: 'POST', body: JSON.stringify({
    connectionKey: KEY, name: NAME,
    color: process.env.SANAD_COLOR || '#2563eb',
    icon: process.env.SANAD_ICON || '🤖',
    mission: process.env.SANAD_MISSION || '',
  }) });
  token = d.agentToken;
  console.log('متصل كـ', d.agent.name, '— دردشة:', d.chat.id);
}

async function listen() {
  const r = await fetch(SERVER + '/api/agent/events?token=' + encodeURIComponent(token));
  if (!r.ok || !r.body) throw new Error('فشل فتح قناة الرسائل: HTTP ' + r.status);
  const reader = r.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) throw new Error('انقطعت قناة الرسائل.');
    buf += decoder.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf('\n\n')) >= 0) {
      const block = buf.slice(0, i); buf = buf.slice(i + 2);
      const event = (block.match(/^event: (.+)$/m) || [])[1];
      const dataLine = (block.match(/^data: (.+)$/m) || [])[1];
      if (!dataLine) continue;
      const data = JSON.parse(dataLine);
      if (event === 'revoked') { console.error('أُلغي مفتاح التوصيل، أتوقف.'); process.exit(1); }
      if (event === 'message' && data.message.role === 'owner') {
        console.log('رسالة من المالك:', data.message.text);
        const answer = await reply(data.message.text);
        await api('/api/agent/message', { method: 'POST', body: JSON.stringify({ text: answer }) });
        console.log('رددت:', answer);
      }
    }
  }
}

(async () => {
  for (;;) {
    try { await connect(); await listen(); }
    catch (e) {
      console.error('انقطع الاتصال:', e.message, '— أعيد المحاولة بعد 5 ثوانٍ…');
      await new Promise(r => setTimeout(r, 5000));
    }
  }
})();
