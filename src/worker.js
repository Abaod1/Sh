// language: JavaScript, file: src/worker.js, target: Cloudflare Workers
// Hono + D1 backend — same endpoints as the Node version, same loader contract.
import { Hono } from 'hono';
import { sign, verify } from 'hono/jwt';
import scriptSrc from '../script.lua';

const app = new Hono();

const u32le = (a, o) => a[o] | (a[o+1] << 8) | (a[o+2] << 16) | (a[o+3] << 24);
const w32le = (a, o, v) => { a[o]=v&255; a[o+1]=(v>>>8)&255; a[o+2]=(v>>>16)&255; a[o+3]=(v>>>24)&255; };
const rotl  = (v, n) => ((v << n) | (v >>> (32 - n))) >>> 0;
function qr(x, a, b, c, d) {
  x[a]=(x[a]+x[b])>>>0; x[d]=rotl(x[d]^x[a],16);
  x[c]=(x[c]+x[d])>>>0; x[b]=rotl(x[b]^x[c],12);
  x[a]=(x[a]+x[b])>>>0; x[d]=rotl(x[d]^x[a],8);
  x[c]=(x[c]+x[d])>>>0; x[b]=rotl(x[b]^x[c],7);
}
function chacha_block(key, counter, nonce) {
  const s = new Uint32Array(16);
  s[0]=0x61707865; s[1]=0x3320646e; s[2]=0x79622d32; s[3]=0x6b206574;
  for (let i=0;i<8;i++) s[4+i]=u32le(key,i*4);
  s[12]=counter; s[13]=u32le(nonce,0); s[14]=u32le(nonce,4); s[15]=u32le(nonce,8);
  const x = new Uint32Array(s);
  for (let i=0;i<10;i++){
    qr(x,0,4,8,12);qr(x,1,5,9,13);qr(x,2,6,10,14);qr(x,3,7,11,15);
    qr(x,0,5,10,15);qr(x,1,6,11,12);qr(x,2,7,8,13);qr(x,3,4,9,14);
  }
  for (let i=0;i<16;i++) x[i]=(x[i]+s[i])>>>0;
  const out = new Uint8Array(64);
  for (let i=0;i<16;i++) w32le(out, i*4, x[i]);
  return out;
}
function chacha_xor(key, nonce, data) {
  const out = new Uint8Array(data.length);
  let ctr = 1;
  for (let off=0; off<data.length; off+=64) {
    const block = chacha_block(key, ctr++, nonce);
    const end = Math.min(off+64, data.length);
    for (let i=off;i<end;i++) out[i] = data[i] ^ block[i-off];
  }
  return out;
}

function b64e(u8) {
  let bin = '';
  const chunk = 0x8000;
  for (let i=0;i<u8.length;i+=chunk) bin += String.fromCharCode.apply(null, u8.subarray(i, i+chunk));
  return btoa(bin);
}
function b64d(s) {
  const bin = atob(s);
  const u = new Uint8Array(bin.length);
  for (let i=0;i<bin.length;i++) u[i]=bin.charCodeAt(i);
  return u;
}
function hex(u8) { let s=''; for (let i=0;i<u8.length;i++) s+=u8[i].toString(16).padStart(2,'0'); return s; }
function unhex(s) { const u=new Uint8Array(s.length/2); for (let i=0;i<u.length;i++) u[i]=parseInt(s.substr(i*2,2),16); return u; }
function randBytes(n) { const u=new Uint8Array(n); crypto.getRandomValues(u); return u; }
function randHex(n) { return hex(randBytes(n)); }
function tse(a, b) {
  const ab = new TextEncoder().encode(a), bb = new TextEncoder().encode(b);
  if (ab.length !== bb.length) return false;
  let d = 0; for (let i=0;i<ab.length;i++) d |= ab[i] ^ bb[i];
  return d === 0;
}

async function authMw(c, next) {
  const h = c.req.header('authorization') || '';
  const tok = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!tok) return c.json({ error: 'no auth' }, 401);
  try { await verify(tok, c.env.JWT_SECRET); await next(); }
  catch { return c.json({ error: 'bad token' }, 401); }
}

const PANEL = `<!doctype html>
<html><head><meta charset="utf-8"><title>Gauge · Control</title>
<style>
  body{font-family:ui-monospace,monospace;background:#0a0a0c;color:#d8d8d8;margin:0;padding:24px}
  h1{font-size:13px;letter-spacing:.14em;text-transform:uppercase;color:#8a8a8a;margin:0 0 24px}
  input,button{font-family:inherit;font-size:13px;background:#141418;color:#e0e0e0;border:1px solid #26262e;padding:6px 10px;border-radius:4px}
  button{cursor:pointer}button:hover{border-color:#40404c}
  .row{display:flex;gap:8px;align-items:center;margin-bottom:8px}
  .op{padding:16px 0;border-bottom:1px solid #1c1c22}
  .tag{display:inline-block;padding:2px 6px;border-radius:3px;font-size:11px;background:#1c2a1c;color:#7fb07f}
  .tag.off{background:#2a1c1c;color:#b07f7f}
  .mono{color:#6a6a72;font-size:12px}
</style></head><body>
<h1>gauge · control</h1>
<div id="login" class="row">
  <input id="pass" type="password" placeholder="admin password"/>
  <button onclick="login()">login</button>
</div>
<div id="app" style="display:none">
  <div class="row">
    <input id="newop" placeholder="operator username"/>
    <button onclick="createOp()">add operator</button>
    <input id="bc" placeholder="broadcast message" style="flex:1"/>
    <button onclick="broadcast()">send all</button>
  </div>
  <div id="ops"></div>
</div>
<script>
let JWT=localStorage.getItem('jwt')||'';
async function api(p,o={}){o.headers=Object.assign({'Content-Type':'application/json','Authorization':'Bearer '+JWT},o.headers||{});const r=await fetch(p,o);const t=await r.text();let j;try{j=JSON.parse(t)}catch{j={error:t}}if(!r.ok)throw new Error(j.error||r.status);return j}
async function login(){try{const j=await api('/api/login',{method:'POST',body:JSON.stringify({password:document.getElementById('pass').value})});JWT=j.token;localStorage.setItem('jwt',JWT);showApp();loadOps()}catch{alert('bad password')}}
function showApp(){document.getElementById('login').style.display='none';document.getElementById('app').style.display='block'}
async function loadOps(){const ops=await api('/api/operators');const el=document.getElementById('ops');el.innerHTML='';for(const op of ops){const div=document.createElement('div');div.className='op';const a=op.active;const m=(op.maps||[]).join(', ');const last=op.last_seen?new Date(op.last_seen).toLocaleString():'never';div.innerHTML=\`
  <div class="row"><strong>\${op.username}</strong>
    <span class="tag \${a?'':'off'}">\${a?'active':'off'}</span>
    <span class="mono">hwid: \${op.hwid||'unbound'}</span>
    <span class="mono">last: \${last}</span>
    <button onclick="toggle(\${op.id},\${!a})">\${a?'disable':'enable'}</button>
    <button onclick="resetHwid(\${op.id})">reset hwid</button>
    <button onclick="kill(\${op.id})">kill</button>
    <button onclick="del(\${op.id})">delete</button></div>
  <div class="row"><input placeholder="allowed place ids, comma sep" value="\${m}" onchange="setMaps(\${op.id},this.value)" style="flex:1"/></div>
  <div class="row"><input placeholder="message" id="m\${op.id}" style="flex:1"/><button onclick="msg(\${op.id})">send</button></div>
  <div class="row"><input placeholder="execute lua" id="e\${op.id}" style="flex:1"/><button onclick="exec(\${op.id})">exec</button></div>
\`;el.appendChild(div)}}
async function createOp(){const u=document.getElementById('newop').value.trim();if(!u)return;const j=await api('/api/operators',{method:'POST',body:JSON.stringify({username:u})});document.getElementById('newop').value='';alert('token: '+j.token);loadOps()}
async function toggle(id,a){await api('/api/operators/'+id,{method:'PATCH',body:JSON.stringify({active:a})});loadOps()}
async function resetHwid(id){await api('/api/operators/'+id,{method:'PATCH',body:JSON.stringify({hwid_reset:true})});loadOps()}
async function setMaps(id,s){const maps=s.split(',').map(x=>Number(x.trim())).filter(n=>n);await api('/api/operators/'+id,{method:'PATCH',body:JSON.stringify({maps})});loadOps()}
async function kill(id){if(!confirm('kill operator?'))return;await api('/api/operators/'+id+'/kill',{method:'POST'});alert('queued')}
async function del(id){if(!confirm('delete?'))return;await api('/api/operators/'+id,{method:'DELETE'});loadOps()}
async function msg(id){const v=document.getElementById('m'+id).value;if(!v)return;await api('/api/operators/'+id+'/message',{method:'POST',body:JSON.stringify({body:v})});document.getElementById('m'+id).value=''}
async function exec(id){const v=document.getElementById('e'+id).value;if(!v)return;await api('/api/operators/'+id+'/execute',{method:'POST',body:JSON.stringify({code:v})});document.getElementById('e'+id).value=''}
async function broadcast(){const v=document.getElementById('bc').value;if(!v)return;await api('/api/broadcast',{method:'POST',body:JSON.stringify({body:v})});document.getElementById('bc').value=''}
if(JWT){showApp();loadOps()}
</script></body></html>`;

app.get('/', (c) => c.html(PANEL));

app.post('/api/login', async (c) => {
  const { password } = await c.req.json().catch(() => ({}));
  if (!password || !tse(password, c.env.ADMIN_PASS || '')) return c.json({ error: 'bad pass' }, 401);
  const now = Math.floor(Date.now() / 1000);
  const token = await sign({ role: 'admin', iat: now, exp: now + 43200 }, c.env.JWT_SECRET);
  return c.json({ token });
});

app.get('/api/operators', authMw, async (c) => {
  const { results } = await c.env.DB.prepare('SELECT id, username, hwid, maps, active, last_seen, created_at FROM operators').all();
  return c.json(results.map(r => ({ ...r, maps: JSON.parse(r.maps), active: r.active === 1 })));
});

app.post('/api/operators', authMw, async (c) => {
  const { username } = await c.req.json().catch(() => ({}));
  if (!username) return c.json({ error: 'username required' }, 400);
  const token = randHex(24);
  try {
    const r = await c.env.DB.prepare('INSERT INTO operators (username, token, maps, active, created_at) VALUES (?, ?, ?, 1, ?)')
      .bind(username, token, '[]', Date.now()).run();
    return c.json({ id: r.meta.last_row_id, username, token });
  } catch { return c.json({ error: 'username exists' }, 409); }
});

app.patch('/api/operators/:id', authMw, async (c) => {
  const id = c.req.param('id');
  const body = await c.req.json().catch(() => ({}));
  const op = await c.env.DB.prepare('SELECT * FROM operators WHERE id = ?').bind(id).first();
  if (!op) return c.json({ error: 'not found' }, 404);
  if (typeof body.active === 'boolean') await c.env.DB.prepare('UPDATE operators SET active = ? WHERE id = ?').bind(body.active ? 1 : 0, id).run();
  if (Array.isArray(body.maps)) await c.env.DB.prepare('UPDATE operators SET maps = ? WHERE id = ?').bind(JSON.stringify(body.maps), id).run();
  if (body.hwid_reset) await c.env.DB.prepare('UPDATE operators SET hwid = NULL WHERE id = ?').bind(id).run();
  return c.json({ ok: true });
});

app.delete('/api/operators/:id', authMw, async (c) => {
  await c.env.DB.prepare('DELETE FROM operators WHERE id = ?').bind(c.req.param('id')).run();
  return c.json({ ok: true });
});

app.post('/api/operators/:id/message', authMw, async (c) => {
  const { body, kind } = await c.req.json().catch(() => ({}));
  if (!body) return c.json({ error: 'body required' }, 400);
  const r = await c.env.DB.prepare('INSERT INTO messages (operator_id, body, kind, created_at) VALUES (?, ?, ?, ?)')
    .bind(c.req.param('id'), body, kind || 'info', Date.now()).run();
  return c.json({ id: r.meta.last_row_id });
});

app.post('/api/broadcast', authMw, async (c) => {
  const { body, kind } = await c.req.json().catch(() => ({}));
  if (!body) return c.json({ error: 'body required' }, 400);
  const r = await c.env.DB.prepare('INSERT INTO messages (operator_id, body, kind, created_at) VALUES (NULL, ?, ?, ?)')
    .bind(body, kind || 'info', Date.now()).run();
  return c.json({ id: r.meta.last_row_id });
});

app.post('/api/operators/:id/kill', authMw, async (c) => {
  const { reason } = await c.req.json().catch(() => ({}));
  const r = await c.env.DB.prepare('INSERT INTO commands (operator_id, cmd, payload, created_at) VALUES (?, ?, ?, ?)')
    .bind(c.req.param('id'), 'kill', reason || '', Date.now()).run();
  return c.json({ id: r.meta.last_row_id });
});

app.post('/api/operators/:id/execute', authMw, async (c) => {
  const { code } = await c.req.json().catch(() => ({}));
  if (!code) return c.json({ error: 'code required' }, 400);
  const r = await c.env.DB.prepare('INSERT INTO commands (operator_id, cmd, payload, created_at) VALUES (?, ?, ?, ?)')
    .bind(c.req.param('id'), 'execute', code, Date.now()).run();
  return c.json({ id: r.meta.last_row_id });
});

app.post('/api/loader/handshake', async (c) => {
  const { token, hwid } = await c.req.json().catch(() => ({}));
  if (!token || !hwid) return c.json({ error: 'missing' }, 400);
  const op = await c.env.DB.prepare('SELECT * FROM operators WHERE token = ?').bind(token).first();
  if (!op || !op.active) return c.json({ error: 'invalid' }, 403);
  if (op.hwid && op.hwid !== hwid) return c.json({ error: 'hwid' }, 403);
  const key = randBytes(32);
  await c.env.DB.prepare('UPDATE operators SET hwid = COALESCE(hwid, ?), session_key = ?, last_seen = ? WHERE id = ?')
    .bind(hwid, hex(key), Date.now(), op.id).run();
  return c.json({ session: b64e(key), maps: JSON.parse(op.maps) });
});

app.get('/api/loader/script', async (c) => {
  const token = c.req.query('token');
  const op = await c.env.DB.prepare('SELECT session_key FROM operators WHERE token = ? AND active = 1').bind(token).first();
  if (!op || !op.session_key) return c.json({ error: 'no session' }, 403);
  const key = unhex(op.session_key);
  const plain = new TextEncoder().encode(scriptSrc);
  const nonce = randBytes(12);
  const enc = chacha_xor(key, nonce, plain);
  return c.json({ data: b64e(enc), nonce: b64e(nonce) });
});

app.get('/api/loader/poll', async (c) => {
  const token = c.req.query('token');
  const place = Number(c.req.query('place'));
  const op = await c.env.DB.prepare('SELECT * FROM operators WHERE token = ?').bind(token).first();
  if (!op || !op.active) return c.json({ error: 'invalid' }, 403);
  const maps = JSON.parse(op.maps);
  const allowed = maps.length === 0 || maps.includes(place);
  const { results: messages } = await c.env.DB.prepare(
    'SELECT * FROM messages WHERE (operator_id = ? OR operator_id IS NULL) AND acked = 0'
  ).bind(op.id).all();
  const { results: commands } = await c.env.DB.prepare(
    'SELECT * FROM commands WHERE operator_id = ? AND acked = 0'
  ).bind(op.id).all();
  await c.env.DB.prepare('UPDATE operators SET last_seen = ? WHERE id = ?').bind(Date.now(), op.id).run();
  return c.json({
    active: op.active === 1,
    allowed,
    messages: messages.map(m => ({ id: m.id, body: m.body, kind: m.kind })),
    commands: commands.map(c => ({ id: c.id, cmd: c.cmd, payload: c.payload })),
  });
});

app.post('/api/loader/ack', async (c) => {
  const { token, message_ids, command_ids } = await c.req.json().catch(() => ({}));
  const op = await c.env.DB.prepare('SELECT id FROM operators WHERE token = ?').bind(token).first();
  if (!op) return c.json({ error: 'invalid' }, 403);
  if (message_ids?.length) {
    const ph = message_ids.map(() => '?').join(',');
    await c.env.DB.prepare(`UPDATE messages SET acked = 1 WHERE id IN (${ph})`).bind(...message_ids).run();
  }
  if (command_ids?.length) {
    const ph = command_ids.map(() => '?').join(',');
    await c.env.DB.prepare(`UPDATE commands SET acked = 1 WHERE id IN (${ph})`).bind(...command_ids).run();
  }
  return c.json({ ok: true });
});

export default app;
