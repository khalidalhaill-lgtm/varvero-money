'use strict';

const { randomBytes, timingSafeEqual, createHmac } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { unpack } = require('./preview-bundle.cjs');
const cookieName = 'vm_friends_preview';
const sessionSeconds = 60 * 60 * 24 * 7;
const sessionSecret = randomBytes(32);
const blocked = new Map();
let content;
let packed;
const mime = { '.html':'text/html; charset=utf-8', '.js':'text/javascript; charset=utf-8',
  '.css':'text/css; charset=utf-8', '.svg':'image/svg+xml', '.png':'image/png',
  '.webmanifest':'application/manifest+json' };

function gate(error = '') {
  return `<!doctype html><html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#103e34"><meta name="robots" content="noindex,nofollow"><title>Friends preview · VARVERO Money</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100svh;display:grid;place-items:center;background:#f1f5ec;color:#153e32;font:16px/1.5 system-ui,-apple-system,sans-serif;padding:18px}main{width:min(100%,430px);background:#fff;border:1px solid #dce5d9;border-radius:23px;overflow:hidden;box-shadow:0 16px 55px #173e2510}header{background:#103e34;color:white;padding:28px 30px 30px}.brand{display:flex;align-items:center;gap:9px;color:#e0f79e;font-weight:760;font-size:18px;letter-spacing:-.6px}.brand svg{height:27px;width:27px}.brand small{color:#ebf3e5;font-weight:450;font-size:15px}h1{margin:28px 0 0;font-size:34px;line-height:1.15;letter-spacing:-1.5px;font-weight:590}form{padding:25px 30px 30px}label{display:block;font-size:13px;font-weight:650}input{width:100%;font:inherit;border:1px solid #c1cfbf;border-radius:9px;margin:7px 0 0;padding:12px 13px;background:#fafcf8;color:#103e34}input:focus-visible,button:focus-visible{outline:3px solid #79a580;outline-offset:2px}button{border:0;padding:13px;background:#d9f49b;color:#123e31;font:650 15px system-ui;border-radius:9px;width:100%;cursor:pointer;margin-top:18px}p{font-size:13px;color:#55665b;line-height:1.6;margin:0 0 18px}.error{color:#993e32;margin:8px 0 0}.note{margin:16px 0 0;font-size:12px;text-align:center}
</style></head><body><main><header><div class="brand"><svg viewBox="0 0 64 64" fill="currentColor" aria-hidden="true"><path d="m8 17 14 1 11 20-7 11zm28 2 18-5-21 36-4-10z"/></svg>VARVERO <small>Money</small></div><h1>Friends preview</h1></header><form method="post" action="/money/unlock"><p>Enter the access key Khalid shared with you to explore the banking demo.</p><label for="key">Access key</label><input id="key" name="key" type="password" autocomplete="off" autocapitalize="characters" spellcheck="false" required maxlength="60">${error ? '<p class="error" role="alert">'+error+'</p>' : ''}<button>Open demo</button><p class="note">All balances and payments are simulated.</p></form></main></body></html>`;
}
function signature(payload) {
  return createHmac('sha256', sessionSecret).update(payload).digest('base64url');
}
function sessionCookie() {
  const payload = Math.floor(Date.now()/1000) + sessionSeconds + '.' + randomBytes(16).toString('hex');
  return cookieName+'='+payload+'.'+signature(payload)+'; Path=/money/; Max-Age='+sessionSeconds+'; Secure; HttpOnly; SameSite=Lax';
}
function hasSession(req) {
  const part = (req.headers.cookie || '').split(';').map(c=>c.trim()).find(c=>c.startsWith(cookieName+'='));
  if (!part || !content) return false;
  const match = /^(\d{10,12})\.([a-f0-9]{32})\.([A-Za-z0-9_-]{43})$/.exec(part.slice(cookieName.length+1));
  if (!match || Number(match[1]) <= Date.now()/1000) return false;
  return timingSafeEqual(Buffer.from(match[3]),Buffer.from(signature(match[1]+'.'+match[2])));
}
function rateKey(req) {
  const chain = String(req.headers['x-forwarded-for'] || '').split(',').map(s=>s.trim()).filter(Boolean);
  return chain.at(-1) || req.socket.remoteAddress || 'unknown';
}
async function unlock(req, res) {
  if (req.headers.origin && req.headers.origin !== 'https://'+req.headers.host) {
    res.writeHead(403); return res.end();
  }
  if (!(req.headers['content-type']||'').startsWith('application/x-www-form-urlencoded')) {res.writeHead(415);return res.end();}
  const client = rateKey(req), now = Date.now();
  for (const [ip,attempt] of blocked) if (attempt.until <= now) blocked.delete(ip);
  const attempt = blocked.get(client) || {count:0,until:now+60000};
  if (attempt.count >= 15) {
    res.writeHead(429,{'Content-Type':mime['.html'],'Retry-After':String(Math.ceil((attempt.until-now)/1000))});
    return res.end(gate('Please wait a minute before trying again.'));
  }
  const parts=[];let length=0;
  for await (const chunk of req) {length+=chunk.length;if(length>512){res.writeHead(413);return res.end();}parts.push(chunk);}
  const key=new URLSearchParams(Buffer.concat(parts).toString()).get('key');
  packed ||= fs.readFileSync(path.join(__dirname,'money-preview.pack'));
  let opened;
  try { opened = unpack(packed, key); } catch {
    attempt.count++; blocked.set(client,attempt);
    res.writeHead(401,{'Content-Type':mime['.html']});return res.end(gate('That key did not match. Please try again.'));
  }
  content=opened;blocked.delete(client);
  res.writeHead(303,{'Set-Cookie':sessionCookie(),Location:'/money/'});res.end();
}
async function handle(req,res,pathname) {
  res.setHeader('Cache-Control','private, no-store');
  res.setHeader('X-Robots-Tag','noindex, nofollow, noarchive');
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; manifest-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
  if (req.method==='POST' && pathname==='/money/unlock') return unlock(req,res);
  if (req.method==='POST' && pathname==='/money/lock') {
    res.writeHead(303,{Location:'/money/','Set-Cookie':cookieName+'=; Path=/money/; Max-Age=0; Secure; HttpOnly; SameSite=Lax'});return res.end();
  }
  if (!['GET','HEAD'].includes(req.method)) {res.writeHead(405,{Allow:'GET, HEAD'});return res.end();}
  if (pathname==='/money') {res.writeHead(302,{Location:'/money/'});return res.end();}
  const filename=pathname.slice('/money/'.length)||'index.html';
  if (!hasSession(req)) {
    if (filename!=='index.html') {res.writeHead(401);return res.end();}
    res.writeHead(200,{'Content-Type':mime['.html']});return res.end(req.method==='HEAD'?undefined:gate());
  }
  const bytes=content.get(filename);
  if(!bytes){res.writeHead(404);return res.end();}
  res.writeHead(200,{'Content-Type':mime[path.extname(filename)],'Content-Length':bytes.length});
  res.end(req.method==='HEAD'?undefined:bytes);
}
module.exports=handle;
if(require.main===module) {
  require('node:http').createServer(async(req,res)=>{
    try {const p=new URL(req.url,'http://localhost').pathname;if(p==='/'){res.writeHead(302,{Location:'/money/'});return res.end();}
      if(p==='/money'||p.startsWith('/money/'))return await handle(req,res,p);
      res.writeHead(404);res.end();}catch{if(!res.headersSent)res.writeHead(500);res.end();}
  }).listen(Number(process.env.PORT||3000));
}
