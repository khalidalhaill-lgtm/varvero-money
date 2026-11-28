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

const accessPage = fs.readFileSync(path.join(__dirname, 'money-access.html'), 'utf8');
function gate(error = '') {
  const errorText = error.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
  return accessPage
    .replace('<!--input-state-->', error ? 'aria-invalid="true" aria-describedby="access-error"' : '')
    .replace('<!--access-error-->', error ? '<p id="access-error" class="error" role="alert">' + errorText + '</p>' : '');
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
