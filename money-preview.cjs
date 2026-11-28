'use strict';

const { randomBytes, timingSafeEqual, createHmac } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { unpack } = require('./preview-bundle.cjs');
const cookieName = 'vm_friends_preview';
const formCookieName = '__Secure-vm_money_form';
const sessionSeconds = 60 * 60 * 24 * 7;
const sessionSecret = randomBytes(32);
const blocked = new Map();
let content;
let packed;
const mime = { '.html':'text/html; charset=utf-8', '.js':'text/javascript; charset=utf-8',
  '.css':'text/css; charset=utf-8', '.svg':'image/svg+xml', '.png':'image/png',
  '.webmanifest':'application/manifest+json' };

const accessPage = fs.readFileSync(path.join(__dirname, 'money-access.html'), 'utf8');
const accessFormScript = fs.readFileSync(path.join(__dirname, 'money-access-form.js'));
function gate(error, formToken) {
  const errorText = error.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
  return accessPage
    .replace('<!--form-token-->', formToken)
    .replace('<!--input-state-->', error ? 'aria-invalid="true" aria-describedby="access-error"' : '')
    .replace('<!--access-error-->', error ? '<p id="access-error" class="error" role="alert">' + errorText + '</p>' : '');
}
function readCookie(req, name) {
  const entry = (req.headers.cookie || '').split(';').map(c => c.trim()).find(c => c.startsWith(name+'='));
  return entry ? entry.slice(name.length+1) : '';
}
function sendHtml(req, res, status, html, headers = {}) {
  const bytes = Buffer.isBuffer(html) ? html : Buffer.from(html);
  res.writeHead(status, {...headers, 'Content-Type':mime['.html'], 'Content-Disposition':'inline', 'Content-Length':bytes.length});
  res.end(req.method === 'HEAD' ? undefined : bytes);
}
function showGate(req, res, status = 200, error = '', headers = {}) {
  let token = readCookie(req, formCookieName);
  if (!/^[a-f0-9]{48}$/.test(token)) {
    token = randomBytes(24).toString('hex');
    const cookies = headers['Set-Cookie'] ? [headers['Set-Cookie']] : [];
    headers['Set-Cookie'] = [...cookies, formCookieName+'='+token+'; Path=/money/; Secure; HttpOnly; SameSite=Strict'];
  }
  return sendHtml(req, res, status, gate(error, token), headers);
}
function isLocalForm(req, submittedToken) {
  const origin = req.headers.origin;
  const site = req.headers['sec-fetch-site'];
  if (site === 'cross-site') return false;
  const expected = 'https://'+req.headers.host;
  if (origin && origin !== 'null') return origin === expected;
  if (req.headers.referer) {
    try { return new URL(req.headers.referer).origin === expected; } catch { return false; }
  }
  if (site === 'same-origin') return true;
  // Some embedded browsers omit origin metadata. Bind the submitted form to its browser.
  const token = readCookie(req, formCookieName);
  return /^[a-f0-9]{48}$/.test(token) && token === submittedToken;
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
  if (!(req.headers['content-type']||'').startsWith('application/x-www-form-urlencoded')) {
    return showGate(req,res,415,'Please enter the access key in this form.');
  }
  const client = rateKey(req), now = Date.now();
  for (const [ip,attempt] of blocked) if (attempt.until <= now) blocked.delete(ip);
  const attempt = blocked.get(client) || {count:0,until:now+60000};
  if (attempt.count >= 15) {
    return showGate(req,res,429,'Please wait a minute before trying again.',{'Retry-After':String(Math.ceil((attempt.until-now)/1000))});
  }
  const parts=[];let length=0;
  for await (const chunk of req) {length+=chunk.length;if(length>512)return showGate(req,res,413,'The submitted key is too long.');parts.push(chunk);}
  const fields=new URLSearchParams(Buffer.concat(parts).toString());
  if (!isLocalForm(req,fields.get('formToken'))) {
    return showGate(req,res,403,'Please enter your access key again on this page.');
  }
  const key=fields.get('key');
  packed ||= fs.readFileSync(path.join(__dirname,'money-preview.pack'));
  let opened;
  try { opened = unpack(packed, key); } catch {
    attempt.count++; blocked.set(client,attempt);
    return showGate(req,res,401,'That key did not match. Please try again.');
  }
  content=opened;blocked.delete(client);
  return sendHtml(req,res,200,content.get('index.html'),{'Set-Cookie':sessionCookie()});
}
async function handle(req,res,pathname) {
  res.setHeader('Cache-Control','private, no-store');
  res.setHeader('X-Robots-Tag','noindex, nofollow, noarchive');
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Referrer-Policy','same-origin');
  res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; manifest-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
  const entry = ['/money/','/money/index.html','/money/unlock','/money/lock'].includes(pathname);
  if (req.method==='POST' && (pathname==='/money/' || pathname==='/money/unlock')) return unlock(req,res);
  if (req.method==='POST' && pathname==='/money/lock') {
    return showGate(req,res,200,'',{'Set-Cookie':cookieName+'=; Path=/money/; Max-Age=0; Secure; HttpOnly; SameSite=Lax'});
  }
  if (!['GET','HEAD'].includes(req.method)) {res.writeHead(405,{Allow:'GET, HEAD'});return res.end();}
  if (pathname==='/money') {res.writeHead(302,{Location:'/money/'});return res.end();}
  if (pathname==='/money/access-form.js') {
    res.writeHead(200,{'Content-Type':mime['.js'],'Content-Length':accessFormScript.length});
    return res.end(req.method==='HEAD'?undefined:accessFormScript);
  }
  const filename=entry?'index.html':pathname.slice('/money/'.length);
  if (!hasSession(req)) {
    if (filename!=='index.html') {res.writeHead(401);return res.end();}
    return showGate(req,res);
  }
  if (entry) return sendHtml(req,res,200,content.get('index.html'));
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
