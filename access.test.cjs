'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { pack } = require('./preview-bundle.cjs');

test('mobile access returns an HTML dashboard, including for older links and limited origin information', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vm-access-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const sampleKey = 'VM-AAAA-BBBB-CCCC-DDDD-EEEE';
  const html = '<!doctype html><title>Demo dashboard</title>';
  fs.writeFileSync(path.join(dir, 'index.html'), html);
  const assets = ['app.js','money-tools.js','style.css','mark.svg','card-surface.svg','hero-lines.svg','manifest.webmanifest','app-192.png','app-512.png'];
  for (const name of assets) fs.writeFileSync(path.join(dir,name), 'test asset');
  for (const name of ['money-preview.cjs','preview-bundle.cjs','money-access.html','money-access-form.js']) {
    fs.copyFileSync(path.join(__dirname,name), path.join(dir,name));
  }
  fs.writeFileSync(path.join(dir,'money-preview.pack'), pack(dir,sampleKey));
  const handle = require(path.join(dir,'money-preview.cjs'));
  const server = http.createServer((req,res) => handle(req,res,new URL(req.url,'http://localhost').pathname));
  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;
  const oldLink = await fetch(base+'/money/unlock');
  assert.equal(oldLink.status,200);
  assert.match(oldLink.headers.get('content-type'), /text\/html/);
  assert.equal(oldLink.headers.get('referrer-policy'),'same-origin');
  const gate = await oldLink.text();
  assert.match(gate, /action="\/money\/"/);
  const token = gate.match(/name="formToken" value="([a-f0-9]+)"/)[1];
  const cookie = oldLink.headers.get('set-cookie').split(';')[0];
  const post = (route, headers, key = sampleKey) => fetch(base+route,{
    method:'POST', redirect:'manual', headers,body:new URLSearchParams({key,formToken:token})
  });
  const legacy = await post('/money/unlock', {Origin:'null','Sec-Fetch-Site':'same-origin'});
  assert.equal(legacy.status,200);
  assert.match(legacy.headers.get('content-type'),/text\/html/);
  assert.equal(await legacy.text(),html);
  const success = await post('/money/', {Origin:'null', Cookie:cookie});
  assert.equal(success.status,200);
  assert.equal(await success.text(),html);
  const session = success.headers.get('set-cookie').split(';')[0];
  const app = await fetch(base+'/money/',{headers:{Cookie:session}});
  assert.equal(await app.text(),html);
  const asset = await fetch(base+'/money/app.js',{headers:{Cookie:session}});
  assert.equal(asset.status,200);
  assert.equal((await fetch(base+'/money/app.js')).status,401);
  const denied = await post('/money/', {Origin:'https://other.invalid','Sec-Fetch-Site':'cross-site'});
  assert.equal(denied.status,403);
  assert.match(denied.headers.get('content-type'),/text\/html/);
  assert.match(await denied.text(),/id="access-error"/);
  const wrong = await post('/money/', {Origin:'null',Cookie:cookie}, 'incorrect');
  assert.equal(wrong.status,401);
  assert.match(await wrong.text(),/That key did not match/);
});
