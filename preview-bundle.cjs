'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');

const files = ['index.html', 'app.js', 'money-tools.js', 'style.css', 'mark.svg',
  'card-surface.svg', 'hero-lines.svg', 'manifest.webmanifest', 'app-192.png', 'app-512.png'];
const magic = Buffer.from('VARVERO-MONEY-01');
function derivedKey(value) {
  const compact = String(value).trim().toUpperCase().replace(/[\s-]/g, '');
  if (!/^VM[A-Z2-7]{20}$/.test(compact)) throw new Error('Invalid preview key');
  return crypto.createHash('sha256').update('varvero-money-preview-v1:').update(compact).digest();
}
function unpack(bundle, value) {
  if (!bundle.subarray(0, magic.length).equals(magic)) throw new Error('Invalid preview bundle');
  const offset = magic.length;
  const iv = bundle.subarray(offset, offset + 12);
  const tag = bundle.subarray(offset + 12, offset + 28);
  const decrypt = crypto.createDecipheriv('aes-256-gcm', derivedKey(value), iv);
  decrypt.setAAD(magic);
  decrypt.setAuthTag(tag);
  const zipped = Buffer.concat([decrypt.update(bundle.subarray(offset + 28)), decrypt.final()]);
  const data = JSON.parse(zlib.gunzipSync(zipped));
  return new Map(files.map(name => [name, Buffer.from(data[name], 'base64')]));
}
function pack(directory, value) {
  const data = Object.fromEntries(files.map(name => [name, fs.readFileSync(path.join(directory, name)).toString('base64')]));
  const iv = crypto.randomBytes(12);
  const encrypt = crypto.createCipheriv('aes-256-gcm', derivedKey(value), iv);
  encrypt.setAAD(magic);
  const ciphertext = Buffer.concat([encrypt.update(zlib.gzipSync(JSON.stringify(data))), encrypt.final()]);
  return Buffer.concat([magic, iv, encrypt.getAuthTag(), ciphertext]);
}
module.exports = { pack, unpack };
if (require.main === module) {
  const [mode, directory = 'app', bundle = 'money-preview.pack'] = process.argv.slice(2);
  const key = fs.readFileSync(0, 'utf8').trim();
  if (mode === 'pack') {
    fs.writeFileSync(bundle, pack(directory, key));
  } else if (mode === 'unpack') {
    const content = unpack(fs.readFileSync(bundle), key);
    fs.mkdirSync(directory, { recursive: true });
    for (const [name, bytes] of content) fs.writeFileSync(path.join(directory, name), bytes);
  } else {
    throw new Error('Use pack or unpack, followed by the app directory. Supply the key through standard input.');
  }
}
