// Serves the locked app: files are stored encrypted (data/*.bin) and decrypted here for a device that is logged in (login.js).
// Without a login every request goes to the network and only the password page is there. Opened files are kept, still
// encrypted, so they also work offline.
// One person's login, shared by the welcome page, the password page and sw.js (door.mjs puts it into each of them).
// lock.json has one slot for each person. A password opens its own slot, and the slot gives the entry key, which opens data/list.bin.
// This device keeps {slot, wrap}, so it still gets in when the entry key changes because somebody else was removed.
const LOGIN = {
  OLD: 'cf417dc41fd3f321',       // where devices of the time of one password for all keep their key; it opens the slot "old"
  store: (mode, run) => new Promise((resolve, reject) => {
    const open = indexedDB.open('prepeaze-lock', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('k');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const request = run(open.result.transaction('k', mode).objectStore('k'));
      request.onsuccess = () => { open.result.close(); resolve(request.result); };
      request.onerror = () => { open.result.close(); reject(request.error); };
    };
  }),
  get: name => LOGIN.store('readonly', s => s.get(name)),
  put: (name, value) => LOGIN.store('readwrite', s => s.put(value, name)),
  drop: name => LOGIN.store('readwrite', s => s.delete(name)),
  bytes: text => Uint8Array.from(atob(text), c => c.charCodeAt(0)),
  async me() {
    const me = await LOGIN.get('me'), old = me ? null : await LOGIN.get(LOGIN.OLD);
    return me || (old ? { slot: 'old', wrap: old } : null);
  },
  async leave() { await LOGIN.drop('me'); await LOGIN.drop(LOGIN.OLD); },
  /** {key, name} of this login, or null when its slot was taken away. */
  async open(me, lock) {
    const slot = lock.people.find(p => p.id === me.slot);
    if (!slot) return null;
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: LOGIN.bytes(slot.iv) }, me.wrap, LOGIN.bytes(slot.data));
    const { entry, name } = JSON.parse(new TextDecoder().decode(plain));
    return { name, key: await crypto.subtle.importKey('raw', LOGIN.bytes(entry), 'AES-GCM', false, ['decrypt']) };
  },
  /** Typed password -> this device is logged in. Returns null when the password is wrong. */
  async enter(typed, lock) {
    const code = (typed.toLowerCase().match(/[a-z0-9]/g) || []).join('').replace(/(.{4})(?=.)/g, '$1-');
    const slot = lock.people.find(p => p.salt && p.id === code.slice(0, 4));
    if (!slot) return null;
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(code), 'PBKDF2', false, ['deriveKey']);
    const wrap = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: LOGIN.bytes(slot.salt), iterations: lock.iterations }, base,
      { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const me = { slot: slot.id, wrap };
    try {
      const opened = await LOGIN.open(me, lock);
      await LOGIN.put('me', me); await LOGIN.drop(LOGIN.OLD);
      return opened;
    } catch (err) {
      if (err && err.name === 'OperationError') return null;
      throw err;
    }
  },
};

const FILES = 'prepeaze_ssc-files';
const ROOT = new URL('./', self.location).href, ENTRY = 'entry ' + ROOT;
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', json: 'application/json', svg: 'image/svg+xml',
  webp: 'image/webp', png: 'image/png', jpg: 'image/jpeg', woff2: 'font/woff2', woff: 'font/woff', ttf: 'font/ttf' };
let key = null, list = null, checked = 0, asking = null;

async function decrypt(buffer, by) {
  const data = new Uint8Array(buffer);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.subarray(1, 13) }, by, data.subarray(13));
  return data[0] ? new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer() : plain;
}
/** data/list.bin holds the key of the files and their list {path: stored name}. False when this entry key does not open it. */
async function openList(body, entry) {
  if (!body || !entry) return false;
  try {
    const all = JSON.parse(new TextDecoder().decode(await decrypt(body, entry)));
    key = await crypto.subtle.importKey('raw', LOGIN.bytes(all.key), 'AES-GCM', false, ['decrypt']); list = all.files;
    return true;
  } catch (x) { return false; }
}
async function ask() {
  const me = await LOGIN.me();
  if (!me) return list = null;
  const cache = await caches.open(FILES), url = ROOT + 'data/list.bin', entry = await LOGIN.get(ENTRY);
  let body = null;
  try { const r = await fetch(url, { cache: 'no-cache' }); if (r.ok) body = await r.arrayBuffer(); } catch (x) {}
  let good = await openList(body, entry);
  if (body && !good) {        // the first visit, or the entry key has changed
    let opened;
    try { opened = await LOGIN.open(me, await (await fetch(ROOT + 'lock.json', { cache: 'no-store' })).json()); } catch (x) {}
    if (opened === null) {       // this login was turned off: nothing stays readable here
      await LOGIN.drop(ENTRY); await caches.delete(FILES);
      return list = null;
    }
    if (opened && (good = await openList(body, opened.key))) await LOGIN.put(ENTRY, opened.key);
  }
  if (good) await cache.put(url, new Response(body)).catch(() => {});
  else if (!list) { const hit = await cache.match(url); if (hit) await openList(await hit.arrayBuffer(), entry); }
  checked = Date.now();
  return list;
}
/** Asked again when the app is opened, saved copy when offline. */
function getList(fresh) {
  if (list && !(fresh && Date.now() - checked > 60000)) return list;
  return asking ||= ask().finally(() => { asking = null; });
}
async function serve(request) {
  const url = new URL(request.url); url.search = ''; url.hash = '';
  let path = decodeURIComponent(url.href.slice(ROOT.length)) || 'index.html';
  if (path.endsWith('/')) path += 'index.html';
  // a chapter is handed only to the reader page, never as a page of its own that could be saved
  if (/^course\/.*\.html$/.test(path) && !request.headers.get('x-reader')) return request.mode === 'navigate' ? Response.redirect(`${ROOT}read.html?p=${encodeURIComponent(path)}`, 302) : new Response('', { status: 403 });
  const files = await getList(path === 'index.html');
  if (!files) return fetch(request);
  const name = files[path];
  if (!name) return fetch(request);
  const cache = await caches.open(FILES), saved = await cache.match(url.href);
  let body = saved && saved.headers.get('x-name') === name ? await saved.arrayBuffer() : null;
  if (!body) {
    const r = await fetch(`${ROOT}data/${name.slice(0, 2)}/${name}.bin`);
    if (!r.ok) return r;
    body = await r.arrayBuffer();
    await cache.put(url.href, new Response(body.slice(0), { headers: { 'x-name': name } })).catch(() => {});
  }
  return new Response(await decrypt(body, key), { headers: { 'Content-Type': TYPES[path.split('.').pop()] || 'application/octet-stream' } });
}
self.addEventListener('install', e => e.waitUntil(self.skipWaiting()));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  const url = e.request.url;
  if (!['GET', 'HEAD'].includes(e.request.method) || !url.startsWith(ROOT) || url.startsWith(ROOT + 'data/list.bin') || /\/(sw\.js|lock\.js|lock\.json)$/.test(url.split('?')[0])) return;
  e.respondWith(serve(e.request));
});
