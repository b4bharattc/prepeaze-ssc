// Serves the locked app: files are stored encrypted (data/*.bin) and decrypted here with the key lock.js saved on this device.
// Without the key every request goes to the network and only the password page is there. Opened files are kept, still
// encrypted, so they also work offline.
const LOCK = 'cf417dc41fd3f321', FILES = 'prepeaze_ssc-files';
const ROOT = new URL('./', self.location).href;
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', json: 'application/json', svg: 'image/svg+xml',
  webp: 'image/webp', png: 'image/png', jpg: 'image/jpeg', woff2: 'font/woff2', woff: 'font/woff', ttf: 'font/ttf' };
let key = null, list = null, checked = 0;

const getKey = () => key ? Promise.resolve(key) : new Promise(resolve => {
  const open = indexedDB.open('prepeaze-lock', 1);
  open.onupgradeneeded = () => open.result.createObjectStore('k');
  open.onerror = () => resolve(null);
  open.onsuccess = () => {
    const r = open.result.transaction('k', 'readonly').objectStore('k').get(LOCK);
    r.onsuccess = () => { key = r.result || null; open.result.close(); resolve(key); };
    r.onerror = () => { open.result.close(); resolve(null); };
  };
});
async function decrypt(buffer) {
  const data = new Uint8Array(buffer);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.subarray(1, 13) }, key, data.subarray(13));
  return data[0] ? new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer() : plain;
}
/** The encrypted list of files: {path: stored name}. Asked again when the app is opened, saved copy when offline. */
async function getList(fresh) {
  if (list && !(fresh && Date.now() - checked > 60000)) return list;
  const cache = await caches.open(FILES), url = ROOT + 'data/list.bin';
  let body = null;
  try {
    const r = await fetch(url, { cache: 'no-cache' });
    if (r.ok) { body = await r.arrayBuffer(); await cache.put(url, new Response(body.slice(0))).catch(() => {}); }
  } catch (x) {}
  if (!body) { const hit = await cache.match(url); if (!hit) return list; body = await hit.arrayBuffer(); }
  list = JSON.parse(new TextDecoder().decode(await decrypt(body)));
  checked = Date.now();
  return list;
}
async function serve(request) {
  const url = new URL(request.url); url.search = ''; url.hash = '';
  if (!(await getKey())) return fetch(request);
  let path = decodeURIComponent(url.href.slice(ROOT.length)) || 'index.html';
  if (path.endsWith('/')) path += 'index.html';
  // a chapter is handed only to the reader page, never as a page of its own that could be saved
  if (/^course\/.*\.html$/.test(path) && !request.headers.get('x-reader')) return request.mode === 'navigate' ? Response.redirect(`${ROOT}read.html?p=${encodeURIComponent(path)}`, 302) : new Response('', { status: 403 });
  const files = await getList(path === 'index.html');
  const name = files && files[path];
  if (!name) return fetch(request);
  const cache = await caches.open(FILES), saved = await cache.match(url.href);
  let body = saved && saved.headers.get('x-name') === name ? await saved.arrayBuffer() : null;
  if (!body) {
    const r = await fetch(`${ROOT}data/${name.slice(0, 2)}/${name}.bin`);
    if (!r.ok) return r;
    body = await r.arrayBuffer();
    await cache.put(url.href, new Response(body.slice(0), { headers: { 'x-name': name } })).catch(() => {});
  }
  return new Response(await decrypt(body), { headers: { 'Content-Type': TYPES[path.split('.').pop()] || 'application/octet-stream' } });
}
self.addEventListener('install', e => e.waitUntil(self.skipWaiting()));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  const url = e.request.url;
  if (!['GET', 'HEAD'].includes(e.request.method) || !url.startsWith(ROOT) || url.startsWith(ROOT + 'data/list.bin') || /\/(sw\.js|lock\.js|lock\.json)$/.test(url.split('?')[0])) return;
  e.respondWith(serve(e.request));
});
