/* Serve decrypted preview files from Cache Storage. */
const CACHE = 'unlocked-v1';

self.addEventListener('install', (event) => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const scope = new URL('./', self.registration.scope);
    let path = url.pathname;
    const basePath = scope.pathname; // e.g. /repo-name/
    if (path === basePath || path === basePath.slice(0, -1)) {
      path = basePath + 'index.html';
    } else if (path.endsWith('/')) {
      path = path + 'index.html';
    }
    const lookup = new URL(path, url.origin);
    let res = await cache.match(lookup, { ignoreSearch: true });
    if (!res) res = await cache.match(req, { ignoreSearch: true });
    if (res) return res;
    return fetch(req);
  })());
});
