/* Previous preview builds used a service worker to serve decrypted files.
   That path broke Web Audio on iPhone; new builds use a blob iframe instead.
   This file unregisters itself if an old client still has it installed. */
self.addEventListener('install', (e) => self.skipWaiting());
self.addEventListener('activate', (e) => {
  e.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.map((k) => caches.delete(k)));
    await self.registration.unregister();
    const clients = await self.clients.matchAll();
    clients.forEach((c) => { try { c.navigate(c.url); } catch (err) {} });
  })());
});
