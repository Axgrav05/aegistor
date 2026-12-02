// SPDX-License-Identifier: UNLICENSED
// Service worker runtime. The build prepends sw-core.js and defines __BUILD_HASH__ / __PRECACHE__.
/* global self, caches, fetch, __BUILD_HASH__, __PRECACHE__ */
const CACHE = cacheNameFor(__BUILD_HASH__);
const PRECACHED = new Set(__PRECACHE__);

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    for (const url of __PRECACHE__) {
      const res = await fetch(new Request(url, { cache: 'reload', credentials: 'omit' }));
      if (!shouldCache(res)) throw new Error(`precache failed: ${url}`);
      await cache.put(url, res);
    }
    // No skipWaiting here: the page asks for it via the update prompt.
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    for (const k of cachesToDelete(await caches.keys(), CACHE)) await caches.delete(k);
    await self.clients.claim();
  })());
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting();
});

self.addEventListener('fetch', (event) => {
  const d = decideFetch(event.request, self.location.origin, PRECACHED);
  if (d.action !== 'cache-first') return; // browser default: network, nothing stored
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const hit = await cache.match(d.key);
    return hit || fetch(event.request);
  })());
});
