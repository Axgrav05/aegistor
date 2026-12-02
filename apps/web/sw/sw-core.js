// SPDX-License-Identifier: UNLICENSED
// Pure service-worker decision logic (no SW globals). The build concatenates this file (with `export `
// stripped) into dist/sw.js, so use only `export const|function` declarations and no imports.

export const CACHE_PREFIX = 'aegistor-static-';
export const API_PREFIX = '/v1';

export const cacheNameFor = (hash) => `${CACHE_PREFIX}${hash}`;

/** Build file list (dist-relative, e.g. "src/app.js") -> absolute precache URL paths. Adds "/" and drops sw.js. */
export function precacheList(files) {
  const urls = new Set(['/']);
  for (const f of files) {
    const p = '/' + String(f).replace(/^\/+/, '');
    if (p === '/sw.js' || p === API_PREFIX || p.startsWith(API_PREFIX + '/')) continue;
    urls.add(p);
  }
  return [...urls].sort();
}

export function isApiPath(pathname) {
  return pathname === API_PREFIX || pathname.startsWith(API_PREFIX + '/');
}

/**
 * Fetch strategy for a request. Only the precached static set is ever answered from cache; everything
 * else (API, cross-origin, non-GET, unknown paths, anything with a query string) goes straight to the
 * network and is never stored, so user data cannot reach the cache.
 * @param {{method:string, url:string, mode?:string}} req
 * @param {string} origin this SW's origin
 * @param {Iterable<string>|Set<string>} precached absolute paths
 * @returns {{action:'bypass'}|{action:'cache-first', key:string}}
 */
export function decideFetch(req, origin, precached) {
  const bypass = { action: 'bypass' };
  if (req.method !== 'GET') return bypass;
  let u;
  try { u = new URL(req.url); } catch { return bypass; }
  if (u.origin !== origin) return bypass;
  if (isApiPath(u.pathname)) return bypass;
  const set = precached instanceof Set ? precached : new Set(precached);
  if (req.mode === 'navigate') return u.search ? bypass : { action: 'cache-first', key: '/' };
  if (u.search || !set.has(u.pathname)) return bypass;
  return { action: 'cache-first', key: u.pathname };
}

/** Only plain successful same-origin responses may be cached. */
export function shouldCache(res) {
  return !!res && res.status === 200 && res.type === 'basic';
}

/** Old versions of our own caches only; foreign caches are left alone. */
export function cachesToDelete(keys, current) {
  return keys.filter((k) => k.startsWith(CACHE_PREFIX) && k !== current);
}
