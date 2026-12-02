// SPDX-License-Identifier: Apache-2.0
/**
 * Pure sliding-window rate check. The caller stores the history and supplies
 * timestamps (epoch ms) and "now"; nothing here reads the clock.
 */

/**
 * An event at time t counts while now - t < windowMs, so it stops counting
 * exactly at t + windowMs. Future timestamps are counted (conservative).
 * Input arrays are never mutated.
 *
 * @param {number[]} timestamps prior allowed events (epoch ms)
 * @param {number} now epoch ms
 * @param {{limit: number, windowMs: number}} opts
 * @returns {{allowed: boolean, count: number, retryAfterMs: number, timestamps: number[], reason?: string}}
 *   `timestamps` is the history to store: it includes `now` only when allowed.
 */
export function checkSlidingWindow(timestamps, now, { limit, windowMs } = /** @type {any} */ ({})) {
  const valid =
    Array.isArray(timestamps) &&
    timestamps.every((t) => Number.isFinite(t)) &&
    Number.isFinite(now) &&
    Number.isSafeInteger(limit) &&
    limit >= 0 &&
    Number.isFinite(windowMs) &&
    windowMs > 0;
  if (!valid) {
    return { allowed: false, count: 0, retryAfterMs: Infinity, timestamps: [], reason: 'invalid-input' };
  }
  const cutoff = now - windowMs;
  const kept = timestamps.filter((t) => t > cutoff).sort((a, b) => a - b);
  if (kept.length >= limit) {
    // Need (count - limit + 1) events to expire; the last one is kept[count - limit].
    const retryAfterMs = limit === 0 ? Infinity : kept[kept.length - limit] + windowMs - now;
    return { allowed: false, count: kept.length, retryAfterMs, timestamps: kept, reason: 'limit-reached' };
  }
  const next = [...kept, now].sort((a, b) => a - b);
  return { allowed: true, count: next.length, retryAfterMs: 0, timestamps: next };
}
