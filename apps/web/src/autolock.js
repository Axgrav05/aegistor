// SPDX-License-Identifier: UNLICENSED
// Idle auto-lock. Timer functions are injected so tests need no real time.

/**
 * @param {{timeoutMs: number, onLock: (reason: string) => void,
 *   setTimer?: (fn: () => void, ms: number) => unknown, clearTimer?: (h: unknown) => void}} o
 */
export function createAutoLock({ timeoutMs, onLock, setTimer = (f, m) => setTimeout(f, m), clearTimer = (h) => clearTimeout(h) }) {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) throw new RangeError('timeoutMs must be a positive integer');
  if (typeof onLock !== 'function') throw new TypeError('onLock required');
  let handle = null;
  let running = false;
  const clear = () => { if (handle !== null) { clearTimer(handle); handle = null; } };
  const arm = () => { clear(); handle = setTimer(() => { handle = null; fire('idle'); }, timeoutMs); };
  function fire(reason) {
    if (!running) return;
    running = false;
    clear();
    onLock(reason);
  }
  return {
    get running() { return running; },
    /** Begin counting. */
    start() { running = true; arm(); },
    /** User activity: restart the countdown. No-op when not running (activity never re-arms a locked app). */
    touch() { if (running) arm(); },
    /** Lock now (manual lock, tab hidden, pagehide). Runs onLock once. */
    lock(reason = 'manual') { fire(reason); },
    /** Cancel without locking (used when the owner already locked). */
    stop() { running = false; clear(); },
  };
}
