// SPDX-License-Identifier: Apache-2.0

export const HOUR_MS = 3600000;

/**
 * In-memory per-agent write counters (hourly window + lifetime total).
 *
 * PERSISTENCE HOOK: BridgeOptions.writeCounters accepts any object with
 *   get(agentId)    -> {timestamps:number[], total:number} | Promise of same
 *   record(agentId, nowMs) -> void | Promise
 * Supply one backed by durable storage so caps survive a process restart; with
 * this default, a restart resets both counters.
 */
export function createWriteCounters() {
  /** @type {Map<string,{timestamps:number[], total:number}>} */
  const m = new Map();
  return {
    get(agentId) {
      const s = m.get(agentId);
      return s ? { timestamps: [...s.timestamps], total: s.total } : { timestamps: [], total: 0 };
    },
    record(agentId, nowMs) {
      const s = m.get(agentId) ?? { timestamps: [], total: 0 };
      s.timestamps = s.timestamps.filter((t) => t > nowMs - HOUR_MS);
      s.timestamps.push(nowMs);
      s.total += 1;
      m.set(agentId, s);
    },
  };
}
