// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// Whisper's stored post-quantum check of one site, for the browsers that
// cannot read the connection themselves (Chrome, Edge, and Firefox without
// Active Shield).
//
// It runs ONLY when the popup's panel is opened, never from a navigation: the
// public tier allows a hundred graph calls an hour and browsing must not spend
// them. The hostname goes to the one graph read endpoint, as every read does,
// and nothing else. The answer is kept a day per site in memory, mirrored to
// session storage (never local storage) only for a normal-window tab, so a
// private window leaves nothing on this device.

import { ext } from "../shared/api";
import { PQ_READINESS_QUERY, PQ_TTL_MS } from "../shared/config";
import { parseReadiness } from "../shared/pq";
import type { PqReadiness } from "../shared/types";
import { GraphError, graphQuery, hasKey } from "./graph-client";
import { mayKeepForTab } from "./tab-store";

export type PqCheckResult = PqReadiness | "signin" | null;

const MIRROR_KEY = "pqCheck";
const MAX_ENTRIES = 64;

const memo = new Map<string, PqReadiness>();
const inFlight = new Map<string, Promise<PqCheckResult>>();

function fresh(r: PqReadiness | undefined): r is PqReadiness {
  return !!r && Date.now() - r.at < PQ_TTL_MS && Date.now() >= r.at;
}

async function readMirror(host: string): Promise<PqReadiness | undefined> {
  try {
    const all = (await ext.storage.session.get(MIRROR_KEY))[MIRROR_KEY] as Record<string, PqReadiness> | undefined;
    const r = all && typeof all === "object" ? all[host] : undefined;
    return r && typeof r === "object" && r.host === host ? r : undefined;
  } catch {
    return undefined;
  }
}

let mirrorWrites: Promise<unknown> = Promise.resolve();
function writeMirror(r: PqReadiness): void {
  mirrorWrites = mirrorWrites.then(async () => {
    try {
      const all = ((await ext.storage.session.get(MIRROR_KEY))[MIRROR_KEY] ?? {}) as Record<string, PqReadiness>;
      all[r.host] = r;
      const hosts = Object.keys(all).sort((a, b) => all[a]!.at - all[b]!.at);
      for (const h of hosts.slice(0, Math.max(0, hosts.length - MAX_ENTRIES))) delete all[h];
      await ext.storage.session.set({ [MIRROR_KEY]: all });
    } catch {
      // session storage unavailable: memory-only is fine.
    }
  });
}

function evict(): void {
  while (memo.size > MAX_ENTRIES) {
    const oldest = memo.keys().next();
    if (oldest.done) return;
    memo.delete(oldest.value);
  }
}

async function fetchCheck(host: string, keep: boolean): Promise<PqCheckResult> {
  try {
    const rows = await graphQuery(PQ_READINESS_QUERY, { h: host });
    const r = parseReadiness(host, rows, Date.now());
    memo.set(host, r);
    evict();
    if (keep) writeMirror(r);
    return r;
  } catch (e) {
    // The graph wants a key and this reader has none: the row says so. Any
    // other failure is "could not be read", never a grade.
    if (e instanceof GraphError && (e.reason === "auth" || e.reason === "nokey") && !(await hasKey())) return "signin";
    return null;
  }
}

/**
 * The stored check for a host. `tabId` is the tab the panel was opened on: it
 * decides whether the answer may be mirrored to session storage.
 */
export async function pqCheckFor(host: string, tabId: number): Promise<PqCheckResult> {
  const h = host.toLowerCase();
  const hit = memo.get(h);
  if (fresh(hit)) return hit;
  const keep = await mayKeepForTab(tabId);
  if (keep) {
    const stored = await readMirror(h);
    if (fresh(stored)) {
      memo.set(h, stored);
      return stored;
    }
  }
  const running = inFlight.get(h);
  if (running) return running;
  const p = fetchCheck(h, keep).finally(() => inFlight.delete(h));
  inFlight.set(h, p);
  return p;
}

/** Drop the memo (tests, and sign-in, where the tier changes). */
export function resetPqCheck(): void {
  memo.clear();
}
