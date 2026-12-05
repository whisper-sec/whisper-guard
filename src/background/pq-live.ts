// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// Firefox only: read the REAL connection of a page's main-frame response with
// webRequest.getSecurityInfo, for the popup's post-quantum row. It runs only
// with Active Shield on, and needs the two optional permissions webRequest and
// webRequestBlocking, which are requested together with the Active Shield
// grant. Everything read here stays in this browser: the key-exchange group,
// the TLS version and the leaf certificate's key and signature algorithm are
// never sent anywhere.
//
// The listener sits in the response path of every https main frame, so it does
// nothing slow: it starts getSecurityInfo, chains the handling, and returns an
// empty answer at once. It never awaits anything the response depends on.
//
// A record is kept per tab in memory. It is mirrored to session storage only
// for a normal-window tab, so a private window leaves nothing on this device.

import { ext } from "../shared/api";
import { readCertificate } from "../shared/der";
import { IS_FIREFOX } from "../shared/engine";
import { extractHostname } from "../shared/hostname";
import { classifyGroup } from "../shared/pq";
import type { PqLive } from "../shared/types";
import { shieldActive, shieldGranted } from "../shared/shield-state";
import { getSettings } from "./settings";
import { mayKeepForTab } from "./tab-store";

interface SecurityInfo {
  state?: string;
  tlsVersion?: string;
  keaGroupName?: string;
  certificates?: Array<{ rawDER?: number[] }>;
}
interface HeadersDetails {
  requestId: string;
  tabId: number;
  url: string;
  incognito?: boolean;
}
interface WebRequestApi {
  onHeadersReceived?: {
    addListener: (cb: (d: HeadersDetails) => unknown, filter: { urls: string[]; types: string[] }, extra: string[]) => void;
  };
  getSecurityInfo?: (requestId: string, options: { rawDER: boolean }) => Promise<SecurityInfo | undefined>;
}

const records = new Map<number, PqLive>();
const KEY = (tabId: number): string => `pqLive:${tabId}`;
const KEY_PREFIX = "pqLive:";
/** The newest main-frame response seen per tab; an older read that finishes late never writes or deletes over it. */
const newest = new Map<number, number>();
let counter = 0;

/** Remove every mirrored record, so none from before the gate closed can return when it opens again. */
function clearMirrored(): void {
  void (async () => {
    try {
      const all = (await ext.storage.session.get(null)) as Record<string, unknown>;
      const keys = Object.keys(all ?? {}).filter((k) => k.startsWith(KEY_PREFIX));
      if (keys.length) await ext.storage.session.remove(keys);
    } catch {
      // none
    }
  })();
}

function closeGate(): void {
  records.clear();
  newest.clear();
  clearMirrored();
}

let installed = false;
/** Whether the setting and Active Shield allow a read; null until read once. */
let gate: boolean | null = null;
let gateReady: Promise<void> | null = null;

function loadGate(): Promise<void> {
  gateReady = getSettings().then(
    (s) => {
      // "Active Shield effectively on" is the worker's own predicate: the setting and the grant together.
      return shieldGranted().then((granted) => {
        gate = s.postQuantum && shieldActive(s, granted);
        // A closed gate leaves no record to show as "This connection".
        if (!gate) closeGate();
      });
    },
    () => {
      gate = false;
      closeGate();
    },
  );
  return gateReady;
}

function record(details: HeadersDetails, api: WebRequestApi): Promise<void> {
  const host = extractHostname(details.url);
  if (!host || !details.url.startsWith("https:") || details.tabId < 0) return Promise.resolve();
  const incognito = details.incognito;
  const mine = ++counter;
  newest.set(details.tabId, mine);
  const current = (): boolean => newest.get(details.tabId) === mine;
  // A response that is not recorded replaces the tab's earlier connection: that record is no longer true.
  const drop = (): void => {
    if (!current()) return;
    records.delete(details.tabId);
    void Promise.resolve(ext.storage.session.remove(KEY(details.tabId))).catch(() => undefined);
  };
  let info: ReturnType<NonNullable<WebRequestApi["getSecurityInfo"]>>;
  try {
    info = api.getSecurityInfo!(details.requestId, { rawDER: true });
  } catch {
    // A synchronous throw must not reach the response path: nothing is recorded.
    drop();
    return Promise.resolve();
  }
  return Promise.resolve(info).then(
    async (si) => {
      // The gate is read once, then held in memory; a read that raced it waits for it here, off the response path.
      if (gate === null && gateReady) await gateReady;
      if (!gate) return;
      if (!si || typeof si !== "object") return drop();
      // Only a connection the browser itself calls secure is described; a broken,
      // insecure or overridden one records nothing, so the row falls back to Whisper's check.
      if (si.state !== "secure") return drop();
      const raw = typeof si.keaGroupName === "string" ? si.keaGroupName : "";
      if (raw === "") return drop(); // no group reported: nothing to say, nothing to guess
      const g = classifyGroup(raw);
      const leaf = si.certificates?.[0]?.rawDER;
      const cert = leaf ? readCertificate(leaf) : null;
      const rec: PqLive = {
        host,
        group: g.raw,
        grade: g.grade,
        iana: g.iana,
        tlsVersion: typeof si.tlsVersion === "string" ? si.tlsVersion : null,
        keyType: cert?.keyType ?? null,
        keyBits: cert?.keyBits ?? null,
        sigAlg: cert?.sigAlg ?? null,
        at: Date.now(),
      };
      if (!current()) return;
      records.set(details.tabId, rec);
      if (incognito === false && (await mayKeepForTab(details.tabId))) {
        // A newer response may have arrived while the tab was looked up.
        if (!current()) return;
        try {
          await ext.storage.session.set({ [KEY(details.tabId)]: rec });
        } catch {
          // memory-only is fine.
        }
      }
    },
    () => drop(),
  );
}

/**
 * Arm the listener. Call it synchronously in the worker's first turn (an event
 * page wakes only for listeners registered then) and again when a permission is
 * added: the API does not exist until the permission is granted.
 */
export function installPqLive(): void {
  if (!IS_FIREFOX || installed) return;
  const api = (ext as unknown as { webRequest?: WebRequestApi }).webRequest;
  if (!api?.onHeadersReceived || typeof api.getSecurityInfo !== "function") return;
  void loadGate();
  api.onHeadersReceived.addListener(
    (details) => {
      if (gate === false) return {};
      void record(details, api);
      return {};
    },
    { urls: ["https://*/*"], types: ["main_frame"] },
    ["blocking"],
  );
  ext.storage.onChanged?.addListener((_changes, area) => {
    if (area === "local") void loadGate();
  });
  installed = true;
}

/** The record for this tab, only when it is for the tab's current host. */
export async function pqLiveFor(tabId: number, host: string): Promise<PqLive | null> {
  // Re-read the gate: a record made while Active Shield was on is not this connection once it is off.
  await loadGate();
  if (!gate) return null;
  let rec = records.get(tabId);
  if (!rec) {
    try {
      const v = (await ext.storage.session.get(KEY(tabId)))[KEY(tabId)] as PqLive | undefined;
      if (v && typeof v === "object") rec = v;
    } catch {
      // none
    }
  }
  return rec && rec.host === host ? rec : null;
}

export function forgetPqTab(tabId: number): void {
  records.delete(tabId);
  newest.delete(tabId);
  void Promise.resolve(ext.storage.session.remove(KEY(tabId))).catch(() => undefined);
}
