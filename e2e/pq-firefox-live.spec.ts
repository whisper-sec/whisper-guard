// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// The Firefox live post-quantum read, driven for real and hermetically: the
// REAL src/background/pq-live.ts is bundled with esbuild as the Firefox build
// does (__FIREFOX__ = true), loaded under a fake `browser` (storage, tabs, a
// captured webRequest.onHeadersReceived listener and a getSecurityInfo stub),
// and the listener is called the way Firefox calls it. No browser, no network.
// Playwright cannot load an extension into Firefox, so the real thing is the
// manual check in the pull request.

import { test, expect } from "@playwright/test";
import { build } from "esbuild";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { PqLive } from "../src/shared/types";

const HERE = dirname(fileURLToPath(import.meta.url));
const ENTRY = join(HERE, "../src/background/pq-live.ts");
const g = globalThis as Record<string, unknown>;

interface Details {
  requestId: string;
  tabId: number;
  url: string;
  incognito?: boolean;
}
type Listener = (d: Details) => unknown;
interface Info {
  state?: string;
  tlsVersion?: string;
  keaGroupName?: string;
  certificates?: Array<{ rawDER: number[] }>;
}

interface Harness {
  fire: (d: Details) => unknown;
  /** Resolve once the last fired read has settled. */
  settle: () => Promise<void>;
  live: (tabId: number, host: string) => Promise<PqLive | null>;
  forget: (tabId: number) => void;
  session: Record<string, unknown>;
  infoCalls: Array<{ id: string; opts: unknown }>;
  info: Map<string, Info>;
  settings: { shield: boolean; postQuantum: boolean };
  /** Change a setting the way the browser reports a storage change. */
  change: (patch: Partial<{ shield: boolean; postQuantum: boolean }>) => void;
  options: { filter: unknown; extra: unknown };
}

// A minimal Ed25519 certificate (hand-built DER) so keyType and sigAlg come from rawDER.
const len = (n: number): number[] => (n < 0x80 ? [n] : [0x81, n]);
const tlv = (tag: number, body: number[]): number[] => [tag, ...len(body.length), ...body];
const seq = (...p: number[][]): number[] => tlv(0x30, p.flat());
const ED = tlv(0x06, [0x2b, 0x65, 0x70]);
const NAME = seq(tlv(0x31, seq(ED, tlv(0x0c, [0x61]))));
const CERT = seq(
  seq(tlv(0xa0, tlv(0x02, [2])), tlv(0x02, [1]), seq(ED), NAME, seq(tlv(0x17, [0x31]), tlv(0x17, [0x32])), NAME, seq(seq(ED), tlv(0x03, [0, 1, 2]))),
  seq(ED),
  tlv(0x03, [0, 9]),
);

async function load(outDir: string, opts: { shield?: boolean; postQuantum?: boolean; granted?: boolean } = {}): Promise<Harness> {
  const outfile = join(outDir, `pq-live-${Math.random().toString(36).slice(2)}.mjs`);
  await build({
    entryPoints: [ENTRY],
    bundle: true,
    format: "esm",
    platform: "node",
    outfile,
    define: { __FIREFOX__: "true" },
    logLevel: "silent",
  });
  const settings = { shield: opts.shield ?? true, postQuantum: opts.postQuantum ?? true };
  const session: Record<string, unknown> = {};
  const info = new Map<string, Info>();
  const infoCalls: Harness["infoCalls"] = [];
  const pending: Promise<unknown>[] = [];
  let listener: Listener | null = null;
  const options = { filter: null as unknown, extra: null as unknown };
  const changed: Array<(c: unknown, a: string) => void> = [];
  const storage = {
    local: { get: async (k: string) => (k === "settings" ? { settings: { ...settings } } : {}), set: async () => undefined },
    session: {
      get: async (k: string | null) => (k === null ? structuredClone(session) : { [k]: structuredClone(session[k]) }),
      set: async (o: Record<string, unknown>) => void Object.assign(session, structuredClone(o)),
      remove: async (k: string | string[]) => void [k].flat().forEach((x) => delete session[x]),
    },
    onChanged: { addListener: (cb: (c: unknown, a: string) => void) => void changed.push(cb) },
  };
  const tabs = { get: async (id: number) => ({ id, incognito: id >= 100 }) };
  const webRequest = {
    onHeadersReceived: {
      addListener: (cb: Listener, filter: unknown, extra: unknown) => {
        listener = cb;
        options.filter = filter;
        options.extra = extra;
      },
    },
    getSecurityInfo: (id: string, o: unknown) => {
      infoCalls.push({ id, opts: o });
      const p = Promise.resolve(info.get(id));
      pending.push(p);
      return p;
    },
  };
  const permissions = { contains: async () => opts.granted ?? true };
  g["chrome"] = { storage, tabs, permissions, runtime: {} };
  g["browser"] = { storage, tabs, permissions, webRequest, runtime: { getBrowserInfo: () => undefined } };
  const mod = (await import(pathToFileURL(outfile).href)) as {
    installPqLive: () => void;
    pqLiveFor: Harness["live"];
    forgetPqTab: (t: number) => void;
  };
  mod.installPqLive();
  if (!listener) throw new Error("the onHeadersReceived listener was not installed");
  const fire = listener as Listener;
  return {
    fire,
    settle: async () => {
      // The read chains a few awaits (security info, gate, tab lookup, storage write).
      await Promise.all(pending);
      for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
    },
    live: mod.pqLiveFor,
    forget: mod.forgetPqTab,
    session,
    infoCalls,
    info,
    settings,
    change: (patch) => {
      Object.assign(settings, patch);
      for (const cb of changed) cb({ settings: {} }, "local");
    },
    options,
  };
}

const d = (o: Partial<Details> & { url: string }): Details => ({ requestId: "r1", tabId: 7, incognito: false, ...o });

test("should record a post-quantum hybrid group when getSecurityInfo reports mlkem768x25519", async ({}, t) => {
  const h = await load(t.outputDir);
  h.info.set("r1", { state: "secure", tlsVersion: "TLSv1.3", keaGroupName: "mlkem768x25519", certificates: [{ rawDER: CERT }] });
  expect(h.fire(d({ url: "https://www.cloudflare.com/" }))).toEqual({});
  await h.settle();
  const rec = await h.live(7, "www.cloudflare.com");
  expect(rec).toMatchObject({ host: "www.cloudflare.com", grade: "pq-hybrid", iana: "X25519MLKEM768", tlsVersion: "TLSv1.3" });
  // keyType and sigAlg come from the raw DER of the leaf.
  expect(rec).toMatchObject({ keyType: "Ed25519", sigAlg: "Ed25519" });
  expect(h.infoCalls).toEqual([{ id: "r1", opts: { rawDER: true } }]);
  // The listener is blocking, https only, main frame only.
  expect(h.options).toEqual({ filter: { urls: ["https://*/*"], types: ["main_frame"] }, extra: ["blocking"] });
});

test("should record classical x25519", async ({}, t) => {
  const h = await load(t.outputDir);
  h.info.set("r1", { state: "secure", tlsVersion: "TLSv1.3", keaGroupName: "x25519" });
  h.fire(d({ url: "https://github.com/" }));
  await h.settle();
  expect(await h.live(7, "github.com")).toMatchObject({ grade: "classical", iana: "x25519", keyType: null });
});

test("should drop a record whose host is not the tab's current host", async ({}, t) => {
  const h = await load(t.outputDir);
  h.info.set("r1", { state: "secure", keaGroupName: "x25519" });
  h.fire(d({ url: "https://github.com/" }));
  await h.settle();
  expect(await h.live(7, "example.org")).toBeNull();
});

test("should forget a tab's record when the tab closes", async ({}, t) => {
  const h = await load(t.outputDir);
  h.info.set("r1", { state: "secure", keaGroupName: "x25519" });
  h.fire(d({ url: "https://github.com/" }));
  await h.settle();
  h.forget(7);
  await h.settle();
  expect(await h.live(7, "github.com")).toBeNull();
});

test("should write nothing to session storage for an incognito request", async ({}, t) => {
  const h = await load(t.outputDir);
  h.info.set("r1", { state: "secure", keaGroupName: "mlkem768x25519" });
  h.fire(d({ url: "https://private.example/", tabId: 101, incognito: true }));
  await h.settle();
  expect(Object.keys(h.session)).toEqual([]);
  // The live answer is still available from memory for the open panel.
  expect((await h.live(101, "private.example"))?.grade).toBe("pq-hybrid");
});

test("should mirror a normal-window record to session storage, never to local storage", async ({}, t) => {
  const h = await load(t.outputDir);
  h.info.set("r1", { state: "secure", keaGroupName: "mlkem768x25519" });
  h.fire(d({ url: "https://normal.example/" }));
  await h.settle();
  expect(Object.keys(h.session)).toEqual(["pqLive:7"]);
});

test("should record nothing with the setting or Active Shield off, and for a non-https or tab-less request", async ({}, t) => {
  const off = await load(t.outputDir, { postQuantum: false });
  off.info.set("r1", { state: "secure", keaGroupName: "x25519" });
  off.fire(d({ url: "https://github.com/" }));
  await off.settle();
  expect(await off.live(7, "github.com")).toBeNull();

  const noShield = await load(t.outputDir, { shield: false });
  noShield.info.set("r1", { state: "secure", keaGroupName: "x25519" });
  noShield.fire(d({ url: "https://github.com/" }));
  await noShield.settle();
  expect(await noShield.live(7, "github.com")).toBeNull();

  const h = await load(t.outputDir);
  h.info.set("r1", { state: "secure", keaGroupName: "x25519" });
  h.fire(d({ url: "http://github.com/" }));
  h.fire(d({ url: "https://github.com/", tabId: -1 }));
  await h.settle();
  expect(h.infoCalls).toEqual([]);
});

test("should record nothing for a connection that is not secure", async ({}, t) => {
  const h = await load(t.outputDir);
  for (const state of ["broken", "insecure", "weak"]) {
    h.info.set("r1", { state, keaGroupName: "mlkem768x25519" });
    h.fire(d({ url: "https://github.com/" }));
    await h.settle();
    expect(await h.live(7, "github.com"), state).toBeNull();
  }
  h.info.set("r1", { keaGroupName: "mlkem768x25519" });
  h.fire(d({ url: "https://github.com/" }));
  await h.settle();
  expect(await h.live(7, "github.com")).toBeNull();
});

test("should stop showing a record once Active Shield is turned off or its grant is gone", async ({}, t) => {
  const h = await load(t.outputDir);
  h.info.set("r1", { state: "secure", keaGroupName: "mlkem768x25519" });
  h.fire(d({ url: "https://github.com/" }));
  await h.settle();
  expect((await h.live(7, "github.com"))?.grade).toBe("pq-hybrid");
  h.change({ shield: false });
  expect(await h.live(7, "github.com")).toBeNull();
  await h.settle();
  expect(Object.keys(h.session)).toEqual([]);
  // Turned back on: the record from before is not this connection.
  h.change({ shield: true });
  expect(await h.live(7, "github.com")).toBeNull();

  const noGrant = await load(t.outputDir, { granted: false });
  noGrant.info.set("r1", { state: "secure", keaGroupName: "x25519" });
  noGrant.fire(d({ url: "https://github.com/" }));
  await noGrant.settle();
  expect(await noGrant.live(7, "github.com")).toBeNull();
});

test("should return at once and survive a getSecurityInfo that rejects", async ({}, t) => {
  const h = await load(t.outputDir);
  (g["browser"] as { webRequest: { getSecurityInfo: () => Promise<never> } }).webRequest.getSecurityInfo = () =>
    Promise.reject(new Error("no security info"));
  expect(h.fire(d({ url: "https://github.com/" }))).toEqual({});
  await h.settle();
  expect(await h.live(7, "github.com")).toBeNull();
});

test("should drop the earlier secure record when the next response of the tab is broken, with one harness", async ({}, t) => {
  const h = await load(t.outputDir);
  h.info.set("r1", { state: "secure", keaGroupName: "mlkem768x25519" });
  h.fire(d({ url: "https://github.com/", requestId: "r1" }));
  await h.settle();
  expect((await h.live(7, "github.com"))?.grade).toBe("pq-hybrid");
  expect(Object.keys(h.session)).toEqual(["pqLive:7"]);
  h.info.set("r2", { state: "broken", keaGroupName: "mlkem768x25519" });
  h.fire(d({ url: "https://github.com/", requestId: "r2" }));
  await h.settle();
  expect(await h.live(7, "github.com")).toBeNull();
  expect(Object.keys(h.session)).toEqual([]);
});

/** Hold r1's read until release(); every other id answers at once from the harness. */
function holdFirstRead(held: Info): () => void {
  let release!: () => void;
  const gate = new Promise<void>((res) => (release = res));
  const b = g["browser"] as { webRequest: { getSecurityInfo: (id: string, o: unknown) => Promise<unknown> } };
  const answer = b.webRequest.getSecurityInfo;
  b.webRequest.getSecurityInfo = (id, o) => (id === "r1" ? gate.then(() => held) : answer(id, o));
  return release;
}

test("should keep a newer record when an older read finishes late", async ({}, t) => {
  const h = await load(t.outputDir);
  const release = holdFirstRead({ state: "secure", keaGroupName: "x25519" });
  h.info.set("r2", { state: "secure", keaGroupName: "mlkem768x25519" });
  h.fire(d({ url: "https://github.com/", requestId: "r1" }));
  h.fire(d({ url: "https://github.com/", requestId: "r2" }));
  await h.settle();
  expect((await h.live(7, "github.com"))?.grade).toBe("pq-hybrid");
  release(); // r1 completes only now, after r2 has settled
  await h.settle();
  expect((await h.live(7, "github.com"))?.grade).toBe("pq-hybrid");
});

test("should not resurrect an older secure record when a newer response recorded nothing", async ({}, t) => {
  const h = await load(t.outputDir);
  const release = holdFirstRead({ state: "secure", keaGroupName: "mlkem768x25519" });
  h.info.set("r2", { state: "broken", keaGroupName: "mlkem768x25519" });
  h.fire(d({ url: "https://github.com/", requestId: "r1" }));
  h.fire(d({ url: "https://github.com/", requestId: "r2" }));
  await h.settle();
  expect(await h.live(7, "github.com")).toBeNull();
  release();
  await h.settle();
  expect(await h.live(7, "github.com")).toBeNull();
  expect(Object.keys(h.session)).toEqual([]);
});
