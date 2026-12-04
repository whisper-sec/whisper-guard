// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// Manifest-shape regression guards for the permission model, split by engine.
//
//   proxy is REQUIRED on Chromium (Chrome forbids it in optional_permissions;
//   chrome.permissions.request({permissions:['proxy']}) throws synchronously,
//   which is what made the "Route traffic through Whisper" toggle a dead
//   no-op). Firefox DOES allow proxy as optional, so it stays there.
//
//   The page-link sweep and the egress route BOTH acquire host access on a
//   user gesture from optional_host_permissions (<all_urls>): no broad host
//   access is taken at install, on either engine.

import { test, expect } from "@playwright/test";
import { GRAPH_READ_HOST } from "./helpers/servers";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const load = (target: string) =>
  JSON.parse(readFileSync(resolve(HERE, `../dist/${target}/manifest.json`), "utf8"));

test("chromium: proxy is a REQUIRED permission, never optional", () => {
  const m = load("chromium");
  expect(m.permissions).toContain("proxy");
  expect(m.optional_permissions ?? []).not.toContain("proxy");
  // The rest of the egress set stays optional (Chrome grants them at runtime).
  for (const p of ["webRequest", "webRequestAuthProvider", "privacy"]) {
    expect(m.optional_permissions).toContain(p);
  }
});

test("firefox: proxy stays OPTIONAL (Firefox permits it), never required", () => {
  const m = load("firefox");
  expect(m.optional_permissions ?? []).toContain("proxy");
  expect(m.permissions).not.toContain("proxy");
});

test("both engines: activeTab + scripting present, no broad host access at install", () => {
  for (const target of ["chromium", "firefox"]) {
    const m = load(target);
    expect(m.permissions).toContain("activeTab");
    expect(m.permissions).toContain("scripting");
    // Page access (link sweep + egress) is requested on a gesture, not granted
    // at install: <all_urls> lives in optional_host_permissions only.
    expect(m.optional_host_permissions).toContain("<all_urls>");
    expect(m.host_permissions ?? []).not.toContain("<all_urls>");
  }
});

// The 2.8.0 required sets. Updating must not add a permission prompt, so these
// stay exactly as they were: the post-quantum read's two permissions are optional.
const FIREFOX_REQUIRED_2_8_0 = [
  "activeTab",
  "webNavigation",
  "storage",
  "scripting",
  "contextMenus",
  "declarativeNetRequest",
  "alarms",
  "dns",
];
const FIREFOX_HOSTS_2_8_0 = [
  `https://${GRAPH_READ_HOST}/*`,
  "https://console.whisper.security/*",
  "https://get.whisper.online/*",
  "https://nic.whisper.online/*",
  "https://rdap.whisper.online/*",
];

test("firefox: webRequest and webRequestBlocking are OPTIONAL only, and the required sets equal 2.8.0", () => {
  const m = load("firefox");
  expect(m.permissions).toEqual(FIREFOX_REQUIRED_2_8_0);
  expect(m.host_permissions).toEqual(FIREFOX_HOSTS_2_8_0);
  expect(m.optional_permissions).toEqual(expect.arrayContaining(["webRequest", "webRequestBlocking"]));
  for (const p of ["webRequest", "webRequestBlocking"]) expect(m.permissions).not.toContain(p);
});

test("the two live-read permissions are requested only through shieldRequest() and the Shield-gated popup button", () => {
  const src = (rel: string) => readFileSync(resolve(HERE, rel), "utf8");
  // Only these modules may name the pair; every request for it goes through the shared constant.
  const named: string[] = [];
  const walk = (dir: string): void => {
    for (const e of readdirSync(resolve(HERE, dir), { withFileTypes: true })) {
      const rel = `${dir}/${e.name}`;
      if (e.isDirectory()) walk(rel);
      else if (/\.ts$/.test(e.name) && /["'`]webRequestBlocking["'`]/.test(src(rel))) named.push(rel);
    }
  };
  walk("../src");
  expect(named.sort()).toEqual(["../src/shared/shield-state.ts"]);
  // The popup button requests the pair through that constant, and only offered by the row view.
  expect(src("../src/popup/popup.ts")).toContain("PQ_LIVE_PERMISSIONS");
  for (const rel of ["../src/options/options.ts", "../src/pages/firstrun.ts"]) {
    expect(src(rel)).toContain("permissions.request(shieldRequest())");
  }
});
