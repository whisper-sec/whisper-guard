// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// e2e: THE POST-QUANTUM ROW on the popup's This site panel, on Chromium, where
// the row can only be Whisper's stored check (the live read of the connection
// is Firefox's, pinned in pq-firefox-live.spec.ts).
//
//   - the row says "Whisper's check of this site" with when it was read, never
//     "this connection";
//   - a part with no data reads "not in our data" and the row links to the console;
//   - browsing adds no lookup: the graph is asked only when the panel opens,
//     once per site for a day;
//   - the setting hides the row and the lookup;
//   - a graph that fails is "could not be read", never a grade;
//   - nothing but the hostname is asked.

import { test, expect } from "@playwright/test";
import { CONSOLE_HOST, E2ENetwork, GRAPH_READ_HOST } from "./helpers/servers";
import { launchExtension, openPopup, setKey, setSettings, visit, waitForIcon, type Extension } from "./helpers/extension";

let net: E2ENetwork;
let ext: Extension;

const FULL = "pq-full-guard-e2e.com";
const PARTIAL = "pq-partial-guard-e2e.com";
const BROWSE = ["pq-browse-a-guard-e2e.com", "pq-browse-b-guard-e2e.com", "pq-browse-c-guard-e2e.com"];
const HIDDEN = "pq-hidden-guard-e2e.com";
const BROKEN = "pq-broken-guard-e2e.com";
const CLEAN = { band: "NONE", coverage: "known-clean", label: "clean" } as const;
/** One facet of whisper.pq.readiness, in the procedure's contract "1" shape. */
const facet = (grade: string, reason: string | null = null) => ({ grade, reason });

/** The check requests that reached the graph, for one host or all. */
function pqAsks(host?: string): number {
  return net
    .requestsTo(GRAPH_READ_HOST)
    .filter((r) => r.body.includes("whisper.pq.readiness") && (host === undefined || r.body.includes(host))).length;
}

test.beforeAll(async () => {
  net = new E2ENetwork();
  await net.start();
  for (const h of [FULL, PARTIAL, HIDDEN, BROKEN, ...BROWSE]) net.setVerdict(h, CLEAN);
  net.setPqReadiness(FULL, [
    {
      certificate: { ...facet("classical"), keyType: "ECDSA P-256", keyBits: 256, sigAlg: "ecdsa-with-SHA256" },
      dnssec: facet("pq-safe"),
      tlsKex: facet("hybrid"),
      sshKex: facet("classical"),
      contractVersion: "1",
    },
  ]);
  net.setPqReadiness(PARTIAL, [
    {
      certificate: facet("classical"),
      dnssec: facet("unknown", "not_in_our_data:no_signed_with_in_our_data"),
      tlsKex: facet("hybrid"),
      contractVersion: "1",
    },
  ]);
  net.setPqReadiness(HIDDEN, [{ certificate: facet("classical") }]);
  ext = await launchExtension({ proxyPort: net.proxyPort });
});

test.afterAll(async () => {
  await ext?.close();
  await net?.stop();
});

test.beforeEach(async () => {
  net.graphMode = "mock";
  net.failQueries.clear();
  await setKey(ext, null);
  await setSettings(ext, { cloudCheck: true, postQuantum: true });
});

async function openSite(host: string) {
  const { page, tabId } = await visit(ext, `https://${host}/`);
  await waitForIcon(ext, tabId, ["benign", "unknown"]);
  const popup = await openPopup(ext, tabId);
  return { page, popup, tabId };
}

test("should label the row Whisper's check of this site with the read time", async () => {
  const { popup } = await openSite(FULL);
  const card = popup.locator("#pq-card");
  await expect(card).toBeVisible({ timeout: 20_000 });
  await expect(card.locator("#pq-head")).toHaveText(/^Whisper's check of this site · read just now$/);
  await expect(card.locator("#pq-facets li")).toHaveCount(4);
  await expect(card).toContainText("DNSSEC");
  await expect(card).toContainText("post-quantum");
  await expect(card).toContainText("ECDSA P-256, signed with ecdsa-with-SHA256");
});

test("should never say this connection on the check path", async () => {
  const { popup } = await openSite(FULL);
  await expect(popup.locator("#pq-card")).toBeVisible({ timeout: 20_000 });
  expect(await popup.locator("#pq-card").innerText()).not.toContain("this connection");
});

test("should read not in our data with the console link for a facet without data", async () => {
  const { popup, tabId } = await openSite(PARTIAL);
  const card = popup.locator("#pq-card");
  await expect(card).toBeVisible({ timeout: 20_000 });
  await expect(card.locator("#pq-facets li", { hasText: "DNSSEC" })).toContainText("not in our data");
  await expect(card.locator("#pq-facets li", { hasText: "SSH key exchange" })).toContainText("not in our data");
  net.clearLog();
  const link = card.locator("#pq-console");
  await expect(link).toBeVisible();
  const opened = ext.context.waitForEvent("page", { timeout: 20_000 });
  await link.click();
  const tab = await opened;
  // The developer console, not the endpoint-security one: the capture proxy
  // sees which host the new tab asked for.
  await expect.poll(() => net.requestsTo(CONSOLE_HOST).length, { timeout: 20_000 }).toBeGreaterThan(0);
  await tab.close().catch(() => undefined);
  expect(tabId).toBeGreaterThan(0);
});

test("should add no lookup while browsing, and ask once when the panel opens, then reuse it for the day", async () => {
  net.clearLog();
  for (const h of BROWSE) {
    net.setPqReadiness(h, [{ certificate: facet("classical") }]);
    const { page, tabId } = await visit(ext, `https://${h}/`);
    await waitForIcon(ext, tabId, ["benign", "unknown"]);
    await page.close();
  }
  expect(pqAsks()).toBe(0);

  const first = await openSite(BROWSE[0]!);
  await expect(first.popup.locator("#pq-card")).toBeVisible({ timeout: 20_000 });
  expect(pqAsks(BROWSE[0])).toBe(1);
  // The name is the only thing asked.
  const body = net.requestsTo(GRAPH_READ_HOST).find((r) => r.body.includes("whisper.pq.readiness"))!.body;
  expect(JSON.parse(body).parameters).toEqual({ h: BROWSE[0] });

  await first.popup.close();
  const again = await openPopup(ext, first.tabId);
  await expect(again.locator("#pq-card")).toBeVisible({ timeout: 20_000 });
  expect(pqAsks(BROWSE[0])).toBe(1);
});

test("should hide the row, and make no lookup, when the post-quantum setting is off", async () => {
  await setSettings(ext, { postQuantum: false });
  net.clearLog();
  const { popup } = await openSite(HIDDEN);
  await popup.locator("#chain-mount .ch-rung.ch-live").first().waitFor({ timeout: 20_000 });
  await expect(popup.locator("#pq-card")).toBeHidden();
  expect(pqAsks(HIDDEN)).toBe(0);
});

test("should make no lookup, and say the live graph check is off, when the cloud check is off", async () => {
  await setSettings(ext, { cloudCheck: false, postQuantum: true });
  net.clearLog();
  // With the cloud check off the icon stays signed-out, so there is no icon to wait for.
  const { tabId } = await visit(ext, `https://${HIDDEN}/`);
  const popup = await openPopup(ext, tabId);
  await expect(popup.locator("#pq-card")).toBeVisible({ timeout: 20_000 });
  await expect(popup.locator("#pq-main")).toContainText(/live graph check is off/i);
  expect(pqAsks(HIDDEN)).toBe(0);
});

test("should say could not be read, in amber, when the graph fails, never a grade", async () => {
  net.failQueries.add("whisper.pq.readiness");
  const { popup } = await openSite(BROKEN);
  const card = popup.locator("#pq-card");
  await expect(card).toBeVisible({ timeout: 20_000 });
  await expect(card.locator("#pq-main")).toHaveText("Whisper's check of this site could not be read.");
  await expect(card.locator("#pq-main")).toHaveClass(/amber/);
  await expect(card.locator("#pq-facets")).toBeHidden();
});
