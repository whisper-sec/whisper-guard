// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// The look-alike detector on two real companies that share a name. The
// detector runs in Node here against the bundled corpus: no browser, no
// network.
//
// The false positive: on smallbusiness.dnb.com the bar said "This site looks
// like dnb.no". dnb.com is Dun & Bradstreet and dnb.no is DNB Bank, but only
// the bank was in the corpus, so the TLD-swap rule read dnb.com as a copy.

import { test, expect } from "@playwright/test";
import { detect } from "../src/detector/detector";

const run = (host: string) => detect(host, false, []);

test("Dun & Bradstreet and DNB Bank are each left alone", async () => {
  for (const host of ["dnb.com", "www.dnb.com", "smallbusiness.dnb.com", "dnb.no", "www.dnb.no"]) {
    expect(await run(host), `${host} was flagged`).toBeNull();
  }
});

test("the shared name on another suffix is still a TLD swap", async () => {
  for (const host of ["dnb.xyz", "dnb.top"]) {
    const hit = await run(host);
    expect(hit?.kind, host).toBe("tldswap");
    expect(hit?.severity, host).toBe("high");
  }
});

test("DNB Bank combosquats are still caught", async () => {
  const hit = await run("dnb-login.com");
  expect(hit?.kind).toBe("combosquat");
  expect(hit?.brandDomain).toBe("dnb.no");
});

test("dnb.com used as a subdomain of another site is caught", async () => {
  const hit = await run("dnb.com.account-check.xyz");
  expect(hit?.kind).toBe("brand-subdomain");
  expect(hit?.brandDomain).toBe("dnb.com");
});
