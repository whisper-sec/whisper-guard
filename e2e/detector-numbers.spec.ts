// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// The look-alike detector on names that carry a number (#199). The detector
// runs in Node here against the bundled corpus: no browser, no network.
//
// The false positive: on www.igf2026.ke the bar said "This site looks like
// o2.co.uk". The combosquat rule matched O2's two-letter token "o2" in the
// skeleton "igf2o26", because the skeleton read the 0 of the year 2026 as
// the letter o. A 0 or 1 inside a number is part of the number, not a
// stand-in for a letter, so a year never spells a brand.

import { test, expect } from "@playwright/test";
import { detect } from "../src/detector/detector";

const run = (host: string) => detect(host, false, []);

test("a year in the name is not a brand token (#199)", async () => {
  for (const host of ["www.igf2026.ke", "igf2026.ke", "expo2025.com", "summit-2027.org"]) {
    expect(await run(host), `${host} was flagged`).toBeNull();
  }
});

test("a real O2 combosquat is still caught", async () => {
  const hit = await run("o2-shop.com");
  expect(hit?.kind).toBe("combosquat");
  expect(hit?.brandDomain).toBe("o2.co.uk");
});

test("the whole-label confusable still reads 02 as o2", async () => {
  // keepNumbers is for the combosquat match only: a name that IS the brand
  // with a zero for the letter o stays a high-severity look-alike.
  const hit = await run("02.co.uk");
  expect(hit?.kind).toBe("confusable");
  expect(hit?.brandDomain).toBe("o2.co.uk");
});

test("a 0 or 1 standing in for a letter is still read as that letter", async () => {
  const okta = await run("0kta-login.com");
  expect(okta?.kind).toBe("combosquat");
  expect(okta?.brandDomain).toBe("okta.com");
  const paypal = await run("paypa1-help.com");
  expect(paypal?.kind).toBe("combosquat");
  expect(paypal?.brandDomain).toBe("paypal.com");
});
