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
//
// The same name on D&B's country sites, in 2.9.2: the bare dnb.com.sg (D&B
// Singapore) read as "dnb.com" worn as a subdomain, and the sites D&B's own
// country list links for Malaysia, Taiwan, Indonesia, Egypt, Ukraine and
// the Maghreb read as copies of dnb.no.
//
// The gap the other way, up to 2.9.3: only a brand's main domain was looked
// for as a subdomain disguise, so dnb.co.id.secure-login.com and
// amazon.co.uk.evil.example, wearing one of the brand's other own domains,
// got no warning.

import { test, expect } from "@playwright/test";
import corpusData from "../src/detector/corpus-data.json" with { type: "json" };
import { detect } from "../src/detector/detector";
import { isPrivateSuffix, registrableDomain, splitRegistrable } from "../src/shared/psl";
import type { Corpus } from "../src/shared/types";

const run = (host: string) => detect(host, false, []);
const corpus = corpusData as Corpus;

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

test("D&B's country sites are left alone, with and without www", async () => {
  for (const host of [
    "dnb.com.sg", "www.dnb.com.sg",
    "dnb.com.au", "www.dnb.com.au",
    "dnb.com.cn", "www.dnb.com.cn",
    "dnb.com.my", "www.dnb.com.my",
    "dnb.com.tw", "www.dnb.com.tw",
    "dnb.com.eg", "www.dnb.com.eg",
    "dnb.co.id", "www.dnb.co.id",
    "dnb.com.ua", "www.dnb.com.ua",
    "iaa-dnb.com", "www.iaa-dnb.com",
    "dnb.ai", "www.dnb.ai",
  ]) {
    expect(await run(host), `${host} was flagged`).toBeNull();
  }
});

test("look-alikes of D&B's country sites are still caught", async () => {
  for (const host of ["dnb.com.ua.evil.example", "iaa-dnb.net", "dnb-iaa.com", "dnb-indonesia.com"]) {
    expect(await run(host), `${host} was not flagged`).not.toBeNull();
  }
});

test("a brand's own label on a protected country suffix is not read as a subdomain disguise", async () => {
  for (const host of ["google.com.au", "google.com.sg", "apple.com.cn", "paypal.com.au", "microsoft.com.au"]) {
    expect(await run(host), `${host} was flagged`).toBeNull();
  }
});

test("no brand's bare label on a protected suffix is flagged as a brand-subdomain", async () => {
  const flagged: string[] = [];
  for (const brand of corpus.brands) {
    const reg = registrableDomain(brand.domain.toLowerCase()) ?? brand.domain.toLowerCase();
    const { sld } = splitRegistrable(reg);
    for (const suffix of corpus.defensiveSuffixes ?? []) {
      const host = `${sld}.${suffix}`;
      if ((await run(host))?.kind === "brand-subdomain") flagged.push(host);
    }
  }
  expect(flagged.length, `flagged: ${flagged.slice(0, 20).join(", ")}`).toBe(0);
});

test("a brand's whole domain as a name on a privately run suffix is still caught", async () => {
  // Names anyone can buy: gov on CentralNic's uk.com and uk.net, yandex and
  // mail on ru.com, web on de.com, google on com.de. These brands take any
  // TLD, so the TLD-swap rule stays quiet and this is the rule that sees it.
  for (const [host, brandDomain] of [
    ["gov.uk.com", "gov.uk"],
    ["gov.uk.net", "gov.uk"],
    ["yandex.ru.com", "yandex.ru"],
    ["mail.ru.com", "mail.ru"],
    ["web.de.com", "web.de"],
    ["google.com.de", "google.com"],
  ] as const) {
    const hit = await run(host);
    expect(hit?.kind, host).toBe("brand-subdomain");
    expect(hit?.brandDomain, host).toBe(brandDomain);
  }
});

test("the private part of the suffix list is told apart from the registry part", async () => {
  for (const s of ["uk.com", "uk.net", "ru.com", "de.com", "com.de", "eu.org", "x.run.app"]) {
    expect(isPrivateSuffix(s), s).toBe(true);
  }
  for (const s of ["com.sg", "com.au", "co.uk", "com", "de", "com.my", "run.app"]) {
    expect(isPrivateSuffix(s), s).toBe(false);
  }
});

test("a brand domain worn as a subdomain is still caught, on a country suffix too", async () => {
  for (const [host, brandDomain] of [
    ["paypal.com.evil.example", "paypal.com"],
    ["paypal.com.secure-login.com.au", "paypal.com"],
    ["dnb.com.evil.com.sg", "dnb.com"],
    ["dnb.com.sg.evil.example", "dnb.com"],
    // com.example is someone's own domain, not a public suffix, so here
    // "paypal" is a subdomain of it and "paypal.com" is a disguise.
    ["paypal.com.example", "paypal.com"],
    ["paypal.com.xyz", "paypal.com"],
    ["google.com.xyz", "google.com"],
    // The registrable label is itself a brand's label; the disguise is
    // still the brand domain in front of it.
    ["paypal.com.google.cool", "paypal.com"],
    ["paypal.com.dnb.de", "paypal.com"],
  ] as const) {
    const hit = await run(host);
    expect(hit?.kind, host).toBe("brand-subdomain");
    expect(hit?.brandDomain, host).toBe(brandDomain);
  }
});

test("a brand's own country site is not a combosquat of its own curated token", async () => {
  for (const host of [
    "mercedes-benz.de", "www.mercedes-benz.de", "www.mercedes-benz.co.uk", "www.mercedes-benz.com.au",
    "skoda-auto.co.uk", "www.skoda-auto.de",
  ]) {
    expect(await run(host), `${host} was flagged`).toBeNull();
  }
});

test("the curated token inside another name is still a combosquat", async () => {
  for (const [host, brandDomain] of [
    ["mercedes-login.com", "mercedes-benz.com"],
    ["mercedes-benz-login.com", "mercedes-benz.com"],
    ["secure-mercedes.de", "mercedes-benz.com"],
    ["skoda-login.com", "skoda-auto.com"],
  ] as const) {
    const hit = await run(host);
    expect(hit?.kind, host).toBe("combosquat");
    expect(hit?.brandDomain, host).toBe(brandDomain);
  }
  const swap = await run("mercedes-benz.xyz");
  expect(swap?.kind).toBe("tldswap");
});

test("a brand's label on an unprotected country suffix is still a TLD swap", async () => {
  const hit = await run("paypal.com.my");
  expect(hit?.kind).toBe("tldswap");
  expect(hit?.severity).toBe("high");
  expect(hit?.brandDomain).toBe("paypal.com");
});

test("a brand's other own domain worn as a subdomain is caught, and the warning names it", async () => {
  for (const [host, worn] of [
    ["dnb.co.id.secure-login.com", "dnb.co.id"],
    ["amazon.co.uk.evil.example", "amazon.co.uk"],
    ["amazon.co.jp.account-update.com", "amazon.co.jp"],
    ["hsbc.co.uk.verify-account.net", "hsbc.co.uk"],
    ["googlemail.com.evil.example", "googlemail.com"],
    ["live.com.evil.example", "live.com"],
    // It was a combosquat of amazon.com: the disguise in front is the closer
    // match, and both are the same medium nudge.
    ["amazon.co.uk.evil-amazon.com", "amazon.co.uk"],
    // The whole domain as a name on a privately run suffix, as gov.uk.net.
    ["live.com.de", "live.com"],
    ["amazon.co.uk.com", "amazon.co.uk"],
  ] as const) {
    const hit = await run(host);
    expect(hit?.kind, host).toBe("brand-subdomain");
    expect(hit?.brandDomain, host).toBe(worn);
    expect(hit?.goTo, host).toBe(`https://${worn}/`);
  }
});

test("every other own domain of every brand is caught when worn as a subdomain", async () => {
  const missed: string[] = [];
  for (const brand of corpus.brands) {
    for (const d of brand.legit ?? []) {
      // A domain that is itself a public suffix is left out: see below.
      if (registrableDomain(d) === null) continue;
      const host = `${d}.evil.example`;
      const hit = await run(host);
      if (hit?.kind !== "brand-subdomain" || !host.startsWith(`${hit.brandDomain}.`)) missed.push(host);
    }
  }
  expect(missed.length, `missed: ${missed.slice(0, 20).join(", ")}`).toBe(0);
});

test("a host a brand's main domain catches keeps that domain", async () => {
  for (const [host, brandDomain] of [
    ["dnb.com.my.evil.example", "dnb.com"],
    ["amazon.com.au.secure-login.com.au", "amazon.com"],
  ] as const) {
    const hit = await run(host);
    expect(hit?.kind, host).toBe("brand-subdomain");
    expect(hit?.brandDomain, host).toBe(brandDomain);
  }
});

test("a brand's other own domains are left alone, and so is their label on a registry suffix", async () => {
  for (const host of [
    "amazon.co.uk", "www.amazon.co.uk", "googlemail.com", "www.live.com", "login.live.com", "me.com", "www.me.com",
    // The label me on com.au and live on com.mx, not me.com or live.com
    // worn as a subdomain.
    "me.com.au", "www.me.com.au", "live.com.mx",
  ]) {
    expect(await run(host), `${host} was flagged`).toBeNull();
  }
});

test("no brand's own domain is read as a brand-subdomain disguise", async () => {
  const flagged: string[] = [];
  for (const brand of corpus.brands) {
    for (const d of [brand.domain, ...(brand.legit ?? [])]) {
      for (const host of [d, `www.${d}`]) {
        if ((await run(host))?.kind === "brand-subdomain") flagged.push(host);
      }
    }
  }
  expect(flagged.length, `flagged: ${flagged.slice(0, 20).join(", ")}`).toBe(0);
});

test("a brand's domain that is itself a public suffix is not looked for as a disguise", async () => {
  // Anyone gets a name under github.io or vercel.app, and the brand's own
  // sign-in is not there.
  for (const host of ["github.io.evil.example", "vercel.app.evil.example", "myshopify.com.evil.example"]) {
    expect((await run(host))?.kind, host).not.toBe("brand-subdomain");
  }
});
