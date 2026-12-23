// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// Offline Public Suffix List: registrable-domain (eTLD+1) extraction with
// full wildcard (*.foo) and exception (!bar.foo) rule support, from the
// vendored snapshot. No network, ever.

// The `with { type: "json" }` attribute keeps this importable BOTH ways it
// is consumed: bundled by esbuild (background/content) and loaded directly
// by Node's ESM loader (the Playwright unit spec for the decision core).
import pslData from "./psl-data.json" with { type: "json" };

const data = pslData as { rules: string[]; privateFrom: number };

const exact = new Set<string>();
const wildcard = new Set<string>();
const exception = new Set<string>();
// The rules of the list's PRIVATE section (index privateFrom on): suffixes
// a company runs and hands names out under, such as de.com, uk.net or a
// hosting platform, as opposed to the ICANN section a TLD registry runs.
const privateExact = new Set<string>();
const privateWildcard = new Set<string>();

data.rules.forEach((rule, i) => {
  const isPrivate = i >= data.privateFrom;
  if (rule.startsWith("!")) exception.add(rule.slice(1));
  else if (rule.startsWith("*.")) {
    wildcard.add(rule.slice(2));
    if (isPrivate) privateWildcard.add(rule.slice(2));
  } else {
    exact.add(rule);
    if (isPrivate) privateExact.add(rule);
  }
});

/**
 * Length in labels of the public suffix of `host`, per PSL semantics.
 * Unlisted single labels are treated as a suffix of one label (the
 * prevailing default rule "*").
 */
function suffixLabelCount(labels: string[]): number {
  let match = 1;
  for (let i = labels.length - 1; i >= 0; i--) {
    const candidate = labels.slice(i).join(".");
    if (exception.has(candidate)) {
      // An exception rule wins and is itself registrable at this depth:
      // the suffix is one label shorter than the exception.
      return labels.length - i - 1;
    }
    if (exact.has(candidate)) {
      match = Math.max(match, labels.length - i);
    }
    if (i > 0) {
      const parent = labels.slice(i).join(".");
      if (wildcard.has(parent)) {
        match = Math.max(match, labels.length - i + 1);
      }
    }
  }
  return match;
}

/**
 * The registrable domain (eTLD+1) of a lowercase hostname, or null when the
 * host IS a public suffix (or empty). "www.example.co.uk" -> "example.co.uk".
 */
export function registrableDomain(hostname: string): string | null {
  const host = hostname.replace(/\.$/, "").toLowerCase();
  if (host === "") return null;
  const labels = host.split(".");
  const suffix = suffixLabelCount(labels);
  if (labels.length <= suffix) return null;
  return labels.slice(labels.length - suffix - 1).join(".");
}

/**
 * True when `suffix` (a public suffix as splitRegistrable returns it) comes
 * from the list's PRIVATE section, by an exact rule or a wildcard: a name
 * under it is open to anyone the company serves (gov.uk.net is "gov" on
 * CentralNic's uk.net), unlike a registry suffix such as com.sg.
 */
export function isPrivateSuffix(suffix: string): boolean {
  if (privateExact.has(suffix)) return true;
  if (exact.has(suffix)) return false;
  const dot = suffix.indexOf(".");
  return dot > 0 && privateWildcard.has(suffix.slice(dot + 1));
}

/**
 * Split a registrable domain into its first label (the "SLD") and the
 * public suffix: "paypal.co.uk" -> { sld: "paypal", suffix: "co.uk" }.
 */
export function splitRegistrable(registrable: string): { sld: string; suffix: string } {
  const i = registrable.indexOf(".");
  if (i < 0) return { sld: registrable, suffix: "" };
  return { sld: registrable.slice(0, i), suffix: registrable.slice(i + 1) };
}
