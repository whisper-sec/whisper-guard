// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// Refresh the vendored Public Suffix List snapshot (src/shared/psl-data.json).
// The snapshot is checked in so the build is fully offline; run this script
// deliberately when you want a newer list, then commit the diff.
//
// The list itself is maintained by Mozilla and the PSL community and is
// distributed under the Mozilla Public License 2.0 (see NOTICE).

import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "shared", "psl-data.json");
const URL = "https://publicsuffix.org/list/public_suffix_list.dat";

const res = await fetch(URL);
if (!res.ok) {
  console.error(`fetch-psl: ${URL} returned HTTP ${res.status}`);
  process.exit(1);
}
const raw = await res.text();

// privateFrom is the index of the first rule in the list's PRIVATE section:
// suffixes a company runs (de.com, uk.net, hosting platforms), where anyone
// can get a name, as opposed to the ICANN section a TLD registry runs. The
// look-alike detector needs the difference (src/shared/psl.ts).
const rules = [];
let privateFrom = -1;
for (const line of raw.split("\n")) {
  const t = line.trim();
  if (t.includes("===BEGIN PRIVATE DOMAINS===")) privateFrom = rules.length;
  if (t === "" || t.startsWith("//")) continue;
  rules.push(t.toLowerCase());
}
if (privateFrom <= 0 || privateFrom >= rules.length) {
  console.error("fetch-psl: no BEGIN PRIVATE DOMAINS marker found; the list format changed");
  process.exit(1);
}

const snapshot = {
  source: URL,
  license: "MPL-2.0",
  fetched: new Date().toISOString().slice(0, 10),
  privateFrom,
  rules,
};
writeFileSync(OUT, JSON.stringify(snapshot));
console.log(`fetch-psl: wrote ${rules.length} rules to ${OUT}`);
