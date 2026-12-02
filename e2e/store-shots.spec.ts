// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// The store screenshot composer (scripts/frame-store-shots.mjs), run on the
// committed raw captures in shots/. It needs no extension and never writes
// into store/: every output goes to a temp folder. The captures themselves
// are made, and asserted against the real build, by the @store tests in
// e2e/screenshots.spec.ts.

import { test, expect } from "@playwright/test";
import { copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CANVAS, STORE_SHOTS, composeStoreShots, pngSize } from "../scripts/frame-store-shots.mjs";
import { VERDICT_STATES } from "../scripts/icon-targets.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const RAW = join(ROOT, "shots");
const tmp = (): string => mkdtempSync(join(tmpdir(), "whisper-guard-store-spec-"));

test("should compose five 1280x800 PNGs whose capture fills the panel to the bottom edge", async () => {
  // The raw captures are the slot size, or the composer would have scaled them.
  for (const s of STORE_SHOTS) {
    expect(pngSize(join(RAW, s.raw)), `${s.raw} is the size of its slot`).toEqual(s.slot);
  }
  const out = tmp();
  // The composer checks, per shot and before saving: the capture renders 1:1,
  // the panel is at least 1120 wide and ends at 800, the headline is on one
  // line, and the bottom 40 rows are not one flat colour. It throws on any.
  const done = await composeStoreShots({ rawDir: RAW, outDir: out });
  expect(done.map((d) => d.file)).toEqual(STORE_SHOTS.map((s) => s.file));
  for (const s of STORE_SHOTS) {
    expect(pngSize(join(out, s.file)), s.file).toEqual({ width: CANVAS.width, height: CANVAS.height });
  }
  expect(CANVAS).toEqual({ width: 1280, height: 800 });
});

test("should refuse a raw capture whose size does not match its slot", async () => {
  const raw = tmp();
  for (const f of readdirSync(RAW)) {
    if (f.startsWith("store-")) copyFileSync(join(RAW, f), join(raw, f));
  }
  // One pixel narrower than its slot: the IHDR width is patched, which is all
  // the size check reads, so no image library is needed to make the bad file.
  const victim = join(raw, STORE_SHOTS[0]!.raw);
  const bytes = readFileSync(victim);
  bytes.writeUInt32BE(STORE_SHOTS[0]!.slot.width - 1, 16);
  writeFileSync(victim, bytes);
  await expect(composeStoreShots({ rawDir: raw, outDir: tmp() })).rejects.toThrow(/re-run npm run store-shots/);
});

test("should draw only tiles from icons/ in the state recorded for each shot", async () => {
  const sidecar = JSON.parse(readFileSync(join(RAW, "store-shots.json"), "utf8")) as Record<string, { tile: string | null }>;
  expect(Object.keys(sidecar).sort()).toEqual(STORE_SHOTS.map((s) => s.id));
  // A drawn tile is a verdict tile or NOT CHECKED, the one an extension page carries.
  const allowed = [...VERDICT_STATES, "neutral"];
  for (const s of STORE_SHOTS) {
    const tile = sidecar[s.id]!.tile;
    if (!s.tile) {
      expect(tile, `shot ${s.id} shows no toolbar`).toBeNull();
      continue;
    }
    expect(allowed, `shot ${s.id} records a shipped tile state`).toContain(tile);
    expect(existsSync(join(ROOT, "icons", `${tile}-32.png`)), `icons/${tile}-32.png`).toBe(true);
  }
  // The recorded state is what the composer draws: an unknown state is refused.
  const raw = tmp();
  for (const f of readdirSync(RAW)) {
    if (f.startsWith("store-")) copyFileSync(join(RAW, f), join(raw, f));
  }
  sidecar["01"]!.tile = "base";
  writeFileSync(join(raw, "store-shots.json"), JSON.stringify(sidecar));
  await expect(composeStoreShots({ rawDir: raw, outDir: tmp() })).rejects.toThrow(/not a shipped verdict tile/);
});

test("should list the five in file-name order in both store files", () => {
  const listed = (file: string): string[] => {
    const text = readFileSync(join(ROOT, "store", file), "utf8");
    const section = text.slice(text.indexOf("## Screenshots"));
    const body = section.slice(0, section.indexOf("\n## ", 5) < 0 ? undefined : section.indexOf("\n## ", 5));
    return [...body.matchAll(/^(\d)\. `(\d\d-[a-z-]+\.png)`/gm)].map((m) => m[2]!);
  };
  const expected = STORE_SHOTS.map((s) => s.file);
  expect(listed("chrome-web-store.md"), "Chrome Web Store list").toEqual(expected);
  expect(listed("firefox-amo.md"), "AMO list").toEqual(expected);
  // Numbered in ascending order, and no stray numbered file in the folder.
  expect([...expected].sort()).toEqual(expected);
  const onDisk = readdirSync(join(ROOT, "store", "cws-screenshots")).filter((f) => /^\d\d-/.test(f)).sort();
  expect(onDisk).toEqual(expected);
});
