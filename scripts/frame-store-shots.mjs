// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// Compose the five store screenshots, full bleed, from real captures of the
// built extension:
//
//   shots/store-0N-<name>.png  ->  store/cws-screenshots/0N-<name>.png
//
// Each capture is made by e2e/screenshots.spec.ts (tests tagged @store) at
// exactly the size of its slot here, so nothing is scaled: the capture is laid
// into the 1280x800 canvas at 1:1 under a headline. Where a toolbar is shown,
// the tile is the shipped icons/<state>-32.png in the state Guard actually set
// during the capture (shots/store-shots.json), never a drawn one.
//
// Usage: node scripts/frame-store-shots.mjs [--out DIR]
//        npm run store-shots     (rebuilds, re-captures, then frames)
//
// This used to run python3 + Pillow, and shrank page-scale captures onto a
// gradient canvas. It now composes in Playwright's Chromium, which the e2e
// suite already needs: the frame uses the same Lato and JetBrains Mono files
// the extension ships (assets/fonts, never a font CDN), and there is no
// separate local prerequisite and no new dependency.
//
// Every output is checked before it is written, and any failed check exits
// non-zero: a store image that is wrongly sized, scaled, wrapped or empty at
// the bottom is a public asset, and nobody looks at the result by default.

import { chromium } from "@playwright/test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { VERDICT_STATES } from "./icon-targets.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

export const CANVAS = Object.freeze({ width: 1280, height: 800 });

/** The window layout: a 1120px panel running off the bottom edge under a 44px browser bar. */
const PANEL_W = 1120;
const BAR_H = 44;
/** The popup layout: the popup, captured at device scale 2, runs to every edge on the right. */
const POPUP_SLOT = Object.freeze({ width: 800, height: 800 });
const WINDOW_SLOT = Object.freeze({ width: PANEL_W, height: 580 });
const HEAD_H = CANVAS.height - BAR_H - WINDOW_SLOT.height;

/**
 * The five, in listing order. `slot` is the exact pixel size of the raw
 * capture. `tile` says whether a toolbar tile is drawn in the browser bar.
 * `accent` is the colour of the second half of the headline.
 */
export const STORE_SHOTS = Object.freeze([
  {
    id: "01",
    file: "01-phishing-stopped.png",
    raw: "store-01-phishing-stopped.png",
    layout: "window",
    headline: ["Phishing site? ", "Stopped before you type."],
    sub: "With Active Shield on, a listed phishing site is stopped before anything loads.",
    slot: WINDOW_SLOT,
    tile: true,
    accent: "#f87171",
  },
  {
    id: "02",
    file: "02-lookalike-caught.png",
    raw: "store-02-lookalike-caught.png",
    layout: "window",
    headline: ["Look-alike site? ", "Sent to the real one."],
    sub: "With Active Shield on, a banner names the brand a site imitates and offers the real address.",
    slot: WINDOW_SLOT,
    tile: true,
    accent: "#fbbf24",
  },
  {
    id: "03",
    file: "03-dangerous-click-held.png",
    raw: "store-03-dangerous-click-held.png",
    layout: "window",
    headline: ["Dangerous link? ", "Held before it opens."],
    sub: "With Active Shield on, Guard holds the click. Nothing is contacted until you choose.",
    slot: WINDOW_SLOT,
    tile: true,
    accent: "#a98bff",
  },
  {
    id: "04",
    file: "04-verdict-and-evidence.png",
    raw: "store-04-verdict-and-evidence.png",
    layout: "popup",
    headline: ["Every site gets a verdict, ", "with the evidence."],
    sub: "The popup shows the verdict and the facts behind the name.",
    slot: POPUP_SLOT,
    tile: false,
    accent: "#34d399",
  },
  {
    id: "05",
    file: "05-private-by-design.png",
    raw: "store-05-private-by-design.png",
    layout: "window",
    headline: ["Only a site’s name is sent. ", "Never the page."],
    sub: "Settings lists every place anything can leave your browser.",
    slot: WINDOW_SLOT,
    tile: false,
    accent: "#a98bff",
  },
]);

/** The tiles a capture may record: the verdict tiles, and NOT CHECKED, which an extension page (the stop page) carries. */
const TILE_STATES = [...VERDICT_STATES, "neutral"];

// The frame's faces get family names no machine has installed, so the frame
// always renders from these files and an installed Lato or JetBrains Mono can
// neither stand in for them nor make the font check pass on one machine only.
const SANS = "Store Frame Lato";
const MONO = "Store Frame Mono";
const FONTS = [
  [SANS, 400, "lato-latin-400-normal.woff2"],
  [SANS, 700, "lato-latin-700-normal.woff2"],
  [SANS, 900, "lato-latin-900-normal.woff2"],
  [MONO, 400, "jetbrains-mono-latin-400-normal.woff2"],
  [MONO, 700, "jetbrains-mono-latin-700-normal.woff2"],
];

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const fileUrl = (p) => pathToFileURL(p).href;

/** Width and height from a PNG's IHDR chunk. */
export function pngSize(path) {
  const b = readFileSync(path);
  if (b.length < 24 || b.toString("latin1", 1, 4) !== "PNG") throw new Error(`${path} is not a PNG`);
  return { width: b.readUInt32BE(16), height: b.readUInt32BE(20) };
}

const BG = "radial-gradient(ellipse at 50% 0%, #3a1f80 0%, #180b3a 40%, #06060c 75%)";

function css() {
  const faces = FONTS.map(
    ([fam, w, f]) =>
      `@font-face{font-family:"${fam}";font-weight:${w};src:url("${fileUrl(join(ROOT, "assets", "fonts", f))}") format("woff2")}`,
  ).join("");
  return `${faces}
*{box-sizing:border-box}
html,body{margin:0;width:${CANVAS.width}px;height:${CANVAS.height}px;overflow:hidden;background:#06060c}
#canvas{position:relative;width:${CANVAS.width}px;height:${CANVAS.height}px;overflow:hidden;background:${BG};color:#eeeef0;font-family:"${SANS}","Helvetica Neue",Arial,sans-serif}
h1{margin:0;font-weight:900;letter-spacing:-0.02em}
.sub{margin:0;color:#c9c4dd}
#head{position:absolute;left:0;right:0;top:0;height:${HEAD_H}px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;text-align:center;padding:0 40px}
#head h1{font-size:50px;line-height:1.05;white-space:nowrap}
#head .sub{font-size:20px}
#panel{position:absolute;left:${(CANVAS.width - PANEL_W) / 2}px;top:${HEAD_H}px;width:${PANEL_W}px;bottom:0;border-radius:14px 14px 0 0;overflow:hidden;box-shadow:0 0 0 1px rgba(255,255,255,0.14),0 -10px 80px rgba(122,92,224,0.35);background:#010103}
#bar{height:${BAR_H}px;background:#24242e;display:flex;align-items:center;gap:12px;padding:0 14px}
.dots{display:flex;gap:7px}.dots i{width:11px;height:11px;border-radius:50%;background:#5f5f70}
.pill{flex:1;height:28px;border-radius:999px;background:#1a1a22;display:flex;align-items:center;padding:0 14px;font-family:"${MONO}",monospace;font-size:13px;color:#d8d8e4;white-space:nowrap;overflow:hidden}
.pill.malicious{color:#f87171}.pill.suspicious{color:#fbbf24}
#tile{width:32px;height:32px;display:block}
#cap{display:block}
#left{position:absolute;left:0;top:0;width:${CANVAS.width - POPUP_SLOT.width}px;height:${CANVAS.height}px;display:flex;flex-direction:column;justify-content:center;gap:16px;padding:0 48px 0 64px}
#left h1{font-size:44px;line-height:1.08}
#left .sub{font-size:19px;line-height:1.4}
#popup{position:absolute;right:0;top:0;width:${POPUP_SLOT.width}px;height:${POPUP_SLOT.height}px;box-shadow:-1px 0 0 rgba(255,255,255,0.14),-10px 0 80px rgba(122,92,224,0.35);background:#010103}
#popup img{display:block}`;
}

function html(shot, rawUrl, tile, address) {
  const [plain, accent] = shot.headline;
  const h1 = `<h1>${esc(plain)}<span id="accent" style="color:${shot.accent}">${esc(accent)}</span></h1>`;
  const sub = `<p class="sub">${esc(shot.sub)}</p>`;
  if (shot.layout === "popup") {
    return `<!doctype html><meta charset="utf-8"><style>${css()}</style>
<div id="canvas"><div id="left">${h1}${sub}</div><div id="popup"><img id="cap" src="${rawUrl}" alt=""></div></div>`;
  }
  const tileHtml = tile ? `<img id="tile" src="${fileUrl(join(ROOT, "icons", `${tile}-32.png`))}" alt="Whisper Guard toolbar tile">` : "";
  const cls = tile === "malicious" || tile === "suspicious" ? ` ${tile}` : "";
  return `<!doctype html><meta charset="utf-8"><style>${css()}</style>
<div id="canvas"><div id="head">${h1}${sub}</div>
<div id="panel"><div id="bar"><span class="dots"><i></i><i></i><i></i></span><span class="pill${cls}">${esc(address)}</span>${tileHtml}</div>
<img id="cap" src="${rawUrl}" alt=""></div></div>`;
}

/** The sidecar the capture run writes: the tile state Guard set and the address to draw, per shot. */
function readSidecar(rawDir) {
  const p = join(rawDir, "store-shots.json");
  if (!existsSync(p)) throw new Error(`missing ${p}: re-run npm run store-shots`);
  return JSON.parse(readFileSync(p, "utf8"));
}

/** In-page checks on the laid-out frame. Returns a list of failures. */
async function checkLayout(page, shot, tile) {
  return page.evaluate(
    async ({ shot, tile, canvas, fonts }) => {
      const fails = [];
      const r = (el) => el.getBoundingClientRect();
      // A face loads only when something on the page uses it, and the popup
      // layout has no monospace text, so load every face before checking it.
      const specs = fonts.map(([fam, w]) => `${w} 16px "${fam}"`);
      await Promise.all(specs.map((spec) => document.fonts.load(spec).catch(() => [])));
      for (const spec of specs) {
        if (!document.fonts.check(spec)) fails.push(`font not loaded: ${spec}`);
      }
      const img = document.getElementById("cap");
      if (!img.complete || img.naturalWidth === 0) fails.push("the capture did not load");
      const ir = r(img);
      if (Math.round(ir.width) !== img.naturalWidth || Math.round(ir.height) !== img.naturalHeight) {
        fails.push(`(b) the capture renders at ${ir.width}x${ir.height}, natural size is ${img.naturalWidth}x${img.naturalHeight}`);
      }
      if (shot.layout === "window") {
        const panel = r(document.getElementById("panel"));
        if (panel.width < 1120 || Math.round(panel.bottom) !== canvas.height) {
          fails.push(`(c) the panel is ${panel.width} wide and ends at ${panel.bottom}, want >= 1120 and ${canvas.height}`);
        }
        if (Math.round(ir.bottom) !== canvas.height) fails.push(`(c) the capture ends at ${ir.bottom}, want ${canvas.height}`);
        const head = document.getElementById("head");
        const h1 = head.querySelector("h1");
        // The line count cannot fail under nowrap (the box stays one line); the width check below is what catches overflow.
        const lines = Math.round(r(h1).height / parseFloat(getComputedStyle(h1).lineHeight));
        if (lines !== 1) fails.push(`(d) the headline runs to ${lines} lines`);
        if (r(h1).width > canvas.width - 80) fails.push(`(d) the headline is ${r(h1).width}px wide`);
        if (r(head).bottom > r(document.getElementById("panel")).top + 0.5) fails.push("(d) the headline box overflows into the panel");
      } else {
        if (Math.round(ir.right) !== canvas.width || Math.round(ir.bottom) !== canvas.height || Math.round(ir.top) !== 0) {
          fails.push(`(c) the popup capture does not run to the top, right and bottom edges (${ir.top}, ${ir.right}, ${ir.bottom})`);
        }
        const left = document.getElementById("left");
        if (left.scrollHeight > left.clientHeight || left.scrollWidth > left.clientWidth) fails.push("(d) the headline column overflows");
      }
      if (tile) {
        const t = document.getElementById("tile");
        if (!t || t.naturalWidth !== 32 || Math.round(r(t).width) !== 32) fails.push("the toolbar tile is not drawn 1:1 at 32px");
      }
      return fails;
    },
    { shot, tile, canvas: CANVAS, fonts: FONTS },
  );
}

/** (f): the bottom 40 rows across the capture are not one flat colour. Decoded in-page from the saved bytes. */
async function bottomIsNotFlat(page, bytes, x0, x1) {
  const dataUrl = `data:image/png;base64,${bytes.toString("base64")}`;
  return page.evaluate(
    async ({ dataUrl, x0, x1, h }) => {
      const img = new Image();
      img.src = dataUrl;
      await img.decode();
      const c = document.createElement("canvas");
      c.width = img.naturalWidth;
      c.height = img.naturalHeight;
      const ctx = c.getContext("2d");
      ctx.drawImage(img, 0, 0);
      const d = ctx.getImageData(x0, h - 40, x1 - x0, 40).data;
      const seen = new Set();
      for (let i = 0; i < d.length; i += 4) {
        seen.add((d[i] << 16) | (d[i + 1] << 8) | d[i + 2]);
        if (seen.size > 8) return true;
      }
      return false;
    },
    { dataUrl, x0, x1, h: CANVAS.height },
  );
}

/**
 * Compose all five. `rawDir` holds store-0N-*.png and store-shots.json;
 * `outDir` receives 0N-*.png. Throws on the first failed check, naming the shot.
 */
export async function composeStoreShots({ rawDir, outDir }) {
  const sidecar = readSidecar(rawDir);
  mkdirSync(outDir, { recursive: true });
  const work = mkdtempSync(join(tmpdir(), "whisper-guard-frame-"));
  const browser = await chromium.launch();
  const done = [];
  try {
    const page = await browser.newPage({ viewport: { width: CANVAS.width, height: CANVAS.height }, deviceScaleFactor: 1 });
    for (const shot of STORE_SHOTS) {
      const rawPath = join(rawDir, shot.raw);
      if (!existsSync(rawPath)) throw new Error(`${shot.id}: missing ${shot.raw}: re-run npm run store-shots`);
      const size = pngSize(rawPath);
      if (size.width !== shot.slot.width || size.height !== shot.slot.height) {
        throw new Error(
          `${shot.id}: ${shot.raw} is ${size.width}x${size.height}, its slot is ${shot.slot.width}x${shot.slot.height}: re-run npm run store-shots`,
        );
      }
      const meta = sidecar[shot.id] ?? {};
      let tile = null;
      if (shot.tile) {
        tile = meta.tile;
        if (!TILE_STATES.includes(tile) || !existsSync(join(ROOT, "icons", `${tile}-32.png`))) {
          throw new Error(`${shot.id}: the recorded tile state "${tile}" is not a shipped verdict tile: re-run npm run store-shots`);
        }
      }
      const page0 = join(work, `${shot.id}.html`);
      writeFileSync(page0, html(shot, fileUrl(rawPath), tile, meta.address ?? ""));
      await page.goto(fileUrl(page0));
      const fails = await checkLayout(page, shot, tile);
      if (fails.length) throw new Error(`${shot.id}: ${fails.join("; ")}`);
      const bytes = await page.screenshot({ type: "png", clip: { x: 0, y: 0, width: CANVAS.width, height: CANVAS.height } });
      const out = join(outDir, shot.file);
      writeFileSync(out, bytes);
      const got = pngSize(out);
      if (got.width !== CANVAS.width || got.height !== CANVAS.height) {
        throw new Error(`${shot.id}: (e) saved ${got.width}x${got.height}, want ${CANVAS.width}x${CANVAS.height}`);
      }
      const x0 = shot.layout === "popup" ? CANVAS.width - POPUP_SLOT.width : (CANVAS.width - PANEL_W) / 2;
      if (!(await bottomIsNotFlat(page, bytes, x0, CANVAS.width - (shot.layout === "popup" ? 0 : x0)))) {
        throw new Error(`${shot.id}: (f) the bottom 40 rows of the capture are one flat colour: an empty margin`);
      }
      console.log(`framed ${shot.raw} -> ${shot.file} (${got.width}x${got.height})`);
      done.push({ id: shot.id, file: shot.file, out, width: got.width, height: got.height });
    }
  } finally {
    await browser.close();
    rmSync(work, { recursive: true, force: true });
  }
  return done;
}

async function main() {
  const args = process.argv.slice(2);
  let outDir = join(ROOT, "store", "cws-screenshots");
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--out" && args[i + 1]) outDir = resolve(args[++i]);
    else {
      console.error("usage: node scripts/frame-store-shots.mjs [--out DIR]");
      process.exit(2);
    }
  }
  await composeStoreShots({ rawDir: join(ROOT, "shots"), outDir });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(`frame-store-shots: ${e.message}`);
    process.exit(1);
  });
}
