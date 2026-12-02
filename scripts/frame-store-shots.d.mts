export interface StoreShot {
  readonly id: string;
  readonly file: string;
  readonly raw: string;
  readonly layout: "window" | "popup";
  readonly headline: readonly [string, string];
  readonly sub: string;
  readonly slot: { readonly width: number; readonly height: number };
  readonly tile: boolean;
  readonly accent: string;
}
export const CANVAS: { readonly width: number; readonly height: number };
export const STORE_SHOTS: readonly StoreShot[];
export function pngSize(path: string): { width: number; height: number };
export function composeStoreShots(opts: {
  rawDir: string;
  outDir: string;
}): Promise<{ id: string; file: string; out: string; width: number; height: number }[]>;
