// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// Post-quantum status, as plain functions with no DOM and no browser API.
//
//   classifyGroup   the one classifier of a TLS key-exchange group name. The
//                   live read (Firefox) and every test go through it.
//   parseReadiness  the one parser of Whisper's stored check, the graph
//                   procedure whisper.pq.readiness. Its column names sit in
//                   one table, so a rename changes that table and nothing else.
//   pqRowView       the words and links of the popup's row, so the sentences
//                   are tested without a browser.
//
// The row is about ONE property of a connection. It is not a verdict: nothing
// here ever calls a site safe.

import type { PqAnswer, PqFacetGrade, PqFacetName, PqGrade, PqLive, PqReadiness } from "./types";

// ------------------------------------------------------------- classifier

export interface PqGroup {
  grade: PqGrade;
  /** The IANA name when the group is known, else the raw name. */
  iana: string;
  raw: string;
}

const norm = (s: string): string => s.toLowerCase().replace(/[_\-\s]/g, "");

const IANA: Record<string, string> = {
  mlkem768x25519: "X25519MLKEM768",
  x25519mlkem768: "X25519MLKEM768",
  secp256r1mlkem768: "SecP256r1MLKEM768",
  secp384r1mlkem1024: "SecP384r1MLKEM1024",
  x25519kyber768: "X25519Kyber768Draft00",
  x25519kyber768draft00: "X25519Kyber768Draft00",
  xyber768d00: "X25519Kyber768Draft00",
  mlkem512: "MLKEM512",
  mlkem768: "MLKEM768",
  mlkem1024: "MLKEM1024",
};

const CLASSICAL_COMPONENTS = ["x25519", "x448", "secp256r1", "secp384r1", "secp521r1", "p256", "p384", "p521"];
const CLASSICAL_EXACT = new Set(["x25519", "x448", "secp256r1", "secp384r1", "secp521r1"]);

export function classifyGroup(raw: string): PqGroup {
  const name = typeof raw === "string" ? raw : "";
  const n = norm(name);
  if (n === "") return { grade: "unrecognised", iana: name, raw: name };
  const isPq = n.includes("mlkem") || n.includes("kyber") || n.includes("xyber");
  if (isPq) {
    // "xyber" is Firefox's own spelling of X25519 plus Kyber.
    const hybrid = n.includes("xyber") || CLASSICAL_COMPONENTS.some((c) => n.includes(c));
    return { grade: hybrid ? "pq-hybrid" : "pq", iana: IANA[n] ?? name, raw: name };
  }
  if (CLASSICAL_EXACT.has(n) || /^ffdhe\d+$/.test(n)) return { grade: "classical", iana: name, raw: name };
  return { grade: "unrecognised", iana: name, raw: name };
}

// ------------------------------------------------------ stored check parser

/** The procedure's names, as published in its contract version "1": one row
 *  per host; each facet is an object `{grade, reason, ...}`; the leaf
 *  certificate's facts sit inside the certificate facet; `overall` is the
 *  weaker of confidentiality and authentication. One table: when the
 *  procedure renames something, only this changes. */
export const PQ_COLUMNS = {
  facets: { certificate: "certificate", dnssec: "dnssec", tlsKex: "tlsKex", sshKex: "sshKex" },
  /** Inside every facet. */
  grade: "grade",
  reason: "reason",
  /** Inside the certificate facet. */
  keyType: "keyType",
  keyBits: "keyBits",
  sigAlg: "sigAlg",
  validationLevel: "validationLevel",
  /** On the row. */
  pqGrade: "overall",
} as const;

const NOT_IN_OUR_DATA = /^not[_ ]in[_ ]our[_ ]data/i;

const fields = (v: unknown): Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

function facetGrade(v: unknown): PqFacetGrade {
  const facet = fields(v);
  // The procedure's own word that it holds nothing for this part wins over
  // any grade beside it.
  const reason = facet[PQ_COLUMNS.reason];
  if (typeof reason === "string" && NOT_IN_OUR_DATA.test(reason.trim())) return "none";
  const g = facet[PQ_COLUMNS.grade];
  if (typeof g !== "string" || g.trim() === "") return "none";
  const k = g.trim().toLowerCase().replace(/[_\s]/g, "-");
  if (k === "pq-safe" || k === "pq" || k === "post-quantum" || k === "pq-only") return "pq-safe";
  if (k === "hybrid" || k === "pq-hybrid") return "hybrid";
  if (k === "classical" || k === "vulnerable") return "classical";
  // "unknown", or a value the parser does not know: stated as unknown, never graded.
  return "unknown";
}

const str = (v: unknown): string | null => (typeof v === "string" && v.trim() !== "" && !NOT_IN_OUR_DATA.test(v.trim()) ? v.trim() : null);
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : null);

/**
 * Whisper's stored check, from the rows the procedure answered. A missing
 * facet, one that is not an object, or one whose reason is
 * not_in_our_data:<token>, is "not in our data"; a grade is never invented.
 * No row at all is the same answer for every part.
 */
export function parseReadiness(host: string, rows: Record<string, unknown>[], at: number): PqReadiness {
  const row = rows[0] ?? {};
  const facets = {} as Record<PqFacetName, PqFacetGrade>;
  for (const name of Object.keys(PQ_COLUMNS.facets) as PqFacetName[]) {
    facets[name] = facetGrade(row[PQ_COLUMNS.facets[name]]);
  }
  const cert = fields(row[PQ_COLUMNS.facets.certificate]);
  return {
    host,
    facets,
    keyType: str(cert[PQ_COLUMNS.keyType]),
    keyBits: num(cert[PQ_COLUMNS.keyBits]),
    sigAlg: str(cert[PQ_COLUMNS.sigAlg]),
    validationLevel: str(cert[PQ_COLUMNS.validationLevel]),
    pqGrade: str(row[PQ_COLUMNS.pqGrade]),
    at,
  };
}

// ---------------------------------------------------------------- row view

export interface PqFacetLine {
  label: string;
  text: string;
  /** A shape, so the grade never rests on colour alone. */
  icon: string;
}

export interface PqView {
  state: "live" | "check" | "signin" | "unreadable" | "off";
  head: string;
  main: string | null;
  detail: string | null;
  facets: PqFacetLine[];
  note: string | null;
  /** Amber: the row could not be read. */
  amber: boolean;
  /** The "Read this connection" button (Firefox, Shield on, permissions missing). */
  liveButton: boolean;
  /** Show the link to the console. */
  consoleLink: boolean;
}

export const PQ_HEAD = "Post-quantum";
export const PQ_CHECK_HEAD = "Whisper's check of this site";

export function relativeTime(at: number, now: number): string {
  const s = Math.max(0, Math.round((now - at) / 1000));
  if (s < 60) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} minute${m === 1 ? "" : "s"} ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} hour${h === 1 ? "" : "s"} ago`;
  return `${Math.round(h / 24)} days ago`;
}

export function tlsLabel(v: string | null): string | null {
  if (!v) return null;
  const m = /^TLSv?(\d(?:\.\d)?)$/i.exec(v.trim());
  return m ? `TLS ${m[1]}` : v;
}

function certText(keyType: string | null, keyBits: number | null, sigAlg: string | null): string | null {
  if (!keyType && !sigAlg) return null;
  const key = keyType ? (keyBits && keyType === "RSA" ? `${keyType} ${keyBits}` : keyType) : null;
  if (key && sigAlg) return `Certificate: ${key}, signed with ${sigAlg}`;
  return key ? `Certificate: ${key}` : `Certificate signed with ${sigAlg}`;
}

const FACET_LABELS: Record<PqFacetName, string> = {
  certificate: "Certificate",
  dnssec: "DNSSEC",
  tlsKex: "TLS key exchange",
  sshKex: "SSH key exchange",
};
const FACET_TEXT: Record<PqFacetGrade, [string, string]> = {
  "pq-safe": ["●", "post-quantum"],
  hybrid: ["◐", "hybrid"],
  classical: ["○", "classical only"],
  unknown: ["?", "unknown"],
  none: ["–", "not in our data"],
};

export function liveSentence(l: Pick<PqLive, "grade" | "iana" | "group">): string {
  if (l.grade === "pq-hybrid" || l.grade === "pq") return `This connection is post-quantum protected (${l.iana})`;
  if (l.grade === "classical") {
    return `This connection uses classical key exchange only (${l.iana}). Traffic recorded today could be decrypted later.`;
  }
  return `This connection uses a key exchange Guard does not recognise (${l.group || "no name given"}).`;
}

export interface PqViewInput {
  answer: PqAnswer;
  firefox: boolean;
  /** Active Shield is effectively on (setting and all-sites grant). */
  shieldOn: boolean;
  now: number;
}

export function pqRowView({ answer, firefox, shieldOn, now }: PqViewInput): PqView {
  const base: PqView = {
    state: "check",
    head: PQ_HEAD,
    main: null,
    detail: null,
    facets: [],
    note: null,
    amber: false,
    liveButton: false,
    consoleLink: false,
  };
  const { live, check, liveAvailable } = answer;
  if (live) {
    const detail = [tlsLabel(live.tlsVersion), certText(live.keyType, live.keyBits, live.sigAlg)].filter(Boolean).join(" · ");
    return { ...base, state: "live", main: liveSentence(live), detail: detail || null, consoleLink: true };
  }
  // The stored check never says "this connection"; Firefox without the live
  // read says what turns it on.
  const firefoxNote = !firefox
    ? null
    : liveAvailable
      ? "Reload the page to read this connection."
      : shieldOn
        ? "Guard can read this connection itself with two more browser permissions. Firefox asks nothing."
        : "Active Shield turns on the live read of this connection.";
  const liveButton = firefox && shieldOn && !liveAvailable;
  if (check === "off") {
    return { ...base, state: "off", main: "The live graph check is off, so Whisper's check of this site is not read.", note: firefoxNote, liveButton };
  }
  if (check === "signin") {
    return { ...base, state: "signin", main: "Sign in to see Whisper's check of this site.", note: firefoxNote, liveButton };
  }
  if (!check) {
    return { ...base, state: "unreadable", main: "Whisper's check of this site could not be read.", amber: true, note: firefoxNote, liveButton };
  }
  const facets: PqFacetLine[] = (Object.keys(FACET_LABELS) as PqFacetName[]).map((k) => {
    const [icon, text] = FACET_TEXT[check.facets[k]];
    return { label: FACET_LABELS[k], text, icon };
  });
  return {
    ...base,
    head: `${PQ_CHECK_HEAD} · read ${relativeTime(check.at, now)}`,
    facets,
    detail: certText(check.keyType, check.keyBits, check.sigAlg),
    note: firefoxNote,
    liveButton,
    consoleLink: true,
  };
}
