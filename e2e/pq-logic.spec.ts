// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// The pure half of the post-quantum row: the group classifier, the bounded
// certificate reader, the parser of Whisper's stored check and the row's words.
// No browser: the same runner as the rest of the suite.

import { test, expect } from "@playwright/test";
import { readCertificate, MAX_CERT_BYTES } from "../src/shared/der";
import { classifyGroup, parseReadiness, pqRowView, PQ_COLUMNS, relativeTime } from "../src/shared/pq";
import type { PqAnswer, PqLive, PqReadiness } from "../src/shared/types";

// ------------------------------------------------------------- classifier

test("should classify both spellings of the hybrid group as post-quantum hybrid with its IANA name", () => {
  for (const raw of ["mlkem768x25519", "X25519MLKEM768", "x25519_mlkem768"]) {
    const g = classifyGroup(raw);
    expect(g.grade, raw).toBe("pq-hybrid");
    expect(g.iana, raw).toBe("X25519MLKEM768");
  }
  expect(classifyGroup("secp256r1mlkem768").iana).toBe("SecP256r1MLKEM768");
  expect(classifyGroup("SecP384r1MLKEM1024").iana).toBe("SecP384r1MLKEM1024");
});

test("should classify the draft kyber names as post-quantum hybrid", () => {
  for (const raw of ["x25519kyber768", "xyber768d00", "X25519Kyber768Draft00"]) {
    const g = classifyGroup(raw);
    expect(g.grade, raw).toBe("pq-hybrid");
    expect(g.iana, raw).toBe("X25519Kyber768Draft00");
  }
});

test("should classify a lone ML-KEM group as post-quantum, not hybrid", () => {
  expect(classifyGroup("mlkem1024")).toMatchObject({ grade: "pq", iana: "MLKEM1024" });
  expect(classifyGroup("MLKEM768")).toMatchObject({ grade: "pq", iana: "MLKEM768" });
});

test("should classify x25519, secp384r1 and ffdhe2048 as classical, showing their own name", () => {
  for (const raw of ["x25519", "secp384r1", "ffdhe2048", "secp256r1"]) {
    expect(classifyGroup(raw), raw).toMatchObject({ grade: "classical", iana: raw });
  }
});

test("should leave an unknown group unrecognised with its raw name kept", () => {
  expect(classifyGroup("foo-group")).toEqual({ grade: "unrecognised", iana: "foo-group", raw: "foo-group" });
  expect(classifyGroup("").grade).toBe("unrecognised");
  expect(classifyGroup(undefined as unknown as string).grade).toBe("unrecognised");
});

// ------------------------------------------------------------ DER reader

function len(n: number): number[] {
  if (n < 0x80) return [n];
  if (n < 0x100) return [0x81, n];
  return [0x82, n >> 8, n & 0xff];
}
const tlv = (tag: number, body: number[]): number[] => [tag, ...len(body.length), ...body];
const seq = (...parts: number[][]): number[] => tlv(0x30, parts.flat());
const OIDS: Record<string, number[]> = {
  "1.2.840.10045.2.1": [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
  "1.2.840.10045.3.1.7": [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
  "1.2.840.10045.4.3.2": [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
  "1.3.101.112": [0x2b, 0x65, 0x70],
  "2.16.840.1.101.3.4.3.18": [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
};
const oid = (s: string): number[] => tlv(0x06, OIDS[s]!);

/** A certificate shell with the given SPKI algorithm identifier and signature algorithm. */
function cert(spkiAlg: number[], sigAlg: number[]): number[] {
  const name = seq(tlv(0x31, seq(oid("1.3.101.112"), tlv(0x0c, [0x61]))));
  const tbs = seq(
    tlv(0xa0, tlv(0x02, [2])),
    tlv(0x02, [1]),
    sigAlg,
    name,
    seq(tlv(0x17, [0x31]), tlv(0x17, [0x32])),
    name,
    seq(spkiAlg, tlv(0x03, [0, 1, 2, 3])),
  );
  return seq(tbs, sigAlg, tlv(0x03, [0, 9, 9]));
}

test("should read an ECDSA P-256 key signed with ecdsa-with-SHA256", () => {
  const der = cert(seq(oid("1.2.840.10045.2.1"), oid("1.2.840.10045.3.1.7")), seq(oid("1.2.840.10045.4.3.2")));
  expect(readCertificate(der)).toEqual({ keyType: "ECDSA P-256", keyBits: 256, sigAlg: "ecdsa-with-SHA256" });
});

test("should read an Ed25519 key and an ML-DSA-65 signature", () => {
  const ed = cert(seq(oid("1.3.101.112")), seq(oid("1.3.101.112")));
  expect(readCertificate(ed)).toEqual({ keyType: "Ed25519", keyBits: 256, sigAlg: "Ed25519" });
  const ml = cert(seq(oid("2.16.840.1.101.3.4.3.18")), seq(oid("2.16.840.1.101.3.4.3.18")));
  expect(readCertificate(ml)).toEqual({ keyType: "ML-DSA-65", keyBits: null, sigAlg: "ML-DSA-65" });
});

test("should read a real RSA 2048 certificate signed with sha256WithRSAEncryption", () => {
  const der = Uint8Array.from(Buffer.from("MIICpDCCAYwCCQCLS5Au3LvhLDANBgkqhkiG9w0BAQsFADAUMRIwEAYDVQQDDAlhLmV4YW1wbGUwHhcNMjYxMjA0MTQxMTQ0WhcNMzYxMjAxMTQxMTQ0WjAUMRIwEAYDVQQDDAlhLmV4YW1wbGUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDazEiS0LhB8R31Nlg6juOHZIwYgWZVh0qRf+Ggxc0IDDeTy/n0VEdUr5sa9PMv2Rr+fuRvOPhHhIdmh+HPE+Bc+LO/KV/HIH21dj7m51m9yzpgj6d4sF70sMfuoufDxqJdFGqnVbUnpz2W/vpyPlzxYFBxwspk3frpv3Y7GlzkOSZV18YIgLKO0o7iYkqhsZaRKFSOCC+2zB6zhLjekP0EIdH4+hXsS8ePlV52dHLnbtLA7qDlBjJDGEg5nR3jaawlMwwrcjZVigif/pYqfqMX035WZWGm0LPRQFlcFXpRpWojrinxNvGJ14mEOxtuJfOSDSptX5lYQCIUQOKeAWc9AgMBAAEwDQYJKoZIhvcNAQELBQADggEBAC3iJUZcShRoDoyEtpQLlVBMXgdcO8yLWHLs3r3yWlPgLtJtuksQoczlLerC12520C4CAgY4qmkkgEvixKqqplfds7tZZINdA7HlMuezln90XwYj9ImYiK94Lu3PoKjbjAEDb8DEPR8Y3rQofBqQVXJ9WWVhWzBs7XJTSpL6SEfNhfHH8fofxjDk2DxMFLgNMshZSpm+a+6WMAotPw/HE31kL07JdwlAFMMJ+7p6je5ZE2LCJDdlFmPeSfOVGih/uA7qhXdM5vZxNs4i1ynbXPGSgkhWofRUr09a1Ff+WZ9o9hFYrbd+4L/Yrh9LHxeVV5ynugPCb8YGFT21aTQi/Fw=", "base64"));
  expect(readCertificate(der)).toEqual({ keyType: "RSA", keyBits: 2048, sigAlg: "sha256WithRSAEncryption" });
});

test("should hand back an unknown signature OID as its dotted string", () => {
  const sig = seq(tlv(0x06, [0x2a, 0x03, 0x04]));
  const der = cert(seq(oid("1.3.101.112")), sig);
  expect(readCertificate(der)?.sigAlg).toBe("1.2.3.4");
});

test("should return null, never throw, for malformed, truncated and oversized input", () => {
  const good = cert(seq(oid("1.3.101.112")), seq(oid("1.3.101.112")));
  expect(readCertificate(null)).toBeNull();
  expect(readCertificate(undefined)).toBeNull();
  expect(readCertificate([])).toBeNull();
  expect(readCertificate([0x30, 0x82, 0xff, 0xff, 1, 2, 3])).toBeNull();
  expect(readCertificate(new Array(MAX_CERT_BYTES + 1).fill(0x30))).toBeNull();
  // Every truncation of a good certificate is refused or read, and none throws.
  for (let n = 0; n < good.length; n++) expect(() => readCertificate(good.slice(0, n))).not.toThrow();
  expect(readCertificate(good.slice(0, good.length - 10))).toBeNull();
  // A length that claims more than is left, and an indefinite length.
  const lying = [...good];
  lying[1] = 0x82;
  expect(readCertificate(lying)).toBeNull();
  expect(readCertificate([0x30, 0x80, 0x30, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])).toBeNull();
  // Random bytes.
  for (let i = 0; i < 200; i++) {
    const junk = Array.from({ length: 64 + (i % 90) }, (_, j) => (i * 31 + j * 17) & 0xff);
    expect(() => readCertificate(junk)).not.toThrow();
  }
});

// --------------------------------------------------------------- parser

const NOW = 1_800_000_000_000;

test("should parse the four facets and the leaf facts from the procedure's columns", () => {
  const r = parseReadiness("example.com", [
    {
      [PQ_COLUMNS.facets.certificate]: {
        [PQ_COLUMNS.grade]: "classical",
        [PQ_COLUMNS.reason]: null,
        [PQ_COLUMNS.keyType]: "ECDSA P-256",
        [PQ_COLUMNS.keyBits]: 256,
        [PQ_COLUMNS.sigAlg]: "ecdsa-with-SHA256",
        [PQ_COLUMNS.validationLevel]: "DV",
      },
      [PQ_COLUMNS.facets.dnssec]: { [PQ_COLUMNS.grade]: "pq-safe", [PQ_COLUMNS.reason]: null },
      [PQ_COLUMNS.facets.tlsKex]: { [PQ_COLUMNS.grade]: "hybrid", [PQ_COLUMNS.reason]: null },
      [PQ_COLUMNS.facets.sshKex]: { [PQ_COLUMNS.grade]: "unknown", [PQ_COLUMNS.reason]: "not_in_our_data:ssh_kex_not_collected" },
      [PQ_COLUMNS.pqGrade]: "classical",
    },
  ], NOW);
  expect(r.facets).toEqual({ certificate: "classical", dnssec: "pq-safe", tlsKex: "hybrid", sshKex: "none" });
  expect(r).toMatchObject({ keyType: "ECDSA P-256", keyBits: 256, sigAlg: "ecdsa-with-SHA256", validationLevel: "DV", pqGrade: "classical", at: NOW });
});

// The procedure's real answer for www.cloudflare.com, read keyless from
// graph.whisper.online on 7 Dec 2026 (contract "1"). Only DNSSEC holds data.
const CLOUDFLARE_LIVE: Record<string, unknown> = {
  input: "www.cloudflare.com",
  host: "www.cloudflare.com",
  hostInGraph: true,
  overall: "unknown",
  confidentiality: { grade: "unknown", pqProtected: null },
  authentication: { grade: "unknown", pqProtected: null },
  certificate: {
    grade: "unknown", reason: "not_in_our_data:no_leaf_in_ct_window", source: "ct_issued", matchedBy: null,
    keyType: null, keyBits: null, sigAlg: null, validationLevel: null, derSha256: null, notBefore: null, notAfter: null,
    isPrecert: null, issuerDn: null, issuer: null, bestGrade: null, classicalFallback: null, validCertificates: null,
    certificatesWithAlgorithms: null, variants: [], variantsPartial: null, truncated: null,
    window: { fromSct: 1796595335982, toSct: 1796647754677 },
  },
  dnssec: { grade: "classical", reason: null, subject: "cloudflare.com", scope: "registrable_only", algorithms: ["ECDSAP256SHA256"], note: "no_pq_dnssec_standard" },
  tlsKex: { grade: "unknown", reason: "not_in_our_data:tls_kex_not_collected", verdict: null, selectedGroup: null, observedAt: null },
  sshKex: { grade: "unknown", reason: "not_in_our_data:ssh_kex_not_collected", verdict: null, addresses: null, observedAt: null },
  coverage: { have: 1, missing: ["certificate", "tlsKex", "sshKex"] },
  contractVersion: "1",
  asOf: 1796668326358,
};

test("should read the live answer's DNSSEC grade and say not in our data for the parts it lacks", () => {
  const r = parseReadiness("www.cloudflare.com", [CLOUDFLARE_LIVE], NOW);
  expect(r.facets).toEqual({ certificate: "none", dnssec: "classical", tlsKex: "none", sshKex: "none" });
  expect(r).toMatchObject({ keyType: null, keyBits: null, sigAlg: null, validationLevel: null, pqGrade: "unknown" });
  const v = pqRowView({ answer: { live: null, check: r, liveAvailable: false }, firefox: false, shieldOn: false, now: NOW });
  expect(v.facets.map((f) => `${f.label}: ${f.text}`)).toEqual([
    "Certificate: not in our data",
    "DNSSEC: classical only",
    "TLS key exchange: not in our data",
    "SSH key exchange: not in our data",
  ]);
  expect(v.detail).toBeNull();
});

test("should read every part as not in our data for no row, and never invent a grade", () => {
  const r = parseReadiness("example.com", [], NOW);
  expect(Object.values(r.facets)).toEqual(["none", "none", "none", "none"]);
  expect(r.keyType).toBeNull();
  const odd = parseReadiness("example.com", [{ certificate: { grade: "excellent" }, dnssec: 7, tlsKex: "hybrid", sshKex: { grade: "classical", reason: "not_in_our_data:x" } }], NOW);
  // A grade the parser does not know is unknown; anything that is not a facet object holds nothing.
  expect(odd.facets).toEqual({ certificate: "unknown", dnssec: "none", tlsKex: "none", sshKex: "none" });
});

// ---------------------------------------------------------------- row view

const live = (o: Partial<PqLive> = {}): PqLive => ({
  host: "www.cloudflare.com",
  group: "mlkem768x25519",
  grade: "pq-hybrid",
  iana: "X25519MLKEM768",
  tlsVersion: "TLSv1.3",
  keyType: "ECDSA P-256",
  keyBits: 256,
  sigAlg: "ecdsa-with-SHA256",
  at: NOW,
  ...o,
});
const check = (o: Partial<PqReadiness> = {}): PqReadiness => ({
  host: "example.com",
  facets: { certificate: "classical", dnssec: "none", tlsKex: "hybrid", sshKex: "none" },
  keyType: null,
  keyBits: null,
  sigAlg: null,
  validationLevel: null,
  pqGrade: null,
  at: NOW - 5 * 60_000,
  ...o,
});
const view = (answer: PqAnswer, o: { firefox?: boolean; shieldOn?: boolean } = {}) =>
  pqRowView({ answer, firefox: o.firefox ?? false, shieldOn: o.shieldOn ?? false, now: NOW });

test("should say post-quantum protected with the IANA name for a hybrid connection", () => {
  const v = view({ live: live(), check: null, liveAvailable: true }, { firefox: true, shieldOn: true });
  expect(v.main).toBe("This connection is post-quantum protected (X25519MLKEM768)");
  expect(v.detail).toBe("TLS 1.3 · Certificate: ECDSA P-256, signed with ecdsa-with-SHA256");
});

test("should say classical key exchange only, with the harvest warning, for x25519", () => {
  const v = view({ live: live({ group: "x25519", grade: "classical", iana: "x25519", keyType: "RSA", keyBits: 2048, sigAlg: "sha256WithRSAEncryption" }), check: null, liveAvailable: true });
  expect(v.main).toBe("This connection uses classical key exchange only (x25519). Traffic recorded today could be decrypted later.");
  expect(v.detail).toContain("RSA 2048");
});

test("should label the stored check with its read time and never say this connection", () => {
  const v = view({ live: null, check: check(), liveAvailable: false });
  expect(v.head).toBe("Whisper's check of this site · read 5 minutes ago");
  const words = [v.main, v.detail, v.note, ...v.facets.map((f) => f.text)].join(" ");
  expect(words).not.toContain("this connection");
  expect(v.facets.map((f) => f.text)).toEqual(["classical only", "not in our data", "hybrid", "not in our data"]);
  expect(v.consoleLink).toBe(true);
});

test("should add that Active Shield turns on the live read on Firefox without the grant", () => {
  const v = view({ live: null, check: check(), liveAvailable: false }, { firefox: true, shieldOn: false });
  expect(v.note).toBe("Active Shield turns on the live read of this connection.");
  expect(v.liveButton).toBe(false);
  expect(view({ live: null, check: check(), liveAvailable: false }, { firefox: false }).note).toBeNull();
});

test("should offer the no-prompt button only on Firefox with Active Shield on and the permissions missing", () => {
  const a = { live: null, check: check(), liveAvailable: false } as const;
  expect(view(a, { firefox: true, shieldOn: true }).liveButton).toBe(true);
  expect(view(a, { firefox: true, shieldOn: false }).liveButton).toBe(false);
  expect(view(a, { firefox: false, shieldOn: true }).liveButton).toBe(false);
  expect(view({ ...a, liveAvailable: true }, { firefox: true, shieldOn: true }).liveButton).toBe(false);
});

test("should draw a read that failed as could not be read, in amber, with no grade", () => {
  const v = view({ live: null, check: null, liveAvailable: false });
  expect(v.state).toBe("unreadable");
  expect(v.amber).toBe(true);
  expect(v.facets).toEqual([]);
  expect(view({ live: null, check: "signin", liveAvailable: false }).main).toBe("Sign in to see Whisper's check of this site.");
  expect(view({ live: null, check: "off", liveAvailable: false }).state).toBe("off");
});

test("should word the age in minutes, hours and days", () => {
  expect(relativeTime(NOW, NOW)).toBe("just now");
  expect(relativeTime(NOW - 60_000, NOW)).toBe("1 minute ago");
  expect(relativeTime(NOW - 3 * 3600_000, NOW)).toBe("3 hours ago");
});
