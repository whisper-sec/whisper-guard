// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// A minimal, bounded X.509 reader. It answers two questions about one
// certificate's raw DER bytes: what kind of key the certificate carries (type
// and size) and which algorithm signed it. Nothing else is read.
//
// The bytes are untrusted input from the network, so every length is checked
// against what is left of the buffer, the walk is a fixed number of steps (no
// recursion), one certificate is capped at MAX_CERT_BYTES, and the reader
// never throws: malformed input returns null.

export const MAX_CERT_BYTES = 64 * 1024;

export interface CertKeyInfo {
  /** "RSA", "ECDSA P-256", "Ed25519", "ML-DSA-65", ... or a dotted OID. */
  keyType: string;
  /** Modulus bits for RSA, the curve size for EC and EdDSA, else null. */
  keyBits: number | null;
  /** "sha256WithRSAEncryption", "ecdsa-with-SHA256", ... or a dotted OID. */
  sigAlg: string;
}

interface Tlv {
  tag: number;
  /** Offset of the first content byte. */
  start: number;
  /** Offset one past the last content byte. */
  end: number;
}

/** Read one TLV at `pos`, bounded by `limit`. Null when it does not fit. */
function tlv(b: ArrayLike<number>, pos: number, limit: number): Tlv | null {
  if (pos < 0 || pos + 2 > limit) return null;
  const tag = b[pos]!;
  if ((tag & 0x1f) === 0x1f) return null; // high-tag-number form: not used here
  let len = b[pos + 1]!;
  let at = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 3) return null; // indefinite, or longer than any cert
    if (at + n > limit) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[at + i]!;
    at += n;
  }
  if (at + len > limit) return null;
  return { tag, start: at, end: at + len };
}

function oid(b: ArrayLike<number>, t: Tlv): string | null {
  if (t.tag !== 0x06 || t.end <= t.start) return null;
  const parts: number[] = [];
  let v = 0;
  for (let i = t.start; i < t.end; i++) {
    const byte = b[i]!;
    v = v * 128 + (byte & 0x7f);
    if (v > 0xffffffff) return null;
    if (!(byte & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  if (b[t.end - 1]! & 0x80 || parts.length === 0) return null;
  const first = parts[0]!;
  const head = first < 80 ? [Math.floor(first / 40), first % 40] : [2, first - 80];
  return [...head, ...parts.slice(1)].join(".");
}

const SIG_ALGS: Record<string, string> = {
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
  "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
  "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
  "1.2.840.113549.1.1.10": "rsassa-pss",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
  "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
};

const CURVES: Record<string, [string, number]> = {
  "1.2.840.10045.3.1.7": ["P-256", 256],
  "1.3.132.0.34": ["P-384", 384],
  "1.3.132.0.35": ["P-521", 521],
};

const KEY_TYPES: Record<string, [string, number | null]> = {
  "1.3.101.112": ["Ed25519", 256],
  "1.3.101.113": ["Ed448", 448],
  "2.16.840.1.101.3.4.3.17": ["ML-DSA-44", null],
  "2.16.840.1.101.3.4.3.18": ["ML-DSA-65", null],
  "2.16.840.1.101.3.4.3.19": ["ML-DSA-87", null],
};

/** Bits in an unsigned big-endian INTEGER's content, ignoring a sign pad. */
function intBits(b: ArrayLike<number>, t: Tlv): number | null {
  let i = t.start;
  while (i < t.end && b[i] === 0) i++;
  if (i >= t.end) return null;
  const first = b[i]!;
  return (t.end - i - 1) * 8 + (32 - Math.clz32(first));
}

export function readCertificate(raw: ArrayLike<number> | null | undefined): CertKeyInfo | null {
  try {
    if (!raw || typeof raw.length !== "number" || raw.length < 16 || raw.length > MAX_CERT_BYTES) return null;
    const n = raw.length;
    const cert = tlv(raw, 0, n);
    if (!cert || cert.tag !== 0x30) return null;
    const tbs = tlv(raw, cert.start, cert.end);
    if (!tbs || tbs.tag !== 0x30) return null;
    // After TBSCertificate: signatureAlgorithm.
    const outerSig = tlv(raw, tbs.end, cert.end);
    if (!outerSig || outerSig.tag !== 0x30) return null;
    const sigOid = tlv(raw, outerSig.start, outerSig.end);
    const sigId = sigOid ? oid(raw, sigOid) : null;
    if (!sigId) return null;

    // Inside TBS: [0] version (optional), serial, signature, issuer,
    // validity, subject, subjectPublicKeyInfo.
    let pos = tbs.start;
    let t = tlv(raw, pos, tbs.end);
    if (t && t.tag === 0xa0) {
      pos = t.end;
      t = tlv(raw, pos, tbs.end);
    }
    // serial, signature, issuer, validity, subject: five elements to skip.
    for (let i = 0; i < 5; i++) {
      if (!t) return null;
      pos = t.end;
      t = tlv(raw, pos, tbs.end);
    }
    const spki = t;
    if (!spki || spki.tag !== 0x30) return null;
    const algId = tlv(raw, spki.start, spki.end);
    if (!algId || algId.tag !== 0x30) return null;
    const algOidT = tlv(raw, algId.start, algId.end);
    const algOid = algOidT ? oid(raw, algOidT) : null;
    if (!algOidT || !algOid) return null;

    let keyType: string;
    let keyBits: number | null = null;
    if (algOid === "1.2.840.113549.1.1.1") {
      const bits = tlv(raw, algId.end, spki.end);
      if (!bits || bits.tag !== 0x03 || bits.end - bits.start < 2) return null;
      const body = tlv(raw, bits.start + 1, bits.end);
      if (!body || body.tag !== 0x30) return null;
      const modulus = tlv(raw, body.start, body.end);
      if (!modulus || modulus.tag !== 0x02) return null;
      keyType = "RSA";
      keyBits = intBits(raw, modulus);
    } else if (algOid === "1.2.840.10045.2.1") {
      const curveT = tlv(raw, algOidT.end, algId.end);
      const curveOid = curveT ? oid(raw, curveT) : null;
      const curve = curveOid ? CURVES[curveOid] : undefined;
      keyType = curve ? `ECDSA ${curve[0]}` : `ECDSA ${curveOid ?? "unknown curve"}`;
      keyBits = curve ? curve[1] : null;
    } else {
      const known = KEY_TYPES[algOid];
      keyType = known ? known[0] : algOid;
      keyBits = known ? known[1] : null;
    }
    return { keyType, keyBits, sigAlg: SIG_ALGS[sigId] ?? sigId };
  } catch {
    return null;
  }
}
