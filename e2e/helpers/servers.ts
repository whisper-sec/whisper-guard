// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// The hermetic e2e network: ONE forward proxy the whole browser is pointed
// at, so every byte that would leave the machine is captured and answered
// locally. Plain-HTTP requests arrive as absolute-URI requests; HTTPS
// arrives as CONNECT and is terminated by a local TLS server with a
// self-signed certificate (the browser runs --ignore-certificate-errors).
//
// Because the browser's ONLY route to the network is this proxy, the
// captured request log is a COMPLETE record of everything that left the
// browser: the privacy invariant ("only the hostname, only to the graph")
// is asserted against the full set, not a sample.

import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { networkInterfaces, tmpdir } from "node:os";
import { join } from "node:path";

export interface CapturedRequest {
  scheme: "http" | "https" | "connect";
  method: string;
  host: string;
  path: string;
  body: string;
  /** The X-API-Key that rode along, or null for a keyless request. */
  key: string | null;
  at: number;
}

export interface Verdict {
  band: string;
  coverage: string | null;
  label: string | null;
  /** The assess sub-labels. The resolver decides "bulletproof" by looking
   *  for that word in band / label / sub_labels, so the fixture has to be
   *  able to put it in any of the three. */
  subLabels?: string[];
}

export type GraphMode = "mock" | "down" | "http500" | "slow" | "keylessShed";

/**
 * The graph hostname, once per purpose. Reads (everything that carries a
 * browsing hostname) go to GRAPH_READ_HOST; the keyed control plane goes to
 * GRAPH_CONTROL_HOST. Both name the same host, so the two constants record
 * what a call site MEANS rather than where it lands.
 *
 * Every spec addresses a graph host through these and never through a literal.
 * A literal left behind after a rename does not fail: `requestsTo("the old
 * name")` returns an empty array and every `toHaveLength(0)` on it passes for
 * the wrong reason. The constant cannot go stale that way.
 */
export const GRAPH_READ_HOST = "graph.whisper.online";
export const GRAPH_CONTROL_HOST = "graph.whisper.online";
// The same reasoning covers the other three endpoints. Each one is the
// subject of a "nothing browsing-related reached it" assertion somewhere, and
// every one of those assertions is a toHaveLength(0) or a not.toContain that
// a stale literal would satisfy silently.
export const CONSOLE_HOST = "console.whisper.security";
export const RDAP_HOST = "rdap.whisper.online";
export const CORPUS_HOST = "get.whisper.online";
/** The public network statistics document: the live graph scale and the
 *  resolvers' pulse. Named here for the same reason as the rest - a
 *  "nothing browsing-related reached it" assertion against a stale literal
 *  passes for the wrong reason. */
export const NIC_HOST = "nic.whisper.online";

/**
 * The mock API key every spec signs in with. Deliberately NOT in the shape of
 * a real credential: the client treats the key as opaque and never parses it,
 * so nothing is lost by keeping the production prefix out of a public
 * repository. Shared for the same reason the hosts are: seven specs asserting
 * the same literal is seven chances for one of them to drift.
 */
export const MOCK_API_KEY = "e2e-mock-key-not-a-credential";

/**
 * The account label in the names the stand-in hands out: "t" and 32 hex
 * digits, the length a real one has, so a name drawn in the popup is at least
 * as long as a real one (75 characters with the stand-in's agent ids; a real
 * one has 73).
 */
const MOCK_TENANT = `t${"e2e0".repeat(8)}`;

/** One answer the stand-in gave to a poll of the token endpoint. */
export interface DeviceTokenAnswer {
  /** The device_code the poll carried. */
  deviceCode: string;
  /** The status the stand-in answered with. */
  status: string;
}

interface DeviceFlowMockState {
  pollsUntilApproved: number;
  polls: number;
  apiKey: string;
  approveVisited: boolean;
  /** Every body the authorize endpoint received, as sent. */
  authorizeBodies: string[];
  /** Every poll of the token endpoint and what it was answered, in order. */
  tokenAnswers: DeviceTokenAnswer[];
  /** expires_in the authorize answer carries, in seconds. */
  expiresIn: number;
  /** The user_code of each authorize call in turn; the last one repeats. */
  userCodes: string[];
  /** Answer the next token poll with a refusal (HTTP 200), once. */
  denyNext: boolean;
  /** Never approve, however many polls and visits there are. */
  holdApproval: boolean;
  /** Name this address in both verification fields of the authorize answer, instead of the console's own. */
  verificationUri: string | null;
}

/** What a sign-in against the stand-in starts from: today's answers, with every knob at rest. */
function freshDeviceFlow(apiKey: string): DeviceFlowMockState {
  return {
    pollsUntilApproved: 2,
    polls: 0,
    apiKey,
    approveVisited: false,
    authorizeBodies: [],
    tokenAnswers: [],
    expiresIn: 600,
    userCodes: ["E2E-CODE"],
    denyNext: false,
    holdApproval: false,
    verificationUri: null,
  };
}

function makeSelfSignedCert(): { key: string; cert: string } {
  const dir = mkdtempSync(join(tmpdir(), "whisper-guard-e2e-"));
  const keyPath = join(dir, "key.pem");
  const certPath = join(dir, "cert.pem");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", certPath,
    "-days", "2", "-subj", "/CN=whisper-guard-e2e",
  ], { stdio: "ignore" });
  const out = { key: readFileSync(keyPath, "utf8"), cert: readFileSync(certPath, "utf8") };
  rmSync(dir, { recursive: true, force: true });
  return out;
}

/**
 * The facts the protection presets key on, per destination. A host with NO
 * entry here is answered with NO ROW, which is exactly what the live graph
 * does for a name it has never seen - and it is the only way to exercise the
 * third state the preview must never collapse: not matched, not clear,
 * simply not known.
 */
export interface PolicyFactRow {
  band?: string;
  /** The reconciled OFAC flag on the NAME. */
  sanctioned?: boolean;
  tor?: boolean;
  /** Set when the announcing prefix's rpkiStatus is invalid. */
  rpkiReason?: string;
  /** EVERY country the name resolves into. A destination in more than one
   *  is the case a single-country fixture can never exercise. */
  countries?: string[];
}

export interface EnrichRow {
  ip?: string;
  city?: string;
  country?: string;
  asn?: string;
  owner?: string;
  asnName?: string;
  prefix?: string;
  verdict?: string;
  /** Flagged neighbours sharing the announcing prefix: the chain's one
   *  rung that can carry risk of its own. */
  threatNeighbors?: number;
  /** Popularity RANK (lower is more prevalent), as whisper.enrich returns it. */
  prevalence?: number;
}

/** The physical layer behind one ASN: the buildings and the exchanges. */
export interface PresenceRow {
  facilities: string[];
  exchanges: string[];
  /** The real totals when the sample above is a sample. */
  facilityCount?: number;
  exchangeCount?: number;
}

/** One control-plane endpoint (device or agent) the mock account holds. */
export interface MockEndpoint {
  agent: string;
  address: string;
  label: string;
  fqdn?: string;
  device?: boolean;
  created?: number;
  state?: string;
  counters?: Record<string, number>;
  logs?: Record<string, unknown>[];
  /** The account's list leaves this device out for this many more reads. */
  hiddenReads?: number;
  /** The per-device policy (op:policy with the device selector). */
  policy?: { block: string[]; allow: string[]; default: string; bundles: string[] };
}

/**
 * How the stand-in control plane answers one `register` call:
 *  - mint:      the device is created and the answer carries its agent and address (the default)
 *  - real:      what the service does: the device is created at once and the answer carries
 *               its address and the resolver columns but NOT the device's id. The account's
 *               list shows the device only after `hiddenReads` further reads (0 = at once).
 *  - transport: the request fails with a server error and no device is created
 *  - refuse:    the plane refuses explicitly: the account is over its device limit (not retryable)
 *  - already:   the device exists already: error ALREADY_REGISTERED, not retryable
 */
export type RegisterOutcome = "mint" | "transport" | "refuse" | "already" | { outcome: "real"; hiddenReads: number };

/** A host in the ONE form the capture records: lower-case, an IPv6 literal bracketed. */
export function hostKey(host: string): string {
  const h = host.trim().toLowerCase();
  return h.includes(":") && !h.startsWith("[") ? `[${h}]` : h;
}

/** This machine's first private (RFC 1918), non-loopback IPv4 address, or null. */
export function privateInterfaceAddress(): string | null {
  for (const addrs of Object.values(networkInterfaces())) {
    for (const a of addrs ?? []) {
      if (a.family === "IPv4" && !a.internal && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a.address)) {
        return a.address;
      }
    }
  }
  return null;
}

/**
 * The host of a CONNECT target ("host:443", "[fd00::1]:443") or a Host header
 * ("host", "host:8080", "[fd00::1]:3000"), lower-cased, with the port removed
 * and an IPv6 literal kept in ONE form: bracketed ("[fd00::1]"), exactly how a
 * URL writes it. Splitting on the first ":" turned "[fd00::1]" into "[fd00",
 * so an assertion about that host could never fail.
 */
export function authorityHost(authority: string): string {
  const a = authority.trim().toLowerCase();
  if (a.startsWith("[")) {
    const end = a.indexOf("]");
    return end === -1 ? a : a.slice(0, end + 1);
  }
  const colons = a.split(":").length - 1;
  // A bare IPv6 literal (no brackets, several colons) has no port to remove;
  // it is bracketed, the same form hostKey gives it.
  if (colons > 1) return `[${a}]`;
  return colons === 1 ? a.slice(0, a.indexOf(":")) : a;
}

export class E2ENetwork {
  readonly log: CapturedRequest[] = [];
  graphMode: GraphMode = "mock";
  /**
   * Substrings of a Cypher query that this graph refuses to answer, with a
   * 500. One query failing while the rest succeed is the state a partial
   * outage actually has, and it is the only way to prove that a step the
   * client COULD NOT READ renders differently from a step the graph
   * answered with nothing. Those two look identical in every product that
   * gets this wrong.
   */
  readonly failQueries = new Set<string>();
  /** When true the public statistics document is unreachable. The surfaces
   *  must then show NO scale rather than a remembered one. */
  statsDown = false;
  graphDelayMs = 0;
  /**
   * Hold the whisper.assess answer for a request naming one of these hosts, by
   * this many ms. Per host, so one tab's slow answer can be raced against
   * another's fast one (graphDelayMs delays everything). Clear it in afterEach.
   */
  readonly assessDelayMs = new Map<string, number>();
  /**
   * Answer a whisper.assess request naming one of these hosts with its headers
   * at once and its body only after this many ms. It is the answer that
   * stalls after it has started, which a delay before the headers cannot be.
   * Clear it in afterEach.
   */
  readonly assessBodyDelayMs = new Map<string, number>();
  /**
   * Hold the answer to any graph query whose text contains the key, by this
   * many ms (the explain and the chain's reads, for one). The assess query is
   * not affected unless a key names it. Clear it in afterEach.
   */
  readonly queryDelayMs = new Map<string, number>();
  /** Every graph answer sent for a hostname parameter, in order, with the time it was sent. */
  readonly answered: { query: string; host: string; at: number }[] = [];
  private listHold: Promise<void> | null = null;
  /**
   * Hold the answer to the NEXT control-plane roster read until the returned
   * function is called. Later reads are answered at once. It lets a spec change
   * the account while a read is in flight and see what that read does when it lands.
   * The returned `held` resolves once such a read has arrived and is waiting.
   */
  holdNextList(): { release: () => void; held: Promise<void> } {
    let release!: () => void;
    let arrived!: () => void;
    const held = new Promise<void>((r) => (arrived = r));
    this.listHold = new Promise<void>((r) => (release = r)).then(() => undefined);
    this.onListHeld = arrived;
    this.releaseListHold = release;
    return { release, held };
  }
  /** Let go of a roster read still held, so a failed test cannot hold the next one's. */
  releaseHolds(): void {
    this.releaseRegisterHold?.();
    this.releaseRegisterHold = null;
    this.registerHold = null;
    this.onRegisterHeld = null;
    this.releaseListHold?.();
    this.releaseListHold = null;
    this.listHold = null;
    this.onListHeld = null;
  }
  private releaseListHold: (() => void) | null = null;
  private onListHeld: (() => void) | null = null;
  /** When (epoch ms) each delayed assess answer was sent, by host. */
  readonly lateAnswered = new Map<string, number>();
  private verdicts = new Map<string, Verdict>();
  private explainRows = new Map<string, Record<string, unknown>[]>();
  private identifyRows = new Map<string, Record<string, unknown>[]>();
  private enrichRows = new Map<string, EnrichRow>();
  private variantRows = new Map<string, Record<string, unknown>[]>();
  private historyRows = new Map<string, Record<string, unknown>[]>();
  private pqRows = new Map<string, Record<string, unknown>[]>();
  private cohostRows = new Map<string, Record<string, unknown>>();
  private policyFactRows = new Map<string, PolicyFactRow>();
  private presence = new Map<string, PresenceRow>();
  private density = new Map<string, { listedIps: number; announcedIpv4: number; routedPrefixes: number }>();
  /** The keyless tier the mock graph reports. Mutable so a spec can drive
   *  the panel's tier meter to a nearly-spent state and to a spent one. */
  readonly quota: Record<string, string | number | boolean> = {
    plan: "ANONYMOUS",
    isAnonymous: true,
    hourlyLimit: 100,
    hourlyUsed: 6,
    hourlyRemaining: 94,
    dailyLimit: 500,
    dailyRemaining: 466,
    maxQueryDepth: 2,
  };
  /** The public statistics document. Figures are the fixture's own and are
   *  deliberately NOT the production ones: a published capture must not
   *  claim a graph size we did not read at capture time. */
  readonly stats: Record<string, unknown> = {
    updated: Date.now(),
    degraded: false,
    windowHours: 24,
    totals: { queries: 5_699_066, agents: 665, identities: 649, zoneRecords: 12_203 },
    latency: { p50Us: 30, p99Us: 76_083 },
    timeseries: {
      bucketSec: 300,
      // A diurnal swell plus deterministic jitter. Deterministic because a
      // committed capture that re-randomises on every run can never settle;
      // jittered because a clean sine is visibly not traffic, and a figure
      // published from a security product should not look invented.
      queries: Array.from({ length: 96 }, (_, i) => {
        const jitter = Math.sin(i * 2.399963) * Math.cos(i * 0.7853982);
        return {
          t: i,
          ns1: Math.round(60 + 40 * Math.sin(i / 9) + 14 * jitter),
          ns2: Math.round(18_000 + 7_000 * Math.sin(i / 11 + 1) + 2_400 * jitter),
        };
      }),
    },
    graph: { nodes: 7_482_240_523, edges: 39_546_784_832, objects: 47_029_025_355 },
  };
  private pages = new Map<string, string>();
  readonly endpoints: MockEndpoint[] = [];
  /** Monotonic per-instance counter behind every minted identity. */
  private registerSeq = 0;
  /**
   * The agents the plane has already revoked behind the roster's back (from
   * another surface). The roster still lists them; a revoke of one answers
   * "nothing was revoked" in the shape `revokedElsewhereShape` names: the
   * current in-row NOT_FOUND error, or the older ok row with status
   * not_found.
   */
  readonly revokedElsewhere = new Set<string>();
  revokedElsewhereShape: "not-found-error" | "not-found-row" = "not-found-error";
  readonly submits: Record<string, unknown>[] = [];
  readonly device: DeviceFlowMockState = freshDeviceFlow(MOCK_API_KEY);

  /** Put every sign-in knob and record back to rest, so a spec starts from today's answers. */
  resetDeviceFlow(): void {
    // A held answer or page is let go, so a test that failed part-way cannot hang the next one.
    this.releaseTokenHold?.({ status: "pending" });
    this.releaseActivateHold?.();
    this.tokenHold = null;
    this.onTokenHeld = null;
    this.releaseTokenHold = null;
    this.activateHold = null;
    this.onActivateHeld = null;
    this.releaseActivateHold = null;
    Object.assign(this.device, freshDeviceFlow(this.device.apiKey));
  }

  private proxy!: http.Server;
  private tlsServer!: https.Server;
  private tlsPort = 0;
  proxyPort = 0;

  // A faithful local stand-in for the Whisper HTTPS-CONNECT egress endpoint:
  // it demands Proxy-Authorization (Basic, using the egressToken below),
  // records every CONNECT it carries, and tunnels to the same mock TLS
  // terminator so pages still load. op:connect hands the extension THIS
  // proxy's address, so turning the browser-as-endpoint toggle on genuinely
  // routes traffic through it.
  private egressProxy!: http.Server;
  egressPort = 0;
  readonly egressToken = "e2e-mock-egress-token-not-a-credential";
  readonly egressLog: { host: string; at: number }[] = [];
  readonly egressAttempts: { host: string; authed: boolean }[] = [];

  /** A plain-http origin that is reached DIRECT (never via the egress):
   *  the stand-in for a tailnet or LAN service. Records each Host header. */
  private directOrigin!: http.Server;
  directPort = 0;
  readonly directHosts: string[] = [];
  /** The same origin on this machine's private (RFC 1918) interface address,
   *  when it has one AND the caller asked (start({ privateOrigin: true })) AND
   *  a probe from node reached it: a request that ARRIVES there went direct to
   *  a private literal, which "never reached the egress" alone cannot show.
   *  Opt-in, so no other spec opens a listener on the LAN. */
  private directPrivateOrigin: http.Server | null = null;
  directPrivateHost: string | null = null;
  directPrivatePort = 0;

  egressConnects(host: string): number {
    const key = hostKey(host);
    return this.egressLog.filter((r) => r.host === key).length;
  }
  clearEgressLog(): void {
    this.egressLog.length = 0;
    this.egressAttempts.length = 0;
  }

  /** Resolve once the delayed assess answer for `host` has been sent. */
  async waitForLateAnswer(host: string, timeoutMs = 10_000): Promise<void> {
    const key = host.toLowerCase();
    const deadline = Date.now() + timeoutMs;
    while (!this.lateAnswered.has(key)) {
      if (Date.now() > deadline) throw new Error(`no delayed assess answer for ${key}`);
      await new Promise((r) => setTimeout(r, 50));
    }
  }

  /**
   * Resolve once a whisper.assess request naming `host` has reached the graph:
   * the check is then past its start and waiting on the answer. The toolbar's
   * checking tile is not that signal, since it is painted from the commit.
   */
  async waitForAssessRequest(host: string, timeoutMs = 10_000): Promise<void> {
    const key = host.toLowerCase();
    const deadline = Date.now() + timeoutMs;
    const seen = (): boolean =>
      this.log.some(
        (r) => r.host === GRAPH_READ_HOST && r.body.includes("whisper.assess") && r.body.toLowerCase().includes(key),
      );
    while (!seen()) {
      if (Date.now() > deadline) throw new Error(`no assess request for ${key}`);
      await new Promise((r) => setTimeout(r, 25));
    }
  }

  setVerdict(host: string, v: Verdict): void {
    this.verdicts.set(host.toLowerCase(), v);
  }
  setExplain(host: string, rows: Record<string, unknown>[]): void {
    this.explainRows.set(host.toLowerCase(), rows);
  }
  setIdentify(host: string, rows: Record<string, unknown>[]): void {
    this.identifyRows.set(host.toLowerCase(), rows);
  }
  setEnrich(host: string, row: EnrichRow): void {
    this.enrichRows.set(host.toLowerCase(), row);
  }
  setVariants(host: string, rows: Record<string, unknown>[]): void {
    this.variantRows.set(host.toLowerCase(), rows);
  }
  setHistory(host: string, rows: Record<string, unknown>[]): void {
    this.historyRows.set(host.toLowerCase(), rows);
  }
  /** Seed whisper.pq.readiness for a host (the stored post-quantum check). */
  setPqReadiness(host: string, rows: Record<string, unknown>[]): void {
    this.pqRows.set(host.toLowerCase(), rows);
  }
  setCohost(host: string, row: Record<string, unknown>): void {
    this.cohostRows.set(host.toLowerCase(), row);
  }
  /** Seed the protection facts for one destination. An unseeded host is
   *  answered with no row at all: "the graph has never heard of this name". */
  setPolicyFacts(host: string, row: PolicyFactRow): void {
    this.policyFactRows.set(host.toLowerCase(), row);
  }
  /** The physical presence of one ASN: the chain's last rung. */
  setPresence(asn: string, row: PresenceRow): void {
    this.presence.set(asn, row);
  }
  /** How much of an ASN's announced space is listed: the network drill. */
  setDensity(asn: string, row: { listedIps: number; announcedIpv4: number; routedPrefixes: number }): void {
    this.density.set(asn, row);
  }
  /** Serve custom HTML for one fake site (e.g. a page full of links). */
  setPage(host: string, html: string): void {
    this.pages.set(host.toLowerCase(), html);
  }
  /**
   * A page served at one PATH on a host, so a site can frame itself
   * same-origin without recursing into its own document. The
   * host-wide page above stays the fallback for every other path.
   */
  setPagePath(host: string, path: string, html: string): void {
    this.pages.set(`${host.toLowerCase()}${path}`, html);
  }
  addEndpoint(e: MockEndpoint): void {
    this.endpoints.push(e);
  }
  clearEndpoints(): void {
    this.endpoints.length = 0;
    this.revokedElsewhere.clear();
    this.registerScript.length = 0;
    this.registerCalls = 0;
  }
  /** Make every device on the account invisible to the next `reads` list reads (0 shows them at once). */
  hideEndpointsForReads(reads: number): void {
    for (const e of this.endpoints) e.hiddenReads = reads;
  }
  /** How many `register` calls have reached the plane since the roster was last cleared. */
  registerCalls = 0;
  private registerScript: RegisterOutcome[] = [];
  /** Answer the next `register` calls with these outcomes, in order; later calls mint. */
  scriptRegister(...outcomes: RegisterOutcome[]): void {
    this.registerScript.push(...outcomes);
  }
  private registerHold: Promise<void> | null = null;
  private releaseRegisterHold: (() => void) | null = null;
  private onRegisterHeld: (() => void) | null = null;
  /**
   * Hold the answer to the NEXT `register` call until the returned function is
   * called. `held` resolves once that call has arrived and is waiting.
   */
  holdNextRegister(): { release: () => void; held: Promise<void> } {
    let release!: () => void;
    let arrived!: () => void;
    const held = new Promise<void>((r) => (arrived = r));
    this.registerHold = new Promise<void>((r) => (release = r)).then(() => undefined);
    this.onRegisterHeld = arrived;
    this.releaseRegisterHold = release;
    return { release, held };
  }
  clearLog(): void {
    this.log.length = 0;
  }
  requestsTo(host: string): CapturedRequest[] {
    const key = hostKey(host);
    return this.log.filter((r) => r.host === key);
  }

  // Chromium's own service endpoints: browser infrastructure, not the
  // extension. They are excluded from the "who was contacted" set but NOT
  // from the full-log secret scan, which always runs over everything.
  private static readonly BROWSER_INFRA =
    /(^|\.)(google\.com|googleapis\.com|gstatic\.com|gvt1\.com|googleusercontent\.com|chromium\.org)$/;

  contactedHosts(): string[] {
    return [
      ...new Set(
        this.log
          .filter((r) => r.scheme !== "connect")
          .map((r) => r.host)
          .filter((h) => !E2ENetwork.BROWSER_INFRA.test(h)),
      ),
    ];
  }

  async start(opts: { privateOrigin?: boolean } = {}): Promise<void> {
    const { key, cert } = makeSelfSignedCert();

    // The TLS terminator: every CONNECT is piped here; SNI/Host routing
    // then serves the same mock handler as plain HTTP.
    this.tlsServer = https.createServer({ key, cert }, (req, res) => {
      void this.handle("https", req, res);
    });
    await new Promise<void>((r) => this.tlsServer.listen(0, "127.0.0.1", r));
    this.tlsPort = (this.tlsServer.address() as net.AddressInfo).port;

    this.proxy = http.createServer((req, res) => {
      // Absolute-URI plain-HTTP proxy request: http://host/path
      const m = /^http:\/\/([^/]+)(\/.*)?$/.exec(req.url ?? "");
      if (!m) {
        res.writeHead(400).end("bad proxy request");
        return;
      }
      void this.handle("http", req, res, m[1], m[2] ?? "/");
    });
    this.proxy.on("connect", (req, clientSocket, head) => {
      const host = authorityHost(req.url ?? "");
      this.log.push({ scheme: "connect", method: "CONNECT", host, path: "", body: "", key: null, at: Date.now() });
      if (this.graphMode === "down" && (host === GRAPH_READ_HOST || host === GRAPH_CONTROL_HOST)) {
        clientSocket.destroy();
        return;
      }
      const upstream = net.connect(this.tlsPort, "127.0.0.1", () => {
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      upstream.on("error", () => clientSocket.destroy());
      clientSocket.on("error", () => upstream.destroy());
    });
    await new Promise<void>((r) => this.proxy.listen(0, "127.0.0.1", r));
    this.proxyPort = (this.proxy.address() as net.AddressInfo).port;

    // The Whisper egress endpoint stand-in (auth-required CONNECT proxy).
    this.egressProxy = http.createServer((req, res) => {
      // An absolute-form GET is a plain-http request routed here; record it
      // so "zero attempts" also covers http destinations.
      if ((req.url ?? "").startsWith("http://")) {
        this.egressAttempts.push({ host: new URL(req.url!).hostname.toLowerCase(), authed: false });
      }
      res.writeHead(405).end("egress endpoint speaks CONNECT only");
    });
    this.egressProxy.on("connect", (req, clientSocket, head) => {
      const host = authorityHost(req.url ?? "");
      const auth = req.headers["proxy-authorization"];
      const expected = "Basic " + Buffer.from(`w:${this.egressToken}`).toString("base64");
      this.egressAttempts.push({ host, authed: auth === expected });
      if (auth !== expected) {
        // Challenge (or reject a bad credential): the browser re-issues with
        // the credential onAuthRequired supplies.
        clientSocket.write(
          'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="whisper-egress"\r\nContent-Length: 0\r\n\r\n',
        );
        clientSocket.end();
        return;
      }
      this.egressLog.push({ host, at: Date.now() });
      const upstream = net.connect(this.tlsPort, "127.0.0.1", () => {
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      upstream.on("error", () => clientSocket.destroy());
      clientSocket.on("error", () => upstream.destroy());
    });
    await new Promise<void>((r) => this.egressProxy.listen(0, "127.0.0.1", r));
    this.egressPort = (this.egressProxy.address() as net.AddressInfo).port;

    const directHandler: http.RequestListener = (req, res) => {
      this.directHosts.push(String(req.headers.host ?? "").toLowerCase());
      res.writeHead(200, { "content-type": "text/html" }).end("<title>direct-origin</title>direct");
    };
    this.directOrigin = http.createServer(directHandler);
    await new Promise<void>((r) => this.directOrigin.listen(0, "127.0.0.1", r));
    this.directPort = (this.directOrigin.address() as net.AddressInfo).port;
    const privateHost = opts.privateOrigin ? privateInterfaceAddress() : null;
    if (privateHost) {
      const srv = http.createServer(directHandler);
      const bound = await new Promise<boolean>((resolve) => {
        srv.once("error", () => resolve(false));
        srv.listen(0, privateHost, () => resolve(true));
      });
      // Probe it once from node: an address that is bound but not reachable
      // (a firewall, a VPN) counts as "no address", never as a failure later.
      const port = bound ? (srv.address() as net.AddressInfo).port : 0;
      const reachable =
        bound &&
        (await new Promise<boolean>((resolve) => {
          const req = http.get({ host: privateHost, port, path: "/", timeout: 1500 }, (res) => {
            res.resume();
            resolve(res.statusCode === 200);
          });
          req.on("timeout", () => {
            req.destroy();
            resolve(false);
          });
          req.on("error", () => resolve(false));
        }));
      this.directHosts.length = 0; // the probe is not a browser request
      if (reachable) {
        this.directPrivateOrigin = srv;
        this.directPrivateHost = privateHost;
        this.directPrivatePort = port;
      } else if (bound) {
        srv.closeAllConnections?.();
        await new Promise((r) => srv.close(r));
      }
    }
  }

  /**
   * http.Server.close() stops ACCEPTING and then waits for every live
   * connection to end; it does not close them. The egress proxy hijacks its
   * sockets on 'connect' and pipes them into the TLS server, so one
   * half-open tunnel surviving the browser's teardown means the callback
   * never fires and the caller's afterAll hook times out instead. That is
   * load-dependent, so an idle box never sees it and a loaded one does -
   * which is exactly how it got mistaken for an environmental flake.
   * closeAllConnections() first makes the shutdown bounded.
   */
  async stop(): Promise<void> {
    for (const srv of [this.proxy, this.tlsServer, this.egressProxy, this.directOrigin, this.directPrivateOrigin]) {
      srv?.closeAllConnections?.();
    }
    await new Promise((r) => this.proxy.close(r));
    await new Promise((r) => this.tlsServer.close(r));
    await new Promise((r) => this.egressProxy.close(r));
    await new Promise((r) => this.directOrigin.close(r));
    if (this.directPrivateOrigin) await new Promise((r) => this.directPrivateOrigin!.close(r));
  }

  private async handle(
    scheme: "http" | "https",
    req: http.IncomingMessage,
    res: http.ServerResponse,
    hostOverride?: string,
    pathOverride?: string,
  ): Promise<void> {
    const rawHost = hostOverride ?? req.headers.host ?? "";
    const host = authorityHost(rawHost);
    const path = pathOverride ?? req.url ?? "/";
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks).toString("utf8");
    const rawKey = req.headers["x-api-key"];
    const key = typeof rawKey === "string" && rawKey !== "" ? rawKey : null;
    this.log.push({ scheme, method: req.method ?? "GET", host, path, body, key, at: Date.now() });

    if (host === GRAPH_READ_HOST || host === GRAPH_CONTROL_HOST) {
      // A graph that answers KEYED requests but sheds every KEYLESS one.
      // Guard's whole public tier rides the keyless arm, so the behaviour
      // that matters is that a shed degrades HONESTLY, to unknown and never
      // to a false clean. This is the fixture that can produce the false
      // clean, so a client that let an error stand in for an answer fails
      // here rather than in someone's browser.
      if (this.graphMode === "keylessShed" && key === null) {
        res
          .writeHead(504, { "content-type": "application/json" })
          .end('{"error":"graph_timeout","detail":"the graph could not answer right now - retry shortly"}');
        return;
      }
      return this.serveGraph(path, body, res);
    }
    if (host === CONSOLE_HOST) return this.serveConsole(path, body, res);
    if (host === RDAP_HOST) return this.serveRdap(path, res);
    if (host === NIC_HOST) return this.serveStats(path, res);
    if (host === CORPUS_HOST) {
      res.writeHead(404, { "content-type": "text/plain" }).end("no corpus published in e2e");
      return;
    }
    return this.serveFakeSite(host, path, res);
  }

  // ------------------------------------------------------------ mock graph

  private async serveGraph(path: string, body: string, res: http.ServerResponse): Promise<void> {
    if (this.graphMode === "down") {
      res.destroy();
      return;
    }
    if (this.graphMode === "http500") {
      res.writeHead(500, { "content-type": "application/json" }).end('{"title":"boom"}');
      return;
    }
    if (this.graphMode === "slow" || this.graphDelayMs > 0) {
      const delay = this.graphMode === "slow" ? 10_000 : this.graphDelayMs;
      await new Promise((r) => setTimeout(r, delay));
      if (this.graphMode === "slow") {
        res.destroy();
        return;
      }
    }
    if (path !== "/api/query") {
      res.writeHead(404).end();
      return;
    }
    let parsed: { query?: string; parameters?: Record<string, unknown> };
    try {
      parsed = JSON.parse(body) as typeof parsed;
    } catch {
      res.writeHead(400).end();
      return;
    }
    const q = parsed.query ?? "";
    for (const needle of this.failQueries) {
      if (q.includes(needle)) {
        res
          .writeHead(500, { "content-type": "application/json" })
          .end('{"title":"deliberate partial outage for this query"}');
        return;
      }
    }
    const params = parsed.parameters ?? {};
    const rows: Record<string, unknown>[] = [];
    for (const [needle, ms] of this.queryDelayMs) {
      if (q.includes(needle)) await new Promise((r) => setTimeout(r, ms));
    }

    // The control plane rides the SAME endpoint: a bare CALL whisper.agents.
    if (q.includes("whisper.agents")) {
      if (this.listHold && q.includes("op:'list'")) {
        const hold = this.listHold;
        this.listHold = null;
        // The roster this read saw when it arrived, however long it is held.
        const seen = [...this.endpoints];
        this.onListHeld?.();
        await hold;
        return this.serveAgents(q, res, seen);
      }
      if (q.includes("op:'register'")) {
        this.registerCalls++;
        if (this.registerHold) {
          const hold = this.registerHold;
          this.registerHold = null;
          this.onRegisterHeld?.();
          await hold;
        }
      }
      return this.serveAgents(q, res);
    }

    if (q.includes("whisper.assess")) {
      const hs = Array.isArray(params["hs"]) ? (params["hs"] as string[]) : [];
      const delayed = hs.filter((h) => this.assessDelayMs.has(h.toLowerCase()));
      if (delayed.length > 0) {
        const ms = Math.max(...delayed.map((h) => this.assessDelayMs.get(h.toLowerCase()) ?? 0));
        await new Promise((r) => setTimeout(r, ms));
        // Recorded once the delay has elapsed, just before the answer is
        // sent, so a spec waits on this event rather than on a guessed sleep.
        for (const h of delayed) this.lateAnswered.set(h.toLowerCase(), Date.now());
      }
      for (const h of hs) {
        const v = this.verdicts.get(h.toLowerCase());
        rows.push(
          v
            ? {
                host: h.toLowerCase(), band: v.band, coverage: v.coverage,
                label: v.label, sub_labels: v.subLabels ?? [],
              }
            : { host: h.toLowerCase(), band: "UNKNOWN", coverage: "no-data", label: "unknown", sub_labels: [] },
        );
      }
      const bodyHeld = hs.filter((h) => this.assessBodyDelayMs.has(h.toLowerCase()));
      if (bodyHeld.length > 0) {
        const ms = Math.max(...bodyHeld.map((h) => this.assessBodyDelayMs.get(h.toLowerCase()) ?? 0));
        res.writeHead(200, { "content-type": "application/json" });
        res.flushHeaders();
        await new Promise((r) => setTimeout(r, ms));
        for (const h of bodyHeld) this.lateAnswered.set(h.toLowerCase(), Date.now());
        // The reader may have given up by now; ending a closed answer is harmless.
        res.end(JSON.stringify({ columns: [], rows, statistics: { rowCount: rows.length } }));
        return;
      }
    } else if (q.includes("whisper.explain")) {
      const h = String(params["h"] ?? "").toLowerCase();
      rows.push(...(this.explainRows.get(h) ?? []));
    } else if (q.includes("whisper.identify")) {
      // Both single ($h) and batched ($hs) forms.
      const hs = Array.isArray(params["hs"])
        ? (params["hs"] as string[])
        : [String(params["h"] ?? "")];
      for (const h of hs) rows.push(...(this.identifyRows.get(h.toLowerCase()) ?? []));
    } else if (q.includes("whisper.variants")) {
      const h = String(params["h"] ?? "").toLowerCase();
      rows.push(...(this.variantRows.get(h) ?? []));
    } else if (q.includes("whisper.pq.readiness")) {
      const h = String(params["h"] ?? "").toLowerCase();
      rows.push(...(this.pqRows.get(h) ?? []));
    } else if (q.includes("whisper.history")) {
      const h = String(params["h"] ?? "").toLowerCase();
      rows.push(...(this.historyRows.get(h) ?? []));
    } else if (q.includes("whisper.submit")) {
      this.submits.push(params["a"] as Record<string, unknown>);
      rows.push({ accepted: true });
    } else if (q.includes("whisper.quota")) {
      // The keyless tier, as key/value rows - the shape the real procedure
      // answers in. Configurable so a spec can drive the meter to its edges.
      for (const [k, v] of Object.entries(this.quota)) rows.push({ key: k, value: v });
    } else if (q.includes("whisper.asnThreatDensity")) {
      const asn = String(params["a"] ?? "");
      const d = this.density.get(asn);
      // Unseeded answers with NO ROWS rather than with zeroes: "the graph
      // holds no measurement" and "the measurement is zero" are different
      // facts and the client has to be able to tell them apart.
      if (d) {
        rows.push({
          asn,
          listedIps: d.listedIps,
          announcedIpv4: d.announcedIpv4,
          densityRatio: d.announcedIpv4 > 0 ? d.listedIps / d.announcedIpv4 : 0,
          routedPrefixes: d.routedPrefixes,
          coverage: "computed",
        });
      }
    } else if (q.includes("whisper.enrich")) {
      // Both the single ($h) and the batched ($hs) form, because the product
      // uses both: the chain walks one name, the dashboard enriches a page
      // of destinations in one request.
      const hs = Array.isArray(params["hs"])
        ? (params["hs"] as string[])
        : [String(params["h"] ?? "")];
      for (const raw of hs) {
        const h = raw.toLowerCase();
        const e = this.enrichRows.get(h);
        rows.push(
          e
            ? {
                name: h,
                owner: e.owner ?? null,
                country: e.country ?? null,
                asn: e.asn ?? null,
                band: e.verdict ?? "UNKNOWN",
                prevalence: e.prevalence ?? null,
                coverage: e.owner ? "full" : "no-data",
              }
            : { name: h, owner: null, country: null, asn: null, band: "UNKNOWN", prevalence: null, coverage: "no-data" },
        );
      }
    } else if (q.includes("rpkiStatus") && q.includes("countries")) {
      // The policy-consequence read: one row per destination the graph knows,
      // and NO row for one it does not.
      const hs = Array.isArray(params["hosts"]) ? (params["hosts"] as string[]) : [];
      for (const raw of hs) {
        const h = raw.toLowerCase();
        const f = this.policyFactRows.get(h);
        if (!f) continue;
        rows.push({
          host: h,
          band: f.band ?? null,
          sanctioned: f.sanctioned ?? false,
          tor: f.tor ?? false,
          rpkiReason: f.rpkiReason ?? null,
          countries: f.countries ?? [],
        });
      }
    } else if (q.includes("whisper.resolve")) {
      const h = String(params["h"] ?? "").toLowerCase();
      const e = this.enrichRows.get(h);
      rows.push({
        host: h,
        a: e?.ip ? [e.ip] : [],
        aaaa: [],
        freshest_observation_ms: null,
        coverage: e?.ip ? "resolved" : "no-data",
      });
    } else if (params["ip"] !== undefined && q.includes("ANNOUNCED_BY") && q.includes("ROUTES")) {
      // The chain's route rung: IP -> ANNOUNCED_PREFIX -> ASN.
      //
      // The `$ip` binding is what makes this branch specific, and it is not
      // decoration. Without it this arm also swallowed the KEYED enrichment
      // query, which walks ANNOUNCED_BY->ROUTES too but binds `$hosts` - so
      // it answered with the no-rows shape of a different question, every
      // keyed surface in this suite silently fell back to the name-derived
      // row, and nothing failed. A branch keyed on a substring two queries
      // share is a fixture quietly answering the wrong one.
      const ip = String(params["ip"] ?? "");
      for (const e of this.enrichRows.values()) {
        if (e.ip !== ip || !e.prefix) continue;
        rows.push({ prefix: e.prefix, threatNeighbors: e.threatNeighbors ?? null, asn: e.asn ?? null });
        break;
      }
    } else if (q.includes("LOCATED_IN") && !q.includes("RESOLVES_TO")) {
      // The chain's place rung: which city the representative address sits in.
      const ip = String(params["ip"] ?? "");
      for (const e of this.enrichRows.values()) {
        if (e.ip !== ip || !e.city) continue;
        rows.push({ city: e.city, country: e.country ?? null });
        break;
      }
    } else if (q.includes("AS_PRESENT_AT")) {
      // The chain's physical rung: the buildings and exchanges the operator
      // of this network is present in.
      const asn = String(params["a"] ?? "");
      const pres = this.presence.get(asn);
      if (pres) {
        if (pres.facilities.length > 0) {
          rows.push({ t: "AS_PRESENT_AT", n: pres.facilityCount ?? pres.facilities.length, sample: pres.facilities.slice(0, 3) });
        }
        if (pres.exchanges.length > 0) {
          rows.push({ t: "IX_MEMBER", n: pres.exchangeCount ?? pres.exchanges.length, sample: pres.exchanges.slice(0, 3) });
        }
      }
    } else if (q.includes("ANNOUNCED_BY") && q.includes("cohosted")) {
      // The destination drill (co-hosting fan-in).
      const h = String(params["h"] ?? "").toLowerCase();
      const row = this.cohostRows.get(h);
      if (row) rows.push(row);
    } else if (q.includes("RESOLVES_TO")) {
      // Enrichment: keyed (RETURN ... asn, owner ...), keyless geo, keyless net.
      const hs = Array.isArray(params["hosts"]) ? (params["hosts"] as string[]) : [];
      const wantNet = q.includes("prefix") && q.includes("threatNeighbors") && !q.includes("city");
      const wantGeoOnly = q.includes("city") && !q.includes("owner");
      for (const h of hs) {
        const e = this.enrichRows.get(h.toLowerCase());
        if (!e) continue;
        if (wantNet) {
          rows.push({ host: h.toLowerCase(), prefix: e.prefix ?? null, threatNeighbors: null });
        } else if (wantGeoOnly) {
          rows.push({ host: h.toLowerCase(), ip: e.ip ?? null, city: e.city ?? null, verdict: e.verdict ?? null });
        } else {
          rows.push({
            host: h.toLowerCase(),
            ip: e.ip ?? null,
            city: e.city ?? null,
            country: e.country ?? null,
            asn: e.asn ?? null,
            owner: e.owner ?? null,
            asnName: e.asnName ?? null,
            verdict: e.verdict ?? null,
          });
        }
      }
    }

    this.answered.push({ query: q, host: String(params["h"] ?? "").toLowerCase(), at: Date.now() });
    res
      .writeHead(200, { "content-type": "application/json" })
      .end(JSON.stringify({ columns: [], rows, statistics: { rowCount: rows.length } }));
  }

  // ---------------------------------------------- mock control plane (agents)

  private serveAgents(query: string, res: http.ServerResponse, roster?: MockEndpoint[]): void {
    const opMatch = /op:'([a-z]+)'/.exec(query);
    const op = opMatch?.[1] ?? "";
    let result: { columns: string[]; rows: unknown[] } = { columns: [], rows: [] };

    if (op === "list") {
      result = {
        columns: ["kind", "item"],
        rows: (roster ?? this.endpoints)
          .filter((e) => {
            // A device the list has not caught up with yet: one read fewer to wait.
            if ((e.hiddenReads ?? 0) > 0) {
              e.hiddenReads = (e.hiddenReads ?? 0) - 1;
              return false;
            }
            return true;
          })
          .map((e) => [
          "agents",
          {
            agent: e.agent,
            address: e.address,
            fqdn: e.fqdn ?? `${e.agent}.${MOCK_TENANT}.agents.whisper.online.`,
            label: e.label,
            device: e.device ? "true" : undefined,
            created: e.created ?? Date.now(),
            state: e.state ?? "active",
          },
        ]),
      };
    } else if (op === "agent") {
      const addrMatch = /agent:'([^']+)'/.exec(query);
      const e = this.endpoints.find((x) => x.agent === addrMatch?.[1]);
      const c = e?.counters ?? {};
      result = {
        columns: [
          "agent", "address", "fqdn", "label", "state", "last_seen",
          "dns_queries", "dns_blocked", "dns_nxdomain", "connections_total", "bytes_up", "bytes_down",
        ],
        rows: e
          ? [[
              e.agent, e.address, e.fqdn ?? "", e.label, e.state ?? "active", c["last_seen"] ?? Date.now(),
              c["dns_queries"] ?? 0, c["dns_blocked"] ?? 0, c["dns_nxdomain"] ?? 0,
              c["connections_total"] ?? 0, c["bytes_up"] ?? 0, c["bytes_down"] ?? 0,
            ]]
          : [],
      };
    } else if (op === "logs") {
      const agentMatch = /agent:'([^']+)'/.exec(query);
      const e = this.endpoints.find((x) => x.agent === agentMatch?.[1]);
      const cols = ["ts", "kind", "qname", "qtype", "rcode", "decision", "source", "answer", "latency_ms", "agent", "peer"];
      result = {
        columns: cols,
        rows: (e?.logs ?? []).map((r) => cols.map((c) => (r as Record<string, unknown>)[c] ?? null)),
      };
    } else if (op === "register") {
      const labelMatch = /label:'([^']*)'/.exec(query);
      // Minted from a per-instance COUNTER, not Math.random(). Both are
      // unique within a run, which is all the mock needs; only the counter is
      // reproducible ACROSS runs, and that matters because these two strings
      // are rendered into four committed screenshots. With random ones, every
      // `npm run e2e` left four PNGs modified for no reason anyone could see,
      // so the repo could never be clean after its own test suite and real
      // capture churn was indistinguishable from noise.
      const outcome = this.registerScript.shift() ?? "mint";
      const refusal = (status: number, code: string, message: string, retryable: boolean): void => {
        const envelope = {
          columns: ["op", "ok", "status", "result", "error", "retry_after"],
          rows: [{ op, ok: false, status, result: null, retry_after: null, error: { code, message, retryable } }],
        };
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(envelope));
      };
      if (outcome === "transport") {
        res.writeHead(500, { "content-type": "application/json" }).end('{"title":"deliberate register outage"}');
        return;
      }
      if (outcome === "refuse") {
        refusal(403, "AGENT_LIMIT", "this account is over its device limit", false);
        return;
      }
      if (outcome === "already") {
        refusal(409, "ALREADY_REGISTERED", "this device is already registered", false);
        return;
      }
      const n = ++this.registerSeq;
      const agent = `agent-e2e${n.toString(16).padStart(10, "0")}`;
      const address = `2a04:2a01:e2e:${n.toString(16).padStart(4, "0")}::1`;
      const e: MockEndpoint = { agent, address, label: labelMatch?.[1] ?? "device", device: true, state: "active", logs: [] };
      if (typeof outcome === "object") {
        e.hiddenReads = outcome.hiddenReads;
        this.endpoints.push(e);
        result = {
          columns: ["token", "doh_url", "dot_host", "resolver_ip", "address", "label", "member"],
          rows: [["tok-e2e", "https://doh.example/dns-query", "dot.example", "2001:db8::53", address, e.label, "member-e2e"]],
        };
      } else {
        this.endpoints.push(e);
        result = { columns: ["agent", "address", "label"], rows: [[agent, address, e.label]] };
      }
    } else if (op === "policy") {
      // The per-device policy, faithful to the engine: a body arg replaces
      // the WHOLE rule set; no body reads back what is in force. Output is
      // the ["key","value"] entry-row shape with a leading ["device", addr].
      const agentMatch = /agent:'([^']+)'/.exec(query);
      const e = this.endpoints.find((x) => x.agent === agentMatch?.[1]);
      if (e) {
        const list = (name: string): string[] | null => {
          const m = new RegExp(`${name}:\\[([^\\]]*)\\]`).exec(query);
          if (!m) return null;
          return [...(m[1] ?? "").matchAll(/'([^']*)'/g)].map((x) => x[1] ?? "");
        };
        const block = list("block");
        const allow = list("allow");
        const bundles = list("bundles");
        const defMatch = /default:'([a-z]+)'/.exec(query);
        if (block || allow || bundles || defMatch) {
          e.policy = {
            block: block ?? [],
            allow: allow ?? [],
            default: defMatch?.[1] === "deny" || defMatch?.[1] === "block" ? "deny" : "allow",
            bundles: bundles ?? [],
          };
        }
        const p = e.policy ?? { block: [], allow: [], default: "allow", bundles: [] };
        result = {
          columns: ["key", "value"],
          rows: [
            ["device", e.address],
            ["default", p.default],
            ["mode", "hybrid"],
            ...p.block.map((b) => ["block", b]),
            ...p.allow.map((a) => ["allow", a]),
            ...p.bundles.map((b) => ["bundle", b]),
          ],
        };
      }
    } else if (op === "revoke") {
      // An unknown selector, or one revoked already, answers "nothing was
      // revoked" in either of the plane's two shapes (see revokedElsewhere).
      const agentMatch = /agent:'([^']+)'/.exec(query);
      const selector = agentMatch?.[1] ?? "";
      const idx = this.endpoints.findIndex((x) => x.agent === selector);
      const gone = this.revokedElsewhere.has(selector);
      if (gone) {
        // The plane no longer lists it either: the roster refresh drops it.
        if (idx >= 0) this.endpoints.splice(idx, 1);
        this.revokedElsewhere.delete(selector);
      }
      if ((gone || idx < 0) && this.revokedElsewhereShape === "not-found-error") {
        const envelope = {
          columns: ["op", "ok", "status", "result", "error", "retry_after"],
          rows: [{
            op, ok: false, status: 404, result: null, retry_after: null,
            error: {
              code: "NOT_FOUND",
              message: `nothing was revoked: no agent of yours matches '${selector}'. If you revoked it before, there is nothing left to revoke`,
              retryable: false,
            },
          }],
        };
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(envelope));
        return;
      }
      if (gone) {
        result = { columns: ["agent", "status"], rows: [[selector, "not_found"]] };
      } else if (idx >= 0) {
        const gone = this.endpoints.splice(idx, 1)[0];
        result = { columns: ["agent", "status"], rows: [[gone?.agent ?? "", "revoked"]] };
      } else {
        result = { columns: ["agent", "status"], rows: [[agentMatch?.[1] ?? "", "not_found"]] };
      }
    } else if (op === "connect") {
      const agentMatch = /agent:'([^']+)'/.exec(query);
      const e = this.endpoints.find((x) => x.agent === agentMatch?.[1]);
      // Hand back THIS process's local egress endpoint so the browser is
      // genuinely routed through it (an http-scheme CONNECT proxy locally;
      // the production endpoint is the https egress on :443).
      result = {
        columns: ["http_proxy", "connection_string", "address"],
        rows: [[
          `http://w:${this.egressToken}@127.0.0.1:${this.egressPort}`,
          `socks5h://w:${this.egressToken}@127.0.0.1:${this.egressPort}`,
          e?.address ?? "",
        ]],
      };
    }

    const envelope = {
      columns: ["op", "ok", "status", "result", "error", "retry_after"],
      rows: [{ op, ok: true, status: 200, result, error: null, retry_after: null }],
    };
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(envelope));
  }

  // ------------------------------------------------ mock rdap (keyless)

  /**
   * The public statistics document. A plain GET with no query string, no
   * header and no body: this method deliberately ignores everything about
   * the request except the path, because that is the whole privacy claim
   * the surface makes about this endpoint.
   */
  private serveStats(path: string, res: http.ServerResponse): void {
    if (this.statsDown) {
      res.destroy();
      return;
    }
    if (!path.startsWith("/stats/data.json")) {
      res.writeHead(404, { "content-type": "text/plain" }).end("not found");
      return;
    }
    res
      .writeHead(200, { "content-type": "application/json;charset=utf-8", "cache-control": "public, max-age=30" })
      .end(JSON.stringify(this.stats));
  }

  private serveRdap(path: string, res: http.ServerResponse): void {
    const url = new URL(path, "https://rdap.whisper.online");
    if (url.pathname === "/verify-identity") {
      const ip = (url.searchParams.get("ip") ?? "").toLowerCase();
      const known = this.endpoints.find((e) => e.address.toLowerCase() === ip);
      const body = known
        ? {
            is_whisper_agent: true,
            fqdn: known.fqdn ?? `${known.agent}.${MOCK_TENANT}.agents.whisper.online`,
            dane_ok: true,
            jws_ok: true,
            evidence: { address: ip, posture: "tier1.5" },
          }
        : { is_whisper_agent: false, evidence: { address: ip, ptr: null }, detail: "no Whisper agent identity anchors this address" };
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(body));
      return;
    }
    if (url.pathname.startsWith("/ip/")) {
      res.writeHead(200, { "content-type": "application/json" }).end(
        JSON.stringify({ objectClassName: "ip network", handle: "e2e", type: "Whisper agent identity" }),
      );
      return;
    }
    res.writeHead(404).end();
  }

  // --------------------------------------------------- mock console (8628)

  private tokenHold: Promise<Record<string, string>> | null = null;
  private onTokenHeld: (() => void) | null = null;
  /**
   * Hold the answer to the NEXT poll of the token endpoint until `release` is
   * called with the answer to give. `held` resolves once that poll has arrived
   * and is waiting. The answer is not counted as a poll until it is given.
   */
  holdNextToken(): { release: (answer: Record<string, string>) => void; held: Promise<void> } {
    let release!: (answer: Record<string, string>) => void;
    let arrived!: () => void;
    const held = new Promise<void>((r) => (arrived = r));
    this.tokenHold = new Promise<Record<string, string>>((r) => (release = r));
    this.onTokenHeld = arrived;
    this.releaseTokenHold = release;
    return { release, held };
  }
  private releaseTokenHold: ((answer: Record<string, string>) => void) | null = null;
  private activateHold: Promise<void> | null = null;
  private releaseActivateHold: (() => void) | null = null;
  private onActivateHeld: (() => void) | null = null;
  /**
   * Hold the answer to the NEXT visit of the approval page until `release` is
   * called, so the tab that opened it is still loading. `held` resolves once
   * the request has arrived and is waiting.
   */
  holdNextActivate(): { release: () => void; held: Promise<void> } {
    let release!: () => void;
    let arrived!: () => void;
    const held = new Promise<void>((r) => (arrived = r));
    this.activateHold = new Promise<void>((r) => (release = r));
    this.onActivateHeld = arrived;
    this.releaseActivateHold = release;
    return { release, held };
  }

  private async serveConsole(path: string, body: string, res: http.ServerResponse): Promise<void> {
    if (path === "/api/device/authorize") {
      const d = this.device;
      d.authorizeBodies.push(body);
      const n = d.authorizeBodies.length;
      const code = d.userCodes[Math.min(n, d.userCodes.length) - 1] ?? "E2E-CODE";
      res.writeHead(200, { "content-type": "application/json" }).end(
        JSON.stringify({
          device_code: `e2e-device-code-${n}`,
          user_code: code,
          verification_uri: d.verificationUri ?? "https://console.whisper.security/activate",
          verification_uri_complete: d.verificationUri ?? `https://console.whisper.security/activate?user_code=${code}`,
          interval: 1,
          expires_in: d.expiresIn,
        }),
      );
      return;
    }
    if (path === "/api/device/token") {
      const d = this.device;
      d.polls++;
      let deviceCode = "";
      try {
        deviceCode = String((JSON.parse(body) as { device_code?: unknown }).device_code ?? "");
      } catch {
        // a body that is not JSON is recorded with no code
      }
      let answer: Record<string, string>;
      if (this.tokenHold) {
        const hold = this.tokenHold;
        this.tokenHold = null;
        this.onTokenHeld?.();
        answer = await hold;
      } else if (d.denyNext) {
        d.denyNext = false;
        answer = { status: "denied", error: "access_denied" };
      } else if (!d.holdApproval && d.approveVisited && d.polls >= d.pollsUntilApproved) {
        answer = { status: "approved", api_key: d.apiKey };
      } else {
        answer = { status: "pending" };
      }
      d.tokenAnswers.push({ deviceCode, status: answer["status"]! });
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(answer));
      return;
    }
    if (path.startsWith("/activate")) {
      if (this.activateHold) {
        const hold = this.activateHold;
        this.activateHold = null;
        this.onActivateHeld?.();
        await hold;
      }
      this.device.approveVisited = true;
      res
        .writeHead(200, { "content-type": "text/html; charset=utf-8" })
        .end("<!doctype html><title>Whisper console</title><h1>Sign-in approved (e2e mock)</h1>");
      return;
    }
    res.writeHead(404).end();
  }

  // ------------------------------------------------------------- fake web

  private serveFakeSite(host: string, path: string, res: http.ServerResponse): void {
    const custom = this.pages.get(host + path.split("?")[0]) ?? this.pages.get(host);
    if (custom !== undefined) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(custom);
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(
      `<!doctype html>
<html><head><title>${host}</title></head>
<body>
  <h1>e2e page for ${host}</h1>
  <p>path: ${path.split("?")[0]}</p>
  <form action="/login" method="post">
    <input type="text" name="user" autocomplete="username">
    <input type="password" name="pass" autocomplete="current-password">
    <button type="submit">Log in</button>
  </form>
</body></html>`,
    );
  }
}
