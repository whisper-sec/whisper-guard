// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// All endpoints and tunables in one place. Six Whisper hosts exist, each
// with one narrow purpose; browsing hostnames go to exactly ONE of them:
//
//   graph.whisper.online      the graph front door. Two arms on one host: the
//                             safety check + enrichment (hostname only, keyed
//                             or not), which is the ONLY thing a browsing
//                             hostname ever reaches, and the keyed control
//                             plane (whisper.agents) for the fleet roster,
//                             enrollment and egress, which is never called
//                             without a key and never carries a hostname
//   edr.whisper.security      the Whisper console (the EDR console, where a
//                             signed-in reader's endpoints and agents live).
//                             The ONE place this extension ever SENDS a
//                             reader. Nothing is fetched from it
//   console.whisper.security  the sign-in origin. Two unauthenticated
//                             device-flow endpoints are fetched from it; no
//                             browsing data is sent. It is not a destination,
//                             with ONE deliberate exception: the popup's
//                             post-quantum row opens its home page (see
//                             PQ_CONSOLE_URL), on the reader's click, with no
//                             hostname or other browsing data in the address
//   get.whisper.online        detector corpus updates only (no browsing data)
//   nic.whisper.online        the public network statistics document: the live
//                             size of the graph and the resolvers' own pulse. A
//                             plain GET of a public file with no query string,
//                             no header and no body, so nothing about the
//                             reader can ride on it
//   rdap.whisper.online       public endpoint-identity verification (IP literals only)
//
// One graph host, two arms. graph.whisper.online answers both the keyless
// read arm and the keyed control arm, so Guard needs one host permission,
// one privacy sentence and one endpoint to explain to a user.
//
// The two constants below therefore name the same host, and that is
// deliberate rather than redundant: the RULES differ even where the host
// does not. A read is keyless-capable and carries a bare hostname; a control
// call is always keyed and carries no browsing datum. Those are properties
// of the REQUEST, not of the hostname, which is why they are worth naming
// separately and why graphQuery defaults to the READ endpoint, so a browsing
// hostname cannot reach the control path by omission.
//
// Both invariants are pinned from the outside in e2e/graph-endpoints.spec.ts,
// together with the one that matters most to a signed-out user: when the
// graph cannot answer a keyless read, the verdict degrades to UNKNOWN and
// never to a false clean.

/** Graph READS: assess, identify, explain, variants, history, submit, enrichment. */
export const GRAPH_QUERY_URL = "https://graph.whisper.online/api/query";
/** The keyed CONTROL plane (whisper.agents). Never carries a browsing hostname. */
export const CONTROL_QUERY_URL = "https://graph.whisper.online/api/query";
/**
 * The bare graph hostname, for the privacy sentences the UI shows. Derived
 * from the URL above rather than written twice, because a promise about where
 * a hostname went is only worth anything if it cannot drift from where it
 * actually goes.
 */
export const GRAPH_HOST = new URL(GRAPH_QUERY_URL).hostname;

/**
 * The console, and the ONE address this extension ever sends a reader to.
 * Every "open the console" affordance in the product resolves here.
 *
 * It is the EDR console, the product whose design system theme.css
 * carries. It moved here from its old whisper.online name on 2026-11-06,
 * and that name now answers only a 301 to this one, so a link that kept it
 * sent every reader through a redirect to a host we never named.
 *
 * It is deliberately NOT the host the sign-in flow talks to. That origin
 * is the account console (sign-in and API keys), a different product, and
 * on 2026-09-01 it answered a signed-out visitor with HTTP 404 on every
 * page, which is how a button labelled "Open in console" once opened a
 * dead end. Measured on 2026-11-15, this host answers a signed-out visitor
 * 307 to the shared sign-in page, which returns the reader here afterwards.
 */
export const CONSOLE_URL = "https://edr.whisper.security";

/**
 * The sign-in ORIGIN: where the RFC 8628 device-authorization endpoints
 * actually live, and the only thing this constant is for. It is auth
 * machinery: this constant is never navigated to. The one link to that
 * origin is the post-quantum "Full report" link, which uses PQ_CONSOLE_URL.
 *
 * They are not on CONSOLE_URL and cannot be moved there by us: CONSOLE_URL
 * gates its whole /api surface behind a session, which a browserless device
 * flow by definition does not have, and it answers 401 UNAUTHENTICATED
 * accordingly (probed live on 2026-09-01 under the console's old name, and
 * again on 2026-11-15: POST /api/device/token answers 401 on CONSOLE_URL
 * and runs the flow here). The device-flow endpoints exist only on this
 * origin. Repointing this at CONSOLE_URL would silently break
 * sign-in for everyone, so it stays, named for what it is.
 */
export const DEVICE_FLOW_ORIGIN = "https://console.whisper.security";

/**
 * The public keyless network statistics document: the live size of the
 * graph the verdicts come from, and the live pulse of the resolvers that
 * answer from it.
 *
 * It is a plain GET of a public JSON file. No query string, no header, no
 * body, no cookie: nothing about the reader can ride on it, which is why
 * it is safe to poll while a surface is open. The figures are read every
 * time and NEVER written into this repository as constants - a hardcoded
 * graph total is stale the day after it ships, and a security product
 * quoting a stale figure about its own coverage is worse than one quoting
 * none. When the endpoint cannot be reached the surface says so.
 */
export const STATS_URL = "https://nic.whisper.online/stats/data.json";
export const SCALE_TIMEOUT_MS = 4000;
export const SCALE_MAX_BYTES = 512_000;
/** How long a read of the scale stays fresh. The document itself carries
 *  Cache-Control max-age=30, so this matches its own cadence. */
export const SCALE_TTL_MS = 30_000;

export const CORPUS_URL = "https://get.whisper.online/guard/corpus.v1.json";
export const RDAP_BASE = "https://rdap.whisper.online";

// The public assess contract, the same one the Whisper platform exposes.
export const ASSESS_QUERY =
  "CALL whisper.assess($hs) YIELD host,label,band,coverage RETURN host,label,band,coverage";

// Batched identify: the raw rows are sparse (hash canonical names, null
// categories) and are ALWAYS shaped through the inference chain in
// shared/report.ts, never rendered raw.
export const IDENTIFY_BATCH_QUERY =
  "CALL whisper.identify($hs) YIELD host, canonical_name, category, roles " +
  "RETURN host, canonical_name, category, roles";

// Registered look-alike variants of a name, generated server-side by the
// graph (exists-only). The impersonation engine behind "who is wearing a
// name like this one".
export const VARIANTS_QUERY = "CALL whisper.variants($h, true)";

// WHOIS snapshots for domain age. Many snapshots return; the freshest by
// updateDate wins, createDate carries the age.
export const HISTORY_QUERY = "CALL whisper.history($h)";

// KEYED enrichment: the full resolution chain (IP, city+country, ASN,
// registered organization, ASN name, reconciled verdict), one row per host.
export const ENRICH_KEYED_QUERY =
  "UNWIND $hosts AS host MATCH (n:HOSTNAME {name:host}) " +
  "OPTIONAL MATCH (n)-[:RESOLVES_TO]->(ip:IPV4) " +
  "OPTIONAL MATCH (ip)-[:LOCATED_IN]->(city:CITY)-[:HAS_COUNTRY]->(cc:COUNTRY) " +
  "OPTIONAL MATCH (ip)-[:ANNOUNCED_BY]->(:ANNOUNCED_PREFIX)-[:ROUTES]->(a:ASN) " +
  "OPTIONAL MATCH (a)-[:REGISTERED_BY]->(org:ORGANIZATION) " +
  "OPTIONAL MATCH (a)-[:HAS_NAME]->(an:ASN_NAME) " +
  "WITH host, head(collect(DISTINCT ip.name)) AS ip, head(collect(DISTINCT city.name)) AS city, " +
  "head(collect(DISTINCT cc.name)) AS country, head(collect(DISTINCT a.name)) AS asn, " +
  "head(collect(DISTINCT org.name)) AS owner, head(collect(DISTINCT an.name)) AS asnName, " +
  "head(collect(DISTINCT ip.verdictLevel)) AS verdict " +
  "RETURN host, ip, city, country, asn, owner, asnName, verdict";

// KEYLESS enrichment, the geo half. The public tier caps a raw query at two
// patterns, which is not enough to reach the operator three joins out, so
// the OPERATOR half is served by CALL whisper.enrich - a named procedure
// that does the deep walk server-side and answers keyless in one request
// for a whole batch. This query survives for the one fact the procedure
// does not carry: the city the address sits in, which is the fact a person
// recognises.
export const ENRICH_GEO_QUERY =
  "UNWIND $hosts AS host MATCH (n:HOSTNAME {name:host}) " +
  "OPTIONAL MATCH (n)-[:RESOLVES_TO]->(ip:IPV4)-[:LOCATED_IN]->(city:CITY) " +
  "WITH host, head(collect(DISTINCT ip.name)) AS ip, head(collect(DISTINCT city.name)) AS city, " +
  "head(collect(DISTINCT ip.verdictLevel)) AS verdict " +
  "RETURN host, ip, city, verdict";

// KEYED destination drill: co-hosting fan-in (how many other names sit on
// the same address) + the announcing prefix's threat-neighbor count.
export const COHOST_QUERY =
  "MATCH (h:HOSTNAME {name:$h})-[:RESOLVES_TO]->(ip:IPV4) " +
  "OPTIONAL MATCH (ip)<-[:RESOLVES_TO]-(other:HOSTNAME) WHERE other.name <> $h " +
  "OPTIONAL MATCH (ip)-[:ANNOUNCED_BY]->(p:ANNOUNCED_PREFIX) " +
  "RETURN ip.name AS ip, count(DISTINCT other) AS cohosted, " +
  "head(collect(DISTINCT p.name)) AS prefix, " +
  "head(collect(DISTINCT p.threatNeighborCount)) AS threatNeighbors LIMIT 1";

// Graph call budget. If the graph is slower than this we fail open.
export const GRAPH_TIMEOUT_MS = 4000;
// Control-plane ops do more work than a read and can be slower; still bounded.
export const CONTROL_TIMEOUT_MS = 8000;
// Provisioning ops (register a device + allocate its /128, connect + set up
// egress) do real work on the control plane and legitimately take several
// seconds; give them a generous budget so a real round-trip is never mistaken
// for a failure. Still bounded, so a genuinely stuck call cannot hang forever.
export const CONTROL_PROVISION_TIMEOUT_MS = 30_000;
export const GRAPH_MAX_RESPONSE_BYTES = 1_048_576;

// "Protect this browser" (egress) permission sets, one source of truth for
// the background and the dashboard. On Chromium `proxy` is a REQUIRED
// permission (Chrome forbids it in optional_permissions), so it is NOT in the
// runtime-requested set there; the rest are requested on the user's click.
// Firefox DOES allow `proxy` as optional, so it is requested at runtime there.
// Firefox's `dns` (looks up `.ts.net` names only, see
// shared/direct-destinations.ts) cannot be optional, so the manifest declares it.
export const EGRESS_REQUEST = {
  chromium: {
    permissions: ["webRequest", "webRequestAuthProvider", "privacy"],
    origins: ["<all_urls>"],
  },
  firefox: { permissions: ["proxy"], origins: ["<all_urls>"] },
} as const;

// Per-tab navigation debounce (SPA route bursts, redirect chains).
export const NAV_DEBOUNCE_MS = 150;

// How long a check of one site may run, counted from the moment it was
// scheduled: the navigation debounce, then the graph call's own limit (which
// covers the whole answer, headers and body), then this much for the worker's
// on-device pass, its storage reads and the hand-over to a popup. Every
// waiter (the worker's answer to "Check this site now", the popup's loader)
// uses this one figure, so none of them gives up before the worker does.
export const CHECK_SLACK_MS = 1500;
export const CHECK_LIMIT_MS = NAV_DEBOUNCE_MS + GRAPH_TIMEOUT_MS + CHECK_SLACK_MS;
// How long the popup waits for the reads behind a verdict (why it says what it
// says, and who is behind the name) before it draws what it has. The worker
// runs the verdict, the explain and the walk behind the name side by side, and
// each graph call is held to the graph limit, headers and body. The walk is
// the longest: two rounds of calls one after the other. So the longest honest
// wait is two graph limits, plus the same slack for the hand-over.
export const EVIDENCE_LIMIT_MS = 2 * GRAPH_TIMEOUT_MS + CHECK_SLACK_MS;

// Pre-emptive click/form-submit interruption. A held click must
// resolve fast, so the background's keyless assess gets a tighter budget
// than the nav pipeline's; the content script adds a belt-and-braces cap
// after which the original action proceeds untouched (fail open: a slow or
// dead graph never blocks the user).
export const PREEMPT_ASSESS_TIMEOUT_MS = 2000;
export const PREEMPT_DECIDE_TIMEOUT_MS = 2600;

// Cookie-consent auto-decline. Most CMPs mount their banner within
// a few seconds of load; the MutationObserver watching for a late banner
// disconnects after this window (or on the first successful decline), so
// the module never lingers on long-lived pages. Rescans after a DOM burst
// are debounced so a busy page costs one bounded scan, not one per node.
export const CONSENT_SCAN_WINDOW_MS = 15_000;
export const CONSENT_RESCAN_DEBOUNCE_MS = 250;

// Verdict cache TTLs by band, in milliseconds.
export const TTL_BENIGN_MS = 6 * 3600_000;
export const TTL_SUSPICIOUS_MS = 2 * 3600_000;
export const TTL_MALICIOUS_MS = 24 * 3600_000;
export const TTL_UNKNOWN_MS = 3600_000;
export const CACHE_MAX_ENTRIES = 512;

// Device flow defaults (RFC 8628): poll every 5s, give up after 10 minutes,
// unless the console says otherwise.
export const DEVICE_POLL_DEFAULT_MS = 5000;
export const DEVICE_LIFETIME_DEFAULT_MS = 10 * 60_000;

// Corpus auto-update cadence.
export const CORPUS_UPDATE_MINUTES = 24 * 60;

// Ed25519 public key (JWK, base64url "x") that signs the remote corpus.
// Empty until the signed corpus channel ships its key; while empty, remote
// corpus updates are skipped entirely and the bundled corpus is used.
// The detector never trusts an unsigned remote corpus.
export const CORPUS_SIGNING_KEY_B64U = "";

// Cap on generated look-alike candidates confirmed via one batched assess.
export const CANDIDATE_CAP = 48;

// Page-link pre-verdicts: unique registrable destinations per scan, and the
// per-call batch for the assess sweep. activeTab + scripting only; the page
// reduces its own links to bare hostnames before anything leaves it.
export const LINK_SCAN_HOST_CAP = 160;
export const LINK_SCAN_BATCH = 60;

// ---------------------------------------------------------------- dashboard

// The on-device destination log: last 24h, busiest-first cap.
export const NAVLOG_WINDOW_MS = 24 * 3600_000;
export const NAVLOG_MAX_HOSTS = 600;

// Enrichment batching: per-call host cap and per-host cache TTL
// (resolution/owner/geo are near-static; 1h keeps calls minimal).
export const ENRICH_BATCH = 60;
export const ENRICH_TTL_MS = 3600_000;

// The policy-consequence read: for a page of destinations, the ONE fact each
// named protection keys on.
//
// THESE SHAPES MIRROR THE RESOLVER'S OWN, DELIBERATELY. A preview that
// evaluates a protection differently from the network that enforces it is
// worse than no preview: it is a second opinion presented as the first. Each
// predicate below is the corrected enforcement predicate, verified against
// the live graph on 2026-09-04, and each one had a trap in it:
//
//   sanctions   the reconciled OFAC flag ON THE NAME. Not the blocking
//               verdict (that fires on any threat listing, which is a
//               different and much broader claim) and not the flag on a
//               resolved address, which is shared with every other name on
//               that address.
//   rpki        the announcing prefix's own rpkiStatus. NOT rpkiInvalidReason:
//               measured live, 87 prefixes are invalid with a null reason and
//               6 carry a reason while status says valid, so the reason field
//               both misses and over-reports.
//   tor         isTor on the name or any resolved address; every address with
//               an OPERATES_EXIT_NODE edge carries it (checked live).
//   countries   collected from :COUNTRY nodes, and ALL of them. Two traps
//               here. HAS_COUNTRY|LOCATED_IN also reaches CITY, so without
//               the label constraint a LIMIT 1 can return "Frankfurt am
//               Main, DE" as a country code. And a host lands in SEVERAL
//               countries at once, so any single-country answer is an
//               evasion: enforcement fires when ANY resolved country is
//               denied, and so must this.
//
// The address hop is deliberately UNLABELLED. Constraining it to IPV4 is an
// evasion of its own on a dual-stack host: google.com reads US alone through
// its v4 addresses and US, DE, NL across all 89 of them (measured live).
export const POLICY_FACTS_QUERY =
  "UNWIND $hosts AS host MATCH (n:HOSTNAME {name: host}) " +
  "OPTIONAL MATCH (n)-[:RESOLVES_TO]->(ip) " +
  "OPTIONAL MATCH (ip)-[:ANNOUNCED_BY]->(p:ANNOUNCED_PREFIX) " +
  "OPTIONAL MATCH (ip)-[:HAS_COUNTRY|LOCATED_IN]-(c:COUNTRY) " +
  "WITH host, n, collect(DISTINCT ip) AS ips, collect(DISTINCT p) AS prefixes, " +
  "collect(DISTINCT c.name) AS countries " +
  "RETURN host, n.verdictLevel AS band, " +
  "coalesce(n.isOfacSanctioned, false) AS sanctioned, " +
  "coalesce(n.isTor, false) OR any(x IN ips WHERE coalesce(x.isTor, false)) AS tor, " +
  "head([x IN prefixes WHERE toLower(coalesce(x.rpkiStatus, '')) = 'invalid' " +
  "| coalesce(x.rpkiInvalidReason, x.name)]) AS rpkiReason, " +
  "countries";

/**
 * The bulletproof-hosting posture, from the SAME procedure the resolver asks.
 *
 * This one cannot be a property read. The resolver decides bulletproof by
 * looking for that word in the assess verdict's band, label and sub_labels,
 * so the only way for the preview to agree with it is to ask assess the same
 * question. It is batched and keyless, and it is the second and last request
 * the whole preview makes.
 *
 * (An earlier version of this preview keyed on the announcing ASN's
 * reputationCategory instead. That is a defensible signal and it is NOT what
 * the network enforces, which made the two disagree by construction.)
 */
export const POLICY_BULLETPROOF_QUERY =
  "CALL whisper.assess($hs) YIELD host,band,label,sub_labels RETURN host,band,label,sub_labels";

/** Destinations per policy-facts request. Sized to cover a whole endpoint's
 *  busiest-60 destination list in ONE call, so the preview is a request and
 *  not a crawl. Measured live: 50 destinations, 126ms. */
export const POLICY_FACTS_BATCH = 60;
/** How long a destination's protection facts stay fresh. Shorter than
 *  enrichment's hour: ownership is near-static, a threat listing is not. */
export const POLICY_FACTS_TTL_MS = 15 * 60_000;

// Fleet: per-device activity pull and the merged busiest-host cap.
export const FLEET_LOGS_LIMIT = 400;
export const FLEET_HOST_CAP = 800;
export const FLEET_DEVICE_CAP = 24;

// Realtime feed: the browser floors alarms at 30s; the tighter interval
// runs only while a dashboard tab holds its port open. Ring + cursor are
// persisted so a worker eviction never loses the feed.
export const POLL_ALARM_MINUTES = 0.5;
export const POLL_OPEN_MS = 12_000;
export const FEED_RING_MAX = 500;

// ------------------------------------------------------------------ the chain

// The chain (background/chain.ts) is built on the popup's ask, never on
// every navigation. The public tier allows 100 graph calls an hour from one
// address and the chain costs seven of them, so building it on every page
// load would exhaust a reader's budget inside twenty minutes of ordinary
// browsing and leave nothing for the verdict that actually protects them.
// A composed chain is memoised for this long.
export const CHAIN_TTL_MS = 10 * 60_000;


// The two facts only a graph holds, both keyless.
//
// A Tor exit relay is a different thing from an address with no listings, and
// nothing else in a browser says which one you are looking at.
export const TOR_RELAY_QUERY = "CALL whisper.lookupTorRelay($h)";
// Registration age and registrar. "Registered eleven days ago through a
// registrar with no abuse contact" is the signal that separates a phishing
// domain from a merely obscure one; "unknown domain" is not.
export const HISTORY_QUERY_ONE = "CALL whisper.history($h)";

// ------------------------------------------------------------ post-quantum

// Whisper's stored post-quantum check of a site, read when the popup's panel
// opens (never on navigation) and kept for a day per site. The answer is
// parsed in shared/pq.ts, which holds the one table of column names.
export const PQ_READINESS_QUERY = "CALL whisper.pq.readiness($h)";
export const PQ_TTL_MS = 24 * 3600_000;
// Where "not in our data" and "Full report" lead: the developer console, which
// will hold the readiness page. Until that page exists both go to its home
// page through this one constant. It is not CONSOLE_URL (the endpoint-security
// console), which keeps its own uses. This is the one allowed destination on
// the sign-in host: e2e/console-links.spec.ts permits exactly this constant
// and fails on any other occurrence of that host in a surface.
export const PQ_CONSOLE_URL = "https://console.whisper.security";
