// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// The MV3 service worker: navigation pipeline, per-tab state, icon
// painting, and the message router for the popup / options / pages /
// dashboard.
//
// The hot path, per main-frame navigation:
//   parse URL locally -> hostname only -> on-device detector (always)
//   -> record in the on-device destination log -> cache -> (miss, live
//   check on) ONE whisper.assess (keyless or keyed) -> paint the icon.
// Everything else (the composed protection picture, explain / identify /
// variants, the dashboard reports) fires lazily on interaction. Graph slow
// or down => fail open: UNKNOWN icon, on-device checks keep running,
// browsing is never blocked.

import { ext } from "../shared/api";
import { IS_FIREFOX } from "../shared/engine";
import { pqLiveGranted, shieldActive } from "../shared/shield-state";
import { CHECK_LIMIT_MS, NAV_DEBOUNCE_MS } from "../shared/config";
import { atLeast, decide } from "../shared/escalation";
import { extractHostname } from "../shared/hostname";
import { registrableDomain } from "../shared/psl";
import type { BgRequest, BgResponse, CheckHostResult, EndpointDetail } from "../shared/messages";
import type { AssessVerdict, DetectorHit, TabState } from "../shared/types";
import { computeEndpointHealth, isFlagged, reportTotals } from "../shared/report";
import { detect } from "../detector/detector";
import { getIndex } from "../detector/corpus";
import { assessHost } from "./assess";
import { cacheClear, cacheGet, cacheGetExact, cachePut } from "./cache";
import {
  clearAllTabStates,
  clearCookieDeclined,
  clearTabState,
  forgetTabState,
  markCookieDeclined,
  mayKeepForTab,
  readTabState,
  saveTabState,
} from "./tab-store";
import {
  cancelDeviceFlow,
  deviceFlowState,
  onAuthChanged,
  resumeDeviceFlow,
  saveKey,
  showApprovalTab,
  signOut,
  startDeviceFlow,
} from "./device-flow";
import { GraphError, hasKey } from "./graph-client";
import { bandToIcon, forgetTab, paintIcon } from "./icon-state";
import { installContextMenu, onMenuClicked } from "./context-menu";
import { CORPUS_ALARM, scheduleCorpusUpdates, updateCorpusNow } from "./corpus-updater";
import { explainHost, identifyHost, reportHost } from "./cognition";
import { getSettings, setSettings } from "./settings";
import { allowForSession, recordRisk, ruleNonceMatches, sessionAllowed, sessionBlockedHosts, sessionRisks } from "./session";
import { addBlockRule, armConsent, armConsentFrame, armPreempt, injectGuard, redirectToWarning, removeBlockRule, shieldGranted } from "./shield";
import { preemptCheck } from "./preempt";
import { forgetHeld, noteHeld, noteWentBack, takeSigninAsk } from "./signin-ask";
import { chainFor, resetChainCache, rungDetailFor } from "./chain-cache";
import { graphScale } from "./scale";
import { graphQuota, resetQuotaCache } from "./quota";
import { protectHost, variantNeighborhood } from "./protect";
import { getDestinations, onNavRecorded, recordNav } from "./navlog";
import { cachedDestinations, enrichDestinations } from "./enrich";
import { clearPolicyFacts, policyFacts } from "./policy-facts";
import { COHOST_QUERY } from "../shared/config";
import { graphQuery } from "./graph-client";
import { endpointCounters, endpointLogs, listEndpoints } from "./fleet";
import {
  dashboardClosed,
  dashboardOpened,
  FLEET_POLL_ALARM,
  forgetFleetSnapshot,
  getFleetFeed,
  onFleetPolled,
  sharedFleetActivity,
  ingestFleetRows,
  onPollAlarm,
  resetFeed,
  syncPollAlarm,
} from "./monitor";
import { armEgressRouting, egressDisable, egressEnable, egressStatus, enrollBrowser, forgetIdentity, forgetReserveFailure, ReservationExhausted, resumeEgress } from "./egress";
import { readDevicePolicy, revokeEndpoint, writeDevicePolicy } from "./govern";
import { forgetPqTab, installPqLive, pqLiveFor } from "./pq-live";
import { pqCheckFor } from "./pq-check";
import { scanTabLinks } from "./link-scan";
import { scanTabIocs } from "./page-scan";
import { rdapIpUrl, verifyIdentity } from "./rdap";
import { getWins, recordWin, recordWinOnce } from "./wins";

// ---------------------------------------------------------------- tab state

const tabs = new Map<number, TabState>();
const debounce = new Map<number, ReturnType<typeof setTimeout>>();
/**
 * Per-tab evaluation generation. scheduleEvaluate bumps it on every committed
 * navigation (and every re-evaluation), and an evaluation only paints, stores
 * or injects while its own generation is still the tab's current one. Without
 * it a slow answer for the page a tab LEFT lands on the page it shows now.
 */
const navGen = new Map<number, number>();
/**
 * The page a tab's cookie-decline win has already been counted for.
 *
 * Since the consent pass runs in every frame, one page can produce more than
 * one decline: the publisher's own banner in the top document and a CMP wall
 * in an iframe, or two walls in two frames. Each is a real decline and each is
 * worth making, but the tally counts what Guard HANDLED FOR YOU, and a person
 * who saw one prompt disappear did not have two handled. A per-frame count
 * would inflate the only number this feature ever shows.
 *
 * Keyed by tab, valued by the URL that was armed, so re-arming the same page
 * (the nav pipeline is debounced and can evaluate a URL more than once) does
 * not re-open the count, while a genuine navigation does. The URL never leaves
 * the background and is never sent anywhere; it is the page identity the
 * background already holds, which is exactly why the de-duplication lives here
 * and not in the content script, where a frame knows nothing of its siblings.
 */
const consentArmedUrl = new Map<number, string>();
const consentCountedUrl = new Map<number, string>();
// Last committed URL per tab, learned from webNavigation (the extension has
// no "tabs" permission, so tabs.query cannot see URLs). It lives in memory only
// and is never written to storage. It lets sign-in/sign-out repaint the tabs
// this worker has seen; tabs it has not seen are looked up from the browser.
const lastUrl = new Map<number, string>();
/**
 * Tabs whose main frame committed and whose evaluation has not written a state
 * yet (the debounce window and the on-device pass). Memory only: getTabState
 * answers these with an honest stand-in instead of an empty state.
 */
const pending = new Set<number>();
/**
 * When each tab's current check was scheduled (ms since the epoch). It rides
 * the "checking" states the worker answers with, so a popup counts its limit
 * from the start of the check and not from when it was opened. Memory only.
 */
const checkStartedAt = new Map<number, number>();
/**
 * Callers waiting for a tab's check to settle (the popup's "Check this site
 * now"). Keyed by tab, not by generation: when a navigation supersedes a check,
 * the state of the page the tab shows now is the right answer. Memory only.
 */
const settleWaiters = new Map<number, Array<(state: TabState | null) => void>>();

/** Hand a settled state (or null when no state will come) to every waiter of the tab. */
function resolveSettled(tabId: number, state: TabState | null): void {
  const waiting = settleWaiters.get(tabId);
  if (!waiting) return;
  settleWaiters.delete(tabId);
  for (const resolve of waiting) resolve(state);
}

function blankState(): TabState {
  return {
    hostname: null,
    registrable: null,
    eligible: false,
    signedIn: false,
    icon: "neutral",
    verdict: null,
    detector: null,
    graphError: null,
    shieldOn: false,
  };
}

/**
 * ONE calm-escalation ladder decides how loudly a sighting may speak; the icon
 * art then encodes the class it landed in. Shared by evaluate and by the
 * rebuild of a lost tab state, so the two can never disagree.
 */
function decideIcon(
  verdict: AssessVerdict | null,
  detector: DetectorHit | null,
  cloudCheck: boolean,
): { rung: ReturnType<typeof decide>; icon: TabState["icon"] } {
  const signal = {
    band: verdict?.band ?? null,
    label: verdict?.label ?? null,
    lookalike: detector !== null,
  };
  const rung = decide(signal, "page");
  let icon: TabState["icon"];
  if (rung === "blocking") icon = "malicious";
  else if (atLeast(rung, "ambient")) icon = "suspicious";
  else if (verdict) icon = bandToIcon(verdict.band);
  else icon = cloudCheck ? "unknown" : "signedout";
  return { rung, icon };
}

async function evaluate(tabId: number, url: string, gen: number): Promise<void> {
  // False once a newer navigation (or re-evaluation) of this tab was scheduled,
  // or the tab closed. Re-checked after every await that precedes a side effect.
  const current = (): boolean => navGen.get(tabId) === gen;
  const state = blankState();
  state.signedIn = await hasKey();
  state.shieldOn = (await getSettings()).shield && (await shieldGranted());

  const hostname = extractHostname(url);
  if (!hostname) {
    state.icon = "neutral";
    if (!current()) return;
    tabs.set(tabId, state);
    pending.delete(tabId);
    await saveTabState(tabId, state, current);
    await paintIcon(tabId, "neutral");
    resolveSettled(tabId, state);
    return;
  }
  state.hostname = hostname;
  state.registrable = registrableDomain(hostname);
  state.eligible = true;

  const settings = await getSettings();

  // Nothing is written for a private-window tab, or one whose window kind
  // cannot be read: not the destination log, the verdict cache or the risk list.
  const keep = await mayKeepForTab(tabId);

  // The on-device destination log behind the "This browser" report.
  if (keep) void recordNav(hostname);

  // 1) The on-device detector, before anything that touches the network.
  state.detector = await detect(hostname, settings.nearMiss, settings.allowlist);
  // Not for a tab in a private window: no record of that page is kept.
  if (state.detector && keep) countLookalike(hostname);

  // 2) The live graph band, cache first: keyless or keyed, unless the user
  // switched the live check off.
  let verdict: AssessVerdict | null = null;
  if (settings.cloudCheck) {
    verdict = await cacheGet(hostname);
    if (!verdict) {
      // Show progress honestly while the one assess call runs.
      if (!current()) return;
      // Memory only: a saved "checking" would outlive the check that set it.
      tabs.set(tabId, { ...state, icon: "checking", checkStartedAt: checkStartedAt.get(tabId) ?? Date.now() });
      pending.delete(tabId);
      await paintIcon(tabId, "checking");
      try {
        verdict = await assessHost(hostname);
        if (keep) await cachePut(verdict);
      } catch (e) {
        state.graphError =
          e instanceof GraphError && e.reason === "auth"
            ? "the graph rejected the key; sign in again"
            : "could not reach Whisper; showing on-device checks only";
        verdict = null;
      }
    }
  }
  state.verdict = verdict;

  // 3) The ladder (decideIcon). De-noising stays transparent and reversible:
  // the RAW verdict rides TabState verbatim and is one click away in the
  // popup, never hidden.
  const { rung, icon } = decideIcon(verdict, state.detector, settings.cloudCheck);
  state.icon = icon;
  if (!current()) return;
  tabs.set(tabId, state);
  pending.delete(tabId);
  await saveTabState(tabId, state, current);
  await paintIcon(tabId, state.icon);
  // The settled answer reaches a waiting popup before the shield step below,
  // so it carries the verdict even when the tab is then moved to the warning page.
  if (current()) resolveSettled(tabId, state);

  // 4) Ambient rung and up: the session log. Below it,
  // silence: the network/verdict layer already handled the outcome.
  if (atLeast(rung, "ambient")) {
    const reason =
      state.icon === "malicious"
        ? (verdict?.label ?? "known threat")
        : state.detector
          ? `looks like ${state.detector.brandDomain}`
          : (verdict?.label ?? "flagged by the graph");
    if (!current()) return;
    if (keep) await recordRisk(hostname, reason);
    if (!current()) return;
  }

  // 5) The page layer delivers the two loud rungs, and ONLY under the
  // user's Active-Shield opt-in; without it the ambient icon carries the
  // signal and the popup carries the receipts. Never for silent rungs.
  if (state.shieldOn) {
    const allowed = await sessionAllowed(hostname);
    if (!current()) return;
    if (!allowed) {
      if (rung === "blocking") {
        // The tab moves to the warning page only for a block that was recorded.
        const recorded = await addBlockRule(hostname, state.detector);
        if (!current()) return;
        if (recorded) await redirectToWarning(tabId, hostname, state.detector, current);
      } else if (rung === "conversational" && (settings.amberBanner || settings.fieldGuard)) {
        await injectGuard(tabId, {
          host: hostname,
          severity: state.detector?.severity ?? "medium",
          brand: state.detector?.brand ?? null,
          brandDomain: state.detector?.brandDomain ?? null,
          banner: settings.amberBanner,
          fieldGuard: settings.fieldGuard,
          band: verdict?.band ?? null,
          graphLabel: verdict?.label ?? null,
        });
      }
    } else if (settings.fieldGuard && rung === "blocking") {
      // 5b) The CREDENTIAL moment, the ladder's own column and the
      // one place a session-allow does not silence Guard: the page moment
      // rang BLOCKING and the human clicked through it, and the credential
      // cell for that same evidence still says conversational - a
      // dismissible word, never a block.
      //
      // The condition used to also test atLeast(decide(signal,"credential"),
      // "conversational"), which reads like the table being consulted and is
      // not: rung === "blocking" can only come from severity "evidenced",
      // and that row's credential cell IS "conversational", so the second
      // half was true whenever the first was. It looked like a guard, it
      // tested nothing, and a test asserting "the credential column is
      // consulted here" would have passed against a build that had deleted
      // the column. The invariant is now pinned where it belongs, on the
      // ladder itself (e2e/escalation-decision.spec.ts). The page
      // verdict stays answered (no re-block, no banner, no second
      // warning); only the credential moment speaks, because typing a
      // password into a site the graph calls malicious is a different
      // moment with a different actor. Without it, the loudest verdict
      // Guard has produced LESS credential protection than a mere
      // look-alike does, since the amber path above was the only thing
      // that ever armed the field guard. A softer page verdict the user
      // waved through stays fully silent: they said the site is fine, and
      // on a look-alike that is much likelier to be true.
      if (!current()) return;
      await injectGuard(tabId, {
        host: hostname,
        severity: "high",
        brand: state.detector?.brand ?? null,
        brandDomain: state.detector?.brandDomain ?? null,
        banner: false,
        fieldGuard: true,
        band: verdict?.band ?? null,
        graphLabel: verdict?.label ?? null,
        afterAllow: true,
      });
    }
  }

  // 6) The pre-emptive rung, armed on EVERY eligible page
  // (benign included): the risk it guards against lives in the target of
  // a click, not the page itself. A blocking-rung page was already moved
  // to the warning above; skip it. Arming needs NO broad grant: under the
  // Active-Shield opt-in it lands everywhere; without any grant the
  // attempt succeeds exactly where the user's own activeTab invocation
  // (or a scoped grant) allows, and fails silently elsewhere. A user who
  // holds the broad grant but switched Active Shield OFF opted the page
  // layer out: no automatic injection for them (popup-open arming still
  // works, being an explicit invocation).
  if (rung !== "blocking" && (state.shieldOn || !(await shieldGranted()))) {
    if (!current()) return;
    await armPreempt(tabId, hostname);
    // The cookie-consent auto-decline rides the same arming moment
    // and capability model; its own opt-out is honored inside armConsent.
    // Remember which page was armed so the win can be counted once for it
    // however many frames it turns out to have.
    if (!current()) return;
    consentArmedUrl.set(tabId, url);
    await armConsent(tabId);
  }
}

function scheduleEvaluate(tabId: number, url: string): void {
  // Bump now, not when the debounce fires: a commit invalidates in-flight work
  // for the previous page the moment it happens.
  const gen = (navGen.get(tabId) ?? 0) + 1;
  navGen.set(tabId, gen);
  pending.add(tabId);
  checkStartedAt.set(tabId, Date.now());
  const t = debounce.get(tabId);
  if (t) clearTimeout(t);
  debounce.set(
    tabId,
    setTimeout(() => {
      debounce.delete(tabId);
      evaluate(tabId, url, gen).catch(() => {
        // An evaluation that threw must not leave the tab "checking" forever.
        if (navGen.get(tabId) === gen) {
          pending.delete(tabId);
          // Nothing settled, so neither the toolbar nor a popup may be left
          // on a checking tile that no check is behind.
          if (tabs.get(tabId)?.icon === "checking") tabs.delete(tabId);
          if (!tabs.has(tabId)) void paintIcon(tabId, "neutral");
          resolveSettled(tabId, null);
        }
      });
    }, NAV_DEBOUNCE_MS),
  );
}

/**
 * The checking tile, from the moment an eligible page's check is scheduled
 * (its commit, or a press of "Check this site now") and not only once the
 * graph is asked: the debounce, the on-device pass and the cache read no
 * longer show the muted tile. Nothing is painted when
 *  - the page is not one that is checked (not http or https, or a local name),
 *  - the live check is off,
 *  - the cache already holds the verdict (that tile follows at once, so the
 *    toolbar does not flash the checking tile first), or
 *  - by the time those were read, the check has a state of its own or a newer
 *    navigation took the tab over: the verdict's paint is always the last one.
 */
async function paintCheckingEarly(tabId: number, url: string, gen: number): Promise<void> {
  const hostname = /^https?:/i.test(url) ? extractHostname(url) : null;
  if (!hostname) return;
  const current = (): boolean =>
    navGen.get(tabId) === gen && (pending.has(tabId) || tabs.get(tabId)?.icon === "checking");
  if (!(await getSettings()).cloudCheck || !current()) return;
  if (await cacheGet(hostname)) return;
  if (!current()) return;
  await paintIcon(tabId, "checking");
}

// A look-alike the on-device detector flagged counts once per host. The hosts
// live only in this in-memory set, never persisted, so the wins record stays
// category and count and never learns a hostname.
const countedLookalikes = new Set<string>();

function countLookalike(host: string): void {
  if (countedLookalikes.has(host)) return;
  countedLookalikes.add(host);
  void recordWin("lookalikeCaught");
}

// ------------------------------------------------------------- wiring

ext.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) {
    // A SUB-frame committed. The consent pass is injected once at nav
    // time, which reaches the frames that exist then and nothing that arrives
    // later, and later is exactly when a consent platform injects its wall.
    // Measured on the real internet: theguardian.com's Sourcepoint frame and
    // spiegel.de's equivalent both reported the pass unarmed after a 12 second
    // settle, while every frame that existed at nav time was armed. A one-shot
    // was always going to miss the frame that matters.
    //
    // Gated on the page having been armed at all, so this decides nothing on
    // its own: it extends an eligibility the nav pipeline already granted to
    // the frames that showed up afterwards.
    if (consentArmedUrl.has(details.tabId)) {
      armConsentFrame(details.tabId, details.frameId).catch(() => undefined);
    }
    return;
  }
  // The cookie-decline pass runs only in the frames of the page it was started
  // for: the record belongs to the page that was armed, and a new page gets
  // its own when it is armed.
  consentArmedUrl.delete(details.tabId);
  // The browser resets the tab's action icon and title on every committed
  // cross-document navigation, so the painter's memory of it is stale now.
  forgetTab(details.tabId);
  lastUrl.set(details.tabId, details.url);
  // The previous page's verdict is stale the moment this one commits: a worker
  // that stops mid-check must not restore it for the new page.
  tabs.delete(details.tabId);
  scheduleEvaluate(details.tabId, details.url);
  void paintCheckingEarly(details.tabId, details.url, navGen.get(details.tabId) ?? 0).catch(() => undefined);
  void clearTabState(details.tabId);
  // A new page starts without a declined prompt.
  void clearCookieDeclined(details.tabId);
  // A held click describes the page it was held on, and this is a new one.
  void forgetHeld(details.tabId);
});

ext.tabs.onActivated.addListener(({ tabId }) => {
  const state = tabs.get(tabId);
  if (state) {
    paintIcon(tabId, state.icon).catch(() => undefined);
    return;
  }
  // A check is in flight: evaluate paints when it has something to say.
  if (pending.has(tabId)) return;
  // The worker was stopped: restore (or rebuild) the state and paint ITS icon,
  // never neutral. A brand-new tab has nothing to restore and stays as the
  // browser shows it.
  restoreTabState(tabId)
    .then((restored) => (restored ? paintIcon(tabId, restored.icon) : undefined))
    .catch(() => undefined);
});

ext.tabs.onRemoved.addListener((tabId) => {
  tabs.delete(tabId);
  pending.delete(tabId);
  checkStartedAt.delete(tabId);
  resolveSettled(tabId, null);
  void forgetTabState(tabId);
  navGen.delete(tabId);
  lastUrl.delete(tabId);
  // the per-page consent ledger is per tab, so it goes with the tab.
  // Left behind it would be an unbounded map keyed by ids that never repeat.
  consentArmedUrl.delete(tabId);
  consentCountedUrl.delete(tabId);
  forgetTab(tabId);
  forgetPqTab(tabId);
  void forgetHeld(tabId);
  const t = debounce.get(tabId);
  if (t) {
    clearTimeout(t);
    debounce.delete(tabId);
  }
});

ext.runtime.onInstalled.addListener((details) => {
  installContextMenu();
  scheduleCorpusUpdates();
  // First install only (never on update/reload): the welcome page with the
  // privacy promise and the honest scope. Protection is already on.
  if (details.reason === "install") {
    ext.tabs.create({ url: chrome.runtime.getURL("firstrun.html") }).catch(() => undefined);
  }
});
ext.runtime.onStartup?.addListener(() => {
  installContextMenu();
  scheduleCorpusUpdates();
});

ext.contextMenus.onClicked.addListener((info) => onMenuClicked(info));

// Sign-in / sign-out repaints every open http(s) tab right away: the keyed
// tier lights up the moment the console approves, no re-navigation needed.
onAuthChanged(() => {
  // A failed reservation belongs to the account it ran against.
  forgetReserveFailure();
  recheckOpenTabs().catch(() => undefined);
});

async function recheckOpenTabs(): Promise<void> {
  // Drop every cached answer first. A keyless verdict and a keyed one are
  // answers from different tiers of the graph, and re-evaluating without
  // clearing simply re-read the same cached rows: signing in lit up the
  // chrome and changed none of the verdicts until each TTL expired, up to
  // twenty-four hours later. The chain and the quota are tier-shaped too.
  // A fleet read from the previous account (or key) must never be served.
  forgetFleetSnapshot();
  cacheClear();
  resetChainCache();
  resetQuotaCache();
  // Before any await, so the generation bump supersedes an earlier-tier
  // evaluation or restore still in flight. The memory state goes too: the popup
  // shows the Checking stand-in, not the earlier tier's answer.
  for (const [tabId, url] of lastUrl) {
    if (!/^https?:/i.test(url)) continue;
    tabs.delete(tabId);
    scheduleEvaluate(tabId, url);
  }
  // Every saved state is an earlier-tier answer. A new save that this clear
  // erases is harmless: a wake rebuilds it, and it never brings back an
  // earlier-tier answer.
  await clearAllTabStates();
  // Tabs this worker never saw commit (it was stopped meanwhile): the browser
  // knows their address. The ids come from tabs.query (no URLs without the
  // "tabs" permission), the address from the tab's main frame.
  let ids: number[] = [];
  try {
    ids = (await ext.tabs.query({})).flatMap((t) => (t.id === undefined ? [] : [t.id]));
  } catch {
    return;
  }
  await Promise.all(
    ids
      .filter((id) => !lastUrl.has(id))
      .map(async (tabId) => {
        try {
          const url = (await ext.webNavigation.getFrame({ tabId, frameId: 0 }))?.url;
          // A commit that landed during the await already has the tab.
          if (!url || !/^https?:/i.test(url) || lastUrl.has(tabId)) return;
          lastUrl.set(tabId, url);
          tabs.delete(tabId);
          scheduleEvaluate(tabId, url);
        } catch {
          // a tab that closed or cannot be read: nothing to re-check
        }
      }),
  );
}

ext.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === CORPUS_ALARM) updateCorpusNow().catch(() => undefined);
  if (alarm.name === FLEET_POLL_ALARM) onPollAlarm();
});

// The dashboard holds a port while open: live per-navigation nudges for the
// "This browser" view and the tighter fleet-poll cadence.
ext.runtime.onConnect.addListener((port) => {
  if (port.name !== "dashboard") return;
  // The port belongs to the dashboard page: it is kept only from that page.
  if (!(port.sender?.url ?? "").startsWith(ext.runtime.getURL("dashboard.html"))) {
    port.disconnect();
    return;
  }
  dashboardOpened();
  const unsubscribeFleet = onFleetPolled(() => {
    try {
      port.postMessage({ kind: "fleet" });
    } catch {
      // port already gone
    }
  });
  const unsubscribe = onNavRecorded(() => {
    try {
      port.postMessage({ kind: "nav" });
    } catch {
      // port already gone
    }
  });
  port.onDisconnect.addListener(() => {
    unsubscribe();
    unsubscribeFleet();
    dashboardClosed();
  });
});

// Armed here, in the first turn, before anything awaits. Chromium's proxy
// setting outlives the worker, so a restart comes back already routing and
// asks the human for a password if nothing is registered to answer the
// challenge (#29). Firefox has no persisted setting, so the same lateness
// costs the opposite thing: with no route handler registered yet its requests
// go direct, and traffic quietly leaves without the identity (#30). Loud on
// one, silent on the other, same await to blame. resumeEgress re-arms too,
// but it reads storage first, and by then it is late on both.
armEgressRouting();

// The Firefox live post-quantum read has the same first-turn rule: an event
// page wakes only for listeners registered before the first await. The API
// exists only once its permission is granted, so it is armed again when one is.
installPqLive();
ext.permissions.onAdded?.addListener(() => installPqLive());

void resumeDeviceFlow();
void resumeEgress();
// A fresh worker has no dashboard port, so this clears an alarm left by the
// previous one; a dashboard that reconnects recreates it through onConnect.
void syncPollAlarm();

// ---------------------------------------------------------- message router

/**
 * Bring a tab's state back after the worker was stopped. Order: the saved
 * state (only if its hostname still matches the page the tab shows), then a
 * rebuild from the on-device detector and the verdict cache's EXACT-name entry.
 * Never a request: the rebuild does not call assessHost. Returns null when
 * there is nothing to restore (a tab with no committed page).
 */
async function restoreTabState(tabId: number): Promise<TabState | null> {
  const gen = navGen.get(tabId);
  // A navigation, or a state written by one, that lands while this awaits wins.
  const superseded = (): boolean => navGen.get(tabId) !== gen || tabs.has(tabId);

  let frameUrl: string | null = null;
  try {
    frameUrl = (await ext.webNavigation.getFrame({ tabId, frameId: 0 }))?.url ?? null;
  } catch {
    frameUrl = null;
  }
  const saved = await readTabState(tabId);
  if (superseded()) return tabs.get(tabId) ?? null;
  if (frameUrl === null) return null;
  const hostname = extractHostname(frameUrl);

  if (saved && saved.hostname === hostname) {
    tabs.set(tabId, saved);
    return saved;
  }
  if (!hostname) return blankState();

  const settings = await getSettings();
  const detector = await detect(hostname, settings.nearMiss, settings.allowlist);
  const verdict = settings.cloudCheck ? await cacheGetExact(hostname) : null;
  const signedIn = await hasKey();
  const shieldOn = settings.shield && (await shieldGranted());
  if (superseded()) return tabs.get(tabId) ?? null;

  const { icon } = decideIcon(verdict, detector, settings.cloudCheck);
  const rebuilt: TabState = {
    hostname,
    registrable: registrableDomain(hostname),
    eligible: true,
    signedIn,
    icon,
    verdict,
    detector,
    graphError: null,
    shieldOn,
  };
  if (settings.cloudCheck && !verdict) rebuilt.lost = true;
  // A lost state is not kept in memory: a later read may find the cache filled.
  if (!rebuilt.lost) tabs.set(tabId, rebuilt);
  await paintIcon(tabId, icon);
  return rebuilt;
}

/** What a tab shows right now, from memory, a check in flight, or a restore. */
async function lookupTabState(tabId: number): Promise<TabState> {
  const mem = tabs.get(tabId);
  if (mem) return { ...mem };
  if (pending.has(tabId)) {
    const url = lastUrl.get(tabId);
    const hostname = url ? extractHostname(url) : null;
    if (!hostname) return blankState();
    const settings = await getSettings();
    const stand = blankState();
    stand.hostname = hostname;
    stand.registrable = registrableDomain(hostname);
    stand.eligible = true;
    stand.icon = settings.cloudCheck ? "checking" : "signedout";
    if (settings.cloudCheck) stand.checkStartedAt = checkStartedAt.get(tabId);
    // The on-device look-alike catch needs no check and writes nothing, so the
    // panel can draw its card beside the loader from the first answer.
    try {
      stand.detector = await detect(hostname, settings.nearMiss, settings.allowlist);
    } catch {
      stand.detector = null;
    }
    return stand;
  }
  const restored = await restoreTabState(tabId);
  if (restored) return { ...restored };
  // restoreTabState yields null when a newer state landed or there is no page.
  const again = tabs.get(tabId);
  if (again) return { ...again };
  return blankState();
}

/** Wait for the tab's next settled state, until the check's limit counted from
 *  when the check was scheduled (never from now: a check begun long ago has
 *  that much less left, and one that is over its limit answers at once). */
function waitForSettled(tabId: number): Promise<TabState | null> {
  return new Promise((resolve) => {
    const done = (state: TabState | null): void => {
      clearTimeout(timer);
      resolve(state);
    };
    const left = Math.max(0, (checkStartedAt.get(tabId) ?? Date.now()) + CHECK_LIMIT_MS - Date.now());
    const timer = setTimeout(() => {
      const rest = (settleWaiters.get(tabId) ?? []).filter((f) => f !== done);
      if (rest.length > 0) settleWaiters.set(tabId, rest);
      else settleWaiters.delete(tabId);
      resolve(null);
    }, left);
    settleWaiters.set(tabId, [...(settleWaiters.get(tabId) ?? []), done]);
  });
}

/**
 * Check the page a tab shows now, for a tab that was never checked or whose
 * answer was dropped. It runs the same check a navigation does (cache first,
 * one whisper.assess on a miss, the private-window rule, the toolbar paint)
 * and answers with the settled state. The address is read here, never taken
 * from the caller.
 */
async function checkTabNow(tabId: number): Promise<TabState> {
  let url = lastUrl.get(tabId);
  let learned = false;
  if (url === undefined) {
    try {
      url = (await ext.webNavigation.getFrame({ tabId, frameId: 0 }))?.url;
    } catch {
      url = undefined;
    }
    // A commit that landed during the await already started a check of the
    // page the tab shows now: wait for that one.
    if (lastUrl.has(tabId)) url = lastUrl.get(tabId);
    else learned = true;
  }
  if (!url || !/^https?:/i.test(url)) return lookupTabState(tabId);

  // A check already in flight (queued, or past its first write and waiting on
  // the graph) is waited for, never repeated.
  if (!pending.has(tabId) && tabs.get(tabId)?.icon !== "checking") {
    if (learned) lastUrl.set(tabId, url);
    tabs.delete(tabId);
    scheduleEvaluate(tabId, url);
    void paintCheckingEarly(tabId, url, navGen.get(tabId) ?? 0).catch(() => undefined);
  }
  const state = await waitForSettled(tabId);
  return state ? { ...state } : lookupTabState(tabId);
}

async function checkHost(rawHost: string): Promise<CheckHostResult> {
  const host = rawHost.toLowerCase();
  const settings = await getSettings();
  const detector = await detect(host, settings.nearMiss, settings.allowlist);
  const signedIn = await hasKey();
  let verdict: CheckHostResult["verdict"] = null;
  let graphError: string | null = null;
  if (settings.cloudCheck) {
    const cached = await cacheGet(host);
    if (cached) {
      verdict = { band: cached.band, label: cached.label, coverage: cached.coverage };
    } else {
      try {
        const v = await assessHost(host);
        await cachePut(v);
        verdict = { band: v.band, label: v.label, coverage: v.coverage };
      } catch {
        graphError = "could not reach Whisper; showing on-device checks only";
      }
    }
  }
  return { host, detector, verdict, signedIn, graphError };
}

async function endpointDetail(agent: string): Promise<EndpointDetail> {
  const endpoints = await listEndpoints();
  const endpoint = endpoints.find((e) => e.agent === agent);
  if (!endpoint) throw new Error(`no endpoint ${agent} on this account`);

  const [counters, verification, activity] = await Promise.all([
    endpointCounters(agent).catch(() => null),
    verifyIdentity(endpoint.address),
    endpointLogs(agent).catch(() => []),
  ]);

  // Busiest destinations for THIS endpoint, enriched like everything else.
  const byHost = new Map<string, { q: number; lastAt: number }>();
  for (const r of activity) {
    const cur = byHost.get(r.target) ?? { q: 0, lastAt: 0 };
    cur.q += 1;
    if (r.ts > cur.lastAt) cur.lastAt = r.ts;
    byHost.set(r.target, cur);
  }
  const topHosts = await enrichDestinations(
    [...byHost.entries()]
      .map(([host, v]) => ({ host, q: v.q, lastAt: v.lastAt }))
      .sort((a, b) => b.q - a.q)
      .slice(0, 60),
  ).catch(() => []);

  const health = computeEndpointHealth({
    isWhisperAgent: verification?.isWhisperAgent,
    daneOk: verification?.daneOk ?? undefined,
    jwsOk: verification?.jwsOk ?? undefined,
    rpki: null,
    flaggedDestinations: topHosts.filter((h) => isFlagged(h.verdict)).length,
    threatLoaded: topHosts.length > 0 || activity.length === 0,
    state: endpoint.state,
  });

  return {
    endpoint,
    counters,
    verification,
    health,
    activity: activity.slice(0, 200),
    topHosts,
    rdapUrl: rdapIpUrl(endpoint.address),
  };
}

function nokeyResponse(e: unknown): BgResponse | null {
  if (e instanceof GraphError && e.reason === "nokey") {
    return { ok: false, error: "Sign in to unlock your fleet.", nokey: true };
  }
  return null;
}

/** The kinds the on-page layer sends; every other kind comes from a Guard page. */
const ON_PAGE_KINDS: ReadonlySet<BgRequest["kind"]> = new Set<BgRequest["kind"]>([
  "consentDeclined",
  "preemptOpen",
  "preemptCheck",
  "preemptAllow",
  "preemptBack",
]);

/**
 * The router handles a kind only from the senders that send it. A Guard page
 * (its address is under the extension's own origin) may send any kind, except
 * that `allowHost` is taken only from the top-level page of a tab. Any other
 * sender may send the on-page layer's five kinds.
 */
function senderMaySend(kind: unknown, sender?: chrome.runtime.MessageSender): boolean {
  if (typeof kind !== "string") return false;
  const fromGuardPage = (sender?.url ?? "").startsWith(ext.runtime.getURL(""));
  if (!fromGuardPage) return ON_PAGE_KINDS.has(kind as BgRequest["kind"]);
  if (kind === "allowHost" && sender?.tab !== undefined && sender.frameId !== 0) return false;
  return true;
}

/** The warning page asks about, and acts on, only a host Guard stopped. */
function fromWarningPage(sender?: chrome.runtime.MessageSender): boolean {
  return (sender?.url ?? "").startsWith(ext.runtime.getURL("warning.html"));
}

async function handle(msg: BgRequest, sender?: chrome.runtime.MessageSender): Promise<BgResponse> {
  if (!senderMaySend((msg as { kind?: unknown } | null)?.kind, sender)) {
    return { ok: false, error: "Whisper Guard does not handle this request from here." };
  }
  switch (msg.kind) {
    case "getTabState": {
      // A COPY. Writing signedIn through to the stored object made the
      // answer to a read mutate the thing being read, so a later paint could
      // observe a field this handler set rather than one evaluate() decided.
      const state = await lookupTabState(msg.tabId);
      state.signedIn = await hasKey();
      return { ok: true, tabState: state };
    }
    case "checkTab": {
      const state = await checkTabNow(msg.tabId);
      state.signedIn = await hasKey();
      return { ok: true, tabState: state };
    }
    case "getSession":
      return { ok: true, session: await sessionRisks() };
    case "getSettings": {
      const stored = await chrome.storage.local.get(["corpus", "corpusUpdated"]);
      const corpus = stored["corpus"] as { version?: number } | undefined;
      // The brand count is READ off the corpus the detector actually loaded,
      // never written into a surface as a round number. "800+ brands" was
      // true when someone typed it and is a hostage to the next corpus
      // update; the loaded index cannot go stale against itself.
      const brands = await getIndex()
        .then((i) => i.corpus.brands.length)
        .catch(() => 0);
      return {
        ok: true,
        settings: await getSettings(),
        signedIn: await hasKey(),
        corpusVersion: corpus?.version ?? 1,
        corpusUpdated: (stored["corpusUpdated"] as string | undefined) ?? "bundled",
        corpusBrands: brands,
      };
    }
    case "setSettings":
      await setSettings(msg.patch);
      return { ok: true };
    case "signInStart":
      return { ok: true, device: await startDeviceFlow() };
    case "signInStatus":
      return { ok: true, device: deviceFlowState() };
    case "signInShowTab":
      return { ok: true, device: await showApprovalTab() };
    case "signInCancel":
      cancelDeviceFlow();
      return { ok: true };
    case "signOut":
      await signOut();
      await resetFeed();
      // The protection facts were read against the account that just left.
      clearPolicyFacts();
      return { ok: true };
    case "saveKey":
      await saveKey(msg.key);
      return { ok: true };
    case "explain":
      return { ok: true, explain: await explainHost(msg.host) };
    case "identify":
      return { ok: true, explain: await identifyHost(msg.host) };
    case "report":
      return { ok: true, explain: await reportHost(msg.host, msg.note) };
    case "confirmLookalikes":
      try {
        const hood = await variantNeighborhood(msg.host);
        return { ok: true, candidates: hood.flagged };
      } catch {
        return { ok: false, error: "could not reach Whisper; try again" };
      }
    case "checkHost":
      return { ok: true, check: await checkHost(msg.host) };
    case "getProtection":
      return { ok: true, protection: await protectHost(msg.host, msg.withVariants ?? false) };
    case "getBrowserReport": {
      const destinations = await getDestinations();
      const wanted = msg.limit ? destinations.slice(0, msg.limit) : destinations;
      const hosts = await enrichDestinations(wanted);
      // The totals count every logged destination. Past the limit, a row is
      // built from what is already held and nothing more is asked of the graph.
      const rest = msg.limit ? await cachedDestinations(destinations.slice(msg.limit)) : [];
      return { ok: true, report: { hosts, totals: reportTotals([...hosts, ...rest]), generatedAt: Date.now() } };
    }
    case "getFleetReport": {
      try {
        // The worker's poll is the one control-plane read. A page told that
        // a poll just landed (cached) shows that snapshot; any other ask joins
        // a read in flight, else reads once, so it is never stale.
        const activity = await sharedFleetActivity(msg.cached ? Infinity : 0);
        // Merge into the ring for polling continuity, but render the feed
        // from the rows we just fetched so the first paint is never empty.
        // A cached snapshot was merged by the poll that produced it; merging it
        // again would clear the poll's failure mark and hide an outage.
        if (!msg.cached) ingestFleetRows(activity.recent);
        const hosts = await enrichDestinations(activity.destinations);
        const feed = await getFleetFeed();
        const rows = activity.recent.length > 0 ? activity.recent : feed.rows;
        return {
          ok: true,
          fleet: {
            endpoints: activity.endpoints,
            hosts,
            totals: reportTotals(hosts),
            feed: rows.slice(0, 200),
            feedStatus: { mode: feed.status.mode === "offline" ? "offline" : "polling", updatedAt: Date.now() },
            silent: activity.silent,
            generatedAt: Date.now(),
          },
        };
      } catch (e) {
        return nokeyResponse(e) ?? { ok: false, error: "could not reach the control plane; try again" };
      }
    }
    case "getEndpointDetail":
      try {
        return { ok: true, endpoint: await endpointDetail(msg.agent) };
      } catch (e) {
        return (
          nokeyResponse(e) ?? {
            ok: false,
            error: String(e instanceof Error ? e.message : e),
          }
        );
      }
    case "getDevicePolicy":
      try {
        return { ok: true, policy: await readDevicePolicy(msg.agent) };
      } catch (e) {
        return nokeyResponse(e) ?? { ok: false, error: String(e instanceof Error ? e.message : e) };
      }
    case "setDevicePolicy":
      try {
        return { ok: true, policy: await writeDevicePolicy(msg.agent, msg.policy) };
      } catch (e) {
        return nokeyResponse(e) ?? { ok: false, error: String(e instanceof Error ? e.message : e) };
      }
    case "getPolicyFacts":
      // Never throws and never half-answers: the fact set itself carries
      // which hosts could not be read, so a fault here draws as "not
      // checked" on the surface instead of as "nothing matched".
      return { ok: true, facts: await policyFacts(msg.hosts) };
    case "revokeEndpoint":
      try {
        const revoked = await revokeEndpoint(msg.agent);
        forgetFleetSnapshot();
        // If the browser just revoked ITSELF, drop the stored identity and
        // disengage routing so nothing keeps claiming the retired /128.
        // Both selector forms are checked: the id the caller named and the
        // id the engine echoed back (they differ when revoking by address).
        if (revoked.status === "revoked") {
          await forgetIdentity(revoked.agent);
          await forgetIdentity(msg.agent);
        }
        return { ok: true, revoked };
      } catch (e) {
        return nokeyResponse(e) ?? { ok: false, error: String(e instanceof Error ? e.message : e) };
      }
    case "getDestinationDrill": {
      try {
        const rows = await graphQuery(COHOST_QUERY, { h: msg.host.toLowerCase() });
        const row = rows[0] ?? {};
        const num = (v: unknown): number | null =>
          typeof v === "number" && Number.isFinite(v) ? v : null;
        const str = (v: unknown): string | null =>
          typeof v === "string" && v !== "" ? v : null;
        return {
          ok: true,
          drill: {
            host: msg.host.toLowerCase(),
            ip: str(row["ip"]),
            cohosted: num(row["cohosted"]),
            prefix: str(row["prefix"]),
            threatNeighbors: num(row["threatNeighbors"]),
          },
        };
      } catch {
        return { ok: false, error: "the destination drill needs the deeper graph tier" };
      }
    }
    case "openDashboard": {
      const suffix = msg.view ? `#${msg.view}` : "";
      await ext.tabs.create({ url: chrome.runtime.getURL(`dashboard.html${suffix}`) });
      return { ok: true };
    }
    case "egressStatus":
      return { ok: true, egress: await egressStatus() };
    case "egressEnable":
      return { ok: true, egress: await egressEnable() };
    case "egressDisable":
      return { ok: true, egress: await egressDisable() };
    case "enroll":
      // ENROLL alone: reserve + verify the browser's identity. Control
      // plane only; works whenever signed in, no proxy permission involved.
      try {
        return { ok: true, enrollment: await enrollBrowser().finally(forgetFleetSnapshot) };
      } catch (e) {
        if (e instanceof GraphError && e.reason === "nokey") {
          return {
            ok: false,
            error: "Sign in first; this browser's identity lives on your Whisper account.",
            nokey: true,
          };
        }
        // Every try used without an address: a typed answer, so the surface
        // shows its own sentence rather than this one.
        if (e instanceof ReservationExhausted) return { ok: false, error: e.message, exhausted: true };
        return { ok: false, error: String(e instanceof Error ? e.message : e) };
      }
    case "scanIocs":
      // Same shape as scanLinks deliberately, including the host-access
      // recovery: both inject on the reader's gesture, and both dead-end the
      // same way without access to this tab, so they must fail the same way too.
      try {
        return { ok: true, scan: await scanTabIocs(msg.tabId, msg.ignore ?? []) };
      } catch (e) {
        const m = String(e instanceof Error ? e.message : e);
        if (/cannot access|host permission|permission to access|missing host/i.test(m)) {
          return { ok: false, nohost: true, error: m };
        }
        return { ok: false, error: m };
      }
    case "scanLinks":
      try {
        return { ok: true, scan: await scanTabLinks(msg.tabId) };
      } catch (e) {
        const m = String(e instanceof Error ? e.message : e);
        // The reader could not access the page: the popup opened without host
        // access to this tab. Flag it so the UI can ask for this-site access
        // on the next click, rather than dead-ending on an opaque error.
        if (/cannot access|host permission|permission to access|missing host/i.test(m)) {
          return {
            ok: false,
            nohost: true,
            error: "Whisper Guard needs your OK to read this page's link addresses (this site only, never the page).",
          };
        }
        return {
          ok: false,
          error: m.includes("links")
            ? m
            : "could not reach Whisper for the link sweep; try again",
        };
      }
    case "verifyIdentity": {
      const verification = await verifyIdentity(msg.ip);
      // A confirmed Whisper endpoint identity is a countable quiet win, but
      // this handler also runs at DISPLAY time (every popup open and every
      // dashboard chip refresh re-verifies the same identity), so it counts
      // at most once per day: the first confirmation is the day's win, and a
      // re-render of the same fact is not another one. Category and count
      // only, the address is never stored.
      if (verification?.isWhisperAgent === true) await recordWinOnce("identityVerified");
      return { ok: true, verification };
    }
    case "preemptCheck": {
      // A tab in a private window keeps no record of what it was held from.
      const tabId = sender?.tab?.incognito === false ? sender.tab.id : undefined;
      // The page this click was held on: a check that outlives it must not write onto the next one.
      const gen = tabId === undefined ? undefined : navGen.get(tabId);
      const preempt = await preemptCheck(msg.host, sender?.tab?.incognito === false);
      if (preempt.action === "interrupt" && tabId !== undefined && navGen.get(tabId) === gen) {
        // Queued now, in order: the answer does not wait on storage, and a later Go back runs after it.
        void noteHeld(tabId, { host: preempt.host, band: preempt.band, label: preempt.label });
      }
      return { ok: true, preempt };
    }
    case "preemptBack":
      // Go back on the hold card: the held click is remembered as gone back
      // from, for the popup's sign-in ask. The card has closed whatever this answers.
      if (sender?.tab?.incognito === false && sender.tab.id !== undefined) await noteWentBack(sender.tab.id, msg.host);
      return { ok: true };
    case "takeSigninAsk":
      return { ok: true, ask: await takeSigninAsk(msg.tabId) };
    case "preemptArm": {
      // Popup-open arming: opening the popup is a real extension
      // invocation, so activeTab makes THIS tab scriptable even without
      // the broad Active-Shield grant. Arm the pre-emptive guard there; a
      // page we still cannot script fails silently (nothing to lose). A
      // blocking-rung page is not armed: the warning layer owns it.
      const st = tabs.get(msg.tabId);
      if (st?.eligible && st.hostname && st.icon !== "malicious") {
        // RECORD THE PAGE. The consent pass runs in every frame, so the win
        // tally de-duplicates a decline once per PAGE using this map. Arming
        // from the popup without writing to it meant every decline on a
        // popup-armed page took the "no page known" path and skipped the
        // de-duplication entirely - the exact per-frame inflation the map
        // exists to prevent, on the one arming route that has no other.
        //
        // Written before the arming awaits: the record names the page the
        // panel was opened on, and a navigation that commits while the arming
        // is in flight clears it, so it never names the page that came after.
        const url = lastUrl.get(msg.tabId);
        if (url !== undefined) consentArmedUrl.set(msg.tabId, url);
        await armPreempt(msg.tabId, st.hostname);
        await armConsent(msg.tabId);
      }
      return { ok: true };
    }
    // The post-quantum row. Asked when the panel opens, never on navigation.
    // It carries a tab id and never a hostname: the worker reads the address.
    case "getPostQuantum": {
      // The address is read the way checkTab reads it: the commit the worker
      // saw, else the tab's top frame (webNavigation needs no tabs permission).
      let url = lastUrl.get(msg.tabId);
      if (url === undefined) {
        url = (await ext.webNavigation.getFrame({ tabId: msg.tabId, frameId: 0 }).catch(() => null))?.url;
      }
      const host = url?.startsWith("https:") ? extractHostname(url) : null;
      if (!host) return { ok: true, pq: null };
      const settings = await getSettings();
      if (!settings.postQuantum) return { ok: true, pq: null };
      const liveAvailable =
        IS_FIREFOX && shieldActive(settings, await shieldGranted()) && (await pqLiveGranted());
      const live = IS_FIREFOX ? await pqLiveFor(msg.tabId, host) : null;
      if (live) return { ok: true, pq: { live, check: null, liveAvailable } };
      const check = settings.cloudCheck ? await pqCheckFor(host, msg.tabId) : "off";
      return { ok: true, pq: { live: null, check, liveAvailable } };
    }
    // The join path behind one hostname. Built on the reader's ask, never
    // on navigation: the public tier allows a hundred graph calls an hour
    // from one address, the chain costs seven of them, and browsing must
    // not spend the budget that the verdict needs.
    case "getChain":
      return { ok: true, chain: await chainFor(msg.host) };
    case "getRungDetail":
      return { ok: true, detail: await rungDetailFor(msg.host, msg.rung) };
    // The live scale, and the live pulse. null when the endpoint could not
    // be read, which the surface renders as "unavailable" rather than as a
    // remembered figure.
    case "getScale":
      return { ok: true, scale: await graphScale() };
    case "getQuota":
      return { ok: true, quota: await graphQuota() };
    case "getWins":
      return { ok: true, wins: await getWins() };
    case "listBlocked":
      // the hosts blocked this session, so the popup can list them and
      // clear per-host (clear is the existing allowHost{session:true} = unblock).
      return { ok: true, hosts: await sessionBlockedHosts() };
    case "consentDeclined": {
      // Cookie-consent auto-decline: the content module clicked a
      // banner's decline control. On the calm ladder this is a WIN
      // moment, and the win row is silent at every severity, so there is
      // nothing to raise: no toast, no badge, no notification (the
      // extension holds no notifications permission at all). The COUNT is
      // not a surface and is therefore not gated on the rung: the ladder
      // decides how loudly Guard may speak, never whether the tally is
      // kept. Gating it would mean a future ladder edit silently empties
      // the popup card instead of quieting it, and would make this
      // category behave differently from the other two, which count
      // unconditionally (preempt.ts, verifyIdentity). The message carries
      // no host or URL by construction: category and count, nothing else.
      //
      // Once per PAGE, not once per frame. The consent pass runs in
      // every frame now, so a page whose publisher banner sits in the top
      // document and whose CMP wall sits in an iframe can legitimately
      // decline twice. Both declines are worth making; only one prompt was
      // handled from where the person is sitting. The page identity comes
      // from the background's own arming record, so nothing new is read from
      // the page and the message still carries neither host nor URL.
      //
      // The tab also gets one record that a prompt was declined on its current
      // page (tab-flags.ts): the tab id and `true`, no host, never for a private
      // window, dropped at the next committed page. It is written before the
      // once-per-page check below, because a reload of the same address is not
      // counted again in the tally but is still a page where a prompt was declined.
      //
      // Only the document the tab is showing may mark it: Chrome reports a
      // prerendered or cached document's lifecycle, and Firefox sends none.
      const declTab = sender?.tab?.id;
      if (declTab !== undefined) {
        const page = consentArmedUrl.get(declTab);
        const live = (sender as { documentLifecycle?: string } | undefined)?.documentLifecycle;
        if (live === undefined || live === "active") {
          const gen = navGen.get(declTab);
          await markCookieDeclined(declTab, () => navGen.get(declTab) === gen);
        }
        if (page !== undefined && consentCountedUrl.get(declTab) === page) {
          return { ok: true }; // a sibling frame already counted this page
        }
        if (page !== undefined) consentCountedUrl.set(declTab, page);
      }
      await recordWin("cookieDecline");
      return { ok: true };
    }
    case "preemptAllow":
      // Proceed on the inline interstitial: the same honest one-click-
      // through as the full-page warning, allowed for this session only,
      // and any lingering DNR block rule for the target is lifted so the
      // resumed navigation is not re-blocked.
      // Future: route Proceed through the per-device policy decision before
      // honoring it. The hook belongs here rather than in govern.ts, which
      // stays untouched until that decision is wired.
      await allowForSession(msg.host);
      await removeBlockRule(msg.host);
      // Proceeding is not a save: the page's held click is no longer one to ask about.
      if (sender?.tab?.id !== undefined) await forgetHeld(sender.tab.id);
      return { ok: true };
    case "preemptOpen": {
      // Resume of a held middle-/modifier-click: a synthetic click
      // cannot carry the user's modifiers (untrusted events never trigger
      // modified navigation) and window.open always FOREGROUNDS, so the
      // faithful resume is opened here with the native disposition: a
      // genuine background tab for middle/Ctrl/Cmd, foreground with Shift
      // added, a new window for Shift alone. The URL is consumed by
      // tabs.create / windows.create on this machine only; nothing beyond
      // the bare hostname (preemptCheck) ever went to the network.
      if (!/^https?:\/\//i.test(msg.url)) {
        return { ok: false, error: "only http(s) destinations can be resumed" };
      }
      const opener = sender?.tab;
      if (msg.disposition === "window") {
        // A private-window tab reopens in a private window; a normal one is unchanged.
        await ext.windows.create(opener?.incognito === true ? { url: msg.url, incognito: true } : { url: msg.url });
        return { ok: true };
      }
      const active = msg.disposition === "foreground-tab";
      if (opener?.id === undefined) {
        await ext.tabs.create({ url: msg.url, active });
        return { ok: true };
      }
      try {
        // In the clicking tab's own window, next to it, whichever window has focus now.
        await ext.tabs.create({
          url: msg.url,
          active,
          windowId: opener.windowId,
          openerTabId: opener.id,
          index: opener.index + 1,
        });
      } catch {
        // The opener tab vanished mid-flight: keep the same window kind. Use its
        // window if still open, else another open window of that kind, else a new one.
        const incognito = opener.incognito;
        const windows = await ext.windows.getAll({ windowTypes: ["normal"] });
        const home =
          windows.find((w) => w.id === opener.windowId) ?? windows.find((w) => w.incognito === incognito);
        if (home?.id !== undefined) {
          await ext.tabs.create({ url: msg.url, active, windowId: home.id });
        } else {
          await ext.windows.create(incognito ? { url: msg.url, incognito: true } : { url: msg.url });
        }
      }
      return { ok: true };
    }
    case "getBlock": {
      const host = String(msg.host ?? "").toLowerCase();
      const blocked = host !== "" && (await sessionBlockedHosts()).includes(host);
      let hit: DetectorHit | null = null;
      if (blocked) {
        const settings = await getSettings();
        hit = await detect(host, settings.nearMiss, settings.allowlist);
      }
      const beforeLoad = blocked && (await ruleNonceMatches(host, msg.rule));
      return {
        ok: true,
        block: { blocked, brand: hit?.brand ?? null, brandDomain: hit?.brandDomain ?? null, beforeLoad },
      };
    }
    case "allowHost": {
      if (fromWarningPage(sender)) {
        // From the warning page: only for a host Guard is blocking, or one the
        // session already allows (the panel cleared it meanwhile), where a
        // session allow changes nothing.
        const host = String(msg.host ?? "").toLowerCase();
        const blocking = (await sessionBlockedHosts()).includes(host);
        const alreadyAllowed = msg.session === true && (await sessionAllowed(host));
        if (!blocking && !alreadyAllowed) {
          return { ok: false, error: "Whisper Guard is not blocking this host, so there is nothing to allow." };
        }
      }
      await allowForSession(msg.host);
      await removeBlockRule(msg.host);
      if (!msg.session) {
        const s = await getSettings();
        if (!s.allowlist.includes(msg.host)) {
          await setSettings({ allowlist: [...s.allowlist, msg.host] });
        }
      }
      return { ok: true };
    }
    case "dismissWarning":
      await removeBlockRule(msg.host);
      return { ok: true };
    case "updateCorpusNow": {
      const r = await updateCorpusNow();
      return r.updated ? { ok: true } : { ok: false, error: r.reason };
    }
    default: {
      // Falling off the end called sendResponse(undefined), which is not a
      // BgResponse at all: a stale content script from a previous version,
      // or another extension probing, got a shape no caller can narrow. Say
      // so instead, and say what would help.
      const unknown = msg as { kind?: unknown };
      return {
        ok: false,
        error: `Whisper Guard does not handle "${String(unknown.kind)}". This usually means a page is running an older content script; reload the tab.`,
      };
    }
  }
}

ext.runtime.onMessage.addListener((msg: BgRequest, sender, sendResponse: (r: BgResponse) => void) => {
  handle(msg, sender)
    .then(sendResponse)
    .catch((e) => sendResponse({ ok: false, error: String(e instanceof Error ? e.message : e) }));
  return true; // async response
});
