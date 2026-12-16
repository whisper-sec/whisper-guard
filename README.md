# Whisper Guard

The Whisper security graph, native in your browser. On-device look-alike
detection starts the instant you install it, and a live graph verdict answers
"is THIS site safe?" on every site you visit, with no account needed. A
dashboard shows where this browser (and, signed in, every device on your
account) actually goes: who answers, in which country, on which network, and
whether anything is flagged. Sign in free to unlock your whole fleet and, if
you want, put this browser itself on the Whisper network with its own routable
identity.

Only a site's name is ever checked. Never the page, never the path, never your
history.

## Two tiers, both a full product

**No account (fully keyless, works the instant it installs):**

- **Live graph verdict on every site.** The toolbar mark answers "is THIS site
  safe?" from the Whisper security graph, with the symbol drawn in the tile: a
  green tile with a check for no known threat, an amber tile with an exclamation
  mark for suspicious, a solid red tile with a stop sign reserved for
  evidenced-malicious, and an honest dashed-outline UNKNOWN with a question
  mark for the internet's long tail. Never a fake green. Popularity feeds (Tranco
  and friends) are treated as good, never as a threat.
- **The chain: the join path behind the name.** Any product can look a name
  up. Click the mark and Guard walks the path instead, rung by rung: the
  NAME and how long ago it was registered, what RUNS ON it, the ADDRESS it
  answers on and the city that address sits in, the PREFIX that address is
  announced in and how many of its neighbours are listed as threats, the
  NETWORK that announces the prefix, the OPERATOR that holds the network,
  and the buildings and internet exchanges that operator is PRESENT AT.
  Seven rungs, seven joins, and no account. Expand a rung for what is behind
  it: how much of that network's announced space is actually listed, how
  many other names answer on that address, every facility by name.

  Each rung says one of three things and never confuses them: it has a
  value, the graph answered and holds nothing there, or the read did not
  come back. The third is drawn in amber and says "could not be read",
  because an outage that renders as an empty row is an outage that reads as
  safety.
- **The composed picture, WHY included.** The graph's score and its named,
  weighted factors (each threat-feed listing, with its weight when the weights
  add up to the score shown; popularity listings shown as good standing), plus
  a look-alike neighborhood confirmed against the graph.
- **Page-link pre-verdicts.** One click reads every link on the current page
  and verdicts each destination BEFORE you visit any of them: malicious,
  suspicious, unknown, or clean, riskiest first. The links are reduced to bare
  hostnames inside the page itself; only those names are checked, never the
  page, its text, or your history. No new permissions.
- **On-device look-alike detection.** Homoglyph tricks (`paypa1.com`, Cyrillic
  `pаypal.com`), TLD swaps (`paypal.tk`), hyphenation squats (`face-book.com`),
  brand-subdomain abuse (`paypal.com.evil.example`) and combosquats
  (`paypal-secure-login.com`), across a bundled corpus of 800+ heavily phished
  brands. One tap goes to the real site. This runs entirely on-device and is the
  zero-network fallback if you switch the live check off.
- **The "This browser" dashboard.** A full-tab, console-style view of where this
  browser goes, built from your on-device navigation log and enriched through
  the graph: destination / company / country / network tiles, a category donut,
  company and country breakdowns, a concentration callout, and an activity
  ledger that updates live per navigation. Zero extra permissions.
- **Pre-click check.** Right-click any link and pick "Check this link with
  Whisper" to vet the destination before anything loads.
- **Pre-emptive interruption.** A click on a link leaving for a different
  registrable domain, or a form posting off-origin, is caught in the capture
  phase and held while the destination's hostname is checked. On evidenced
  malice an inline panel shows the verdict, the label, the coverage and the two
  exits (go back, or proceed anyway); the target is never contacted and nothing
  you typed leaves the page. Everything else resumes untouched, and so does
  every click if the graph is slow or unreachable: the check has a hard budget
  and fails open. Cached verdicts answer with no network at all. It needs no
  broad host permission and no account: it arms wherever the browser already
  lets Guard run, which is every page once Active Shield is on and otherwise
  the one tab you open Guard on.
- **Cookie prompts declined for you.** Where the on-page layer runs (the same
  places as the pre-emptive guard above), a consent banner is answered with its
  own reject control so the page starts in its most private configuration. It
  is deliberately timid: it acts only on a known consent platform's own reject
  control, or on a decline-labelled button inside a banner that says
  cookie/consent/GDPR outright and offers an accept next to it. Anything less
  certain is left alone and the whole thing runs on-device: nothing about the
  page is sent anywhere. It reads each frame's own DOM, including the iframes
  where most large publishers keep their wall, under exactly the same rules
  everywhere: a frame is a smaller document, not a laxer one. A consent wall
  inside a shadow root is still out of reach and is left untouched rather than
  guessed at. However many walls a page turns out to have, the tally counts
  the page once, because that is what was handled for you. Off with one
  switch.

  **It reads the banner in its own language.** English, German, French,
  Spanish, Italian, Dutch, Portuguese, Polish, Swedish, Danish, Norwegian,
  Finnish, Czech, Turkish and Romanian, with accents folded before matching
  so "Tylko niezbędne" and "Nur notwendige" are read as written. A wall
  whose only refusal costs money is still left strictly alone in every one
  of them: "Reject all and subscribe" is a paywall, and pressing it on your
  behalf would be a purchase.
- **The keyless tier, measured rather than pitched.** Signed out, the panel
  shows your real remaining budget on the public graph tier and the join depth
  it allows, read from the graph itself. "Sign in" is then a fact about a
  ceiling you can see, not an advertisement. Once per install, the first time
  you open the panel after Guard held a click and you went back, it leads with
  one card: what was held and its band, today's tally, and an offer to sign
  in, with "Not now" beside it. The held site's name is kept in this browser's
  session storage for that card and is never sent. The size of the graph
  behind every verdict is read live too, in the panel masthead and across the
  top of the dashboard. The panel shows the graph size in three digits, with
  the exact figures and the resolvers' totals in its tooltip. The pulse line
  over the trailing 24 hours is on the dashboard. The first-run page shows the
  graph's size beside a live verdict. No figure about our coverage is ever
  written into the build: a number typed into a page is stale the day after it
  ships.
- **A calm tally of what it handled.** One line in the panel counts today's
  quiet wins by category (clicks held, look-alikes caught, identities
  verified, cookie prompts declined) and nothing else: the record is a
  category, a count and today's date, so it resets on its own and can never
  learn a site you visited. There is no toast and no notification anywhere,
  because the extension holds no notifications permission at all. The toolbar
  icon is not a counter and never nags: it shows only the state of the site in
  the tab, drawn in the tile (a check, an exclamation mark, a stop sign, a
  question mark, or three dots while a check runs). It carries no text badge.

**Signed in (free, one tap, no API key to handle):**

- **Your whole fleet, one view.** Every device and agent on your Whisper account,
  their last-24h destinations merged and graph-enriched into the same panels.
- **Per-endpoint drill-down.** Live counters, an explainable identity-health
  score (each factor shown met / unmet / unknown, never a black box), a
  connection constellation from the endpoint to where it went, and destination
  receipts with co-hosting fan-in and announcing-prefix threat neighbours. Every
  identity is anchored by an RDAP provenance link.
- **Protection policy that shows its consequence.** Each endpoint's DNS policy
  (four presets, five graph-evaluated protections, a country blocker, an
  allow/block rule list) is written and read back through the same control
  verb the console uses. Every one of those controls is drawn as a COUNT over
  the destinations that endpoint actually reached: how many it would block,
  which ones, and the fact that fired for each, read from the graph in one
  call for the whole page.

  Three outcomes per destination, never two: matched, checked and clear, or
  not in the graph at all. The third is counted and shown separately, because
  a name the graph has never seen cannot match anything and is not evidence
  of safety. One protection cannot be previewed in a batch at all, because its
  evidence is a per-name WHOIS read, so it says exactly that and names the
  call instead of reporting a zero it never measured. And a read that fails
  renders as "not checked", never as "nothing matched".

  Every predicate is the one the resolver itself evaluates, down to asking
  the same procedure for the same field, because a preview that judges a
  protection differently from the network enforcing it is a second opinion
  presented as the first.

  The country blocker lists the countries this endpoint's traffic actually
  lands in, each with the number of destinations blocking it would cost and
  each one click away. A destination usually lands in more than one country,
  and blocking any one of them stops it, so each appears under all of its
  countries: a single-country view would quote a price lower than the block
  actually costs.
- **Protect this browser (opt-in, off by default).** One control does the
  whole thing, and the panel and the dashboard mount the same one: it
  reserves this browser's own routable Whisper
  identity (a real IPv6 address with reverse-DNS, verifiable by anyone via
  public RDAP) and routes the browser's traffic out through that identity, so
  it joins your fleet as a device whose activity you can audit. On Chromium,
  WebRTC is hardened to proxied-only. On Firefox, Whisper Guard does not pin
  WebRTC, so a page can still learn your real address through a peer
  connection. Private windows are not routed unless Whisper Guard is allowed
  in them.

  Some destinations are never proxied, so internal tools keep working and see
  you rather than the egress node: plain intranet names (no dot), `.local`,
  `.home.arpa`, `.internal` and `.localhost` names, and IP literals in the
  private (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), loopback,
  link-local and IPv6 ULA/link-local ranges, the unspecified addresses
  `0.0.0.0`, `::` and `::ffff:0:0`, and `localhost` with a trailing dot
  (`localhost.`). These are decided on the name or address in the URL,
  with no lookup first.

  Where each name is resolved depends on the route it takes:

  - A routed name is resolved at the egress, not by your own resolver, except
    for the `*.ts.net` check and the Firefox lookup, both described below.
  - A name that goes direct is resolved on your own network, as it would be
    with routing off. A `.local` name is resolved by multicast on the local
    link. Any page can cause such a lookup.
  - A public name that resolves to a private address is still routed: apart
    from `*.ts.net` names (below), the decision never looks at the answer. The
    reverse also holds: if your network answers one of the never-proxied names
    above with a public address, that connection still goes direct.
  - On Firefox, opening an `http://` address, or a name typed without a
    scheme, can also send that name to your own resolver (or your
    DNS-over-HTTPS provider) as an HTTPS-record lookup while routed. Firefox
    makes that lookup without waiting for Whisper Guard's answer about the
    route (see [Mozilla bug 2013465][moz-2013465]). The page itself still goes
    through the egress.

  One suffix is the exception. `*.ts.net` is a public namespace (anyone can
  publish a Tailscale Funnel host there), so such a name goes direct only when
  it resolves to a Tailscale address (`100.64/10` or `fd7a:115c:a1e0::/48`).
  The `*.ts.net` names are the only ones Whisper Guard itself looks up to
  choose the route.
  With MagicDNS on, your own are answered on the device. If the browser sends
  that lookup only over DNS over HTTPS, with no fallback to your system
  resolver, your own names are not found and stay routed. Someone else's
  Funnel host, or a name that does not resolve, stays routed too. Chrome does
  this in a PAC script; Firefox declares the `dns` permission (it cannot be
  optional there) and uses it for these names only. The route line in the
  panel and the dashboard says that tailnet and private-network destinations
  connect directly.

  The two halves are separate underneath, which is what lets the failures stay
  honest. The identity is pure control plane: no browser permission, reserved
  first, and it stands whatever happens next. Routing needs the optional proxy
  permissions, asked for on that click. Refuse them, or let a VPN or proxy
  manager keep the browser's single-owner proxy setting, and you still have the
  identity and the verdicts; the panel names what is in the way and offers the
  way out. Routing is never a dead end, and the same button turns it off.
- Sign-in is the RFC 8628 device flow: you approve in the Whisper console and
  the extension receives its credential. You never see or paste a key.
- **Every Guard page follows your system's colour scheme**, light or dark, unless
  you pick one with the theme button in the panel's header (Auto, Light or
  Dark; the pick stays on this browser and is never synced), and every one of
  them is the Whisper design system in the browser: its colours
  and its two typefaces, on the console's type scale, spacing and component
  grammar, so moving between the console and the extension is moving inside
  one product. The fonts (Lato and JetBrains Mono) ship inside the package;
  none is fetched. Contrast is measured on what actually renders, in both
  schemes, and the suite fails under the WCAG AA floor.

**Active Shield (optional, off by default):**

- A single toggle that asks the browser for on-page permission, used only to
  draw warnings: a full-page stop before known credential-phishing pages (with
  the feed-cited receipts), a slim amber banner on look-alikes, and a caution
  when a **credential-shaped field** gains focus on a flagged site. Decline it
  and everything else still works, pre-emptive interruption included: that
  layer is arranged so the browser's own permission model decides where it
  runs, so it reaches every page under this grant and, without it, the tab you
  invoked Guard on.
- **On Firefox it also turns on the post-quantum live read.** With Active
  Shield on, the panel's Post-quantum row shows how the page you are on was
  actually connected: the key-exchange group (for example `X25519MLKEM768`),
  the TLS version, and the page certificate's key type, key size and signature
  algorithm. The same request asks for two more optional permissions,
  `webRequest` and `webRequestBlocking`; Firefox shows no prompt for them. They
  are used only to read the security details of the page's own connection, and
  nothing read there is sent anywhere. Elsewhere (Chrome, Edge, and Firefox
  without Active Shield) the row shows Whisper's stored check of the site,
  labelled with when it was read. One switch in settings hides the row.
- **What counts as a credential field, and why it is not just a password box.**
  A password input is the field a 2009 phishing page used. A wallet-drain page
  asks for a twelve-word recovery phrase in a plain text box; a card skimmer
  asks for a PAN and a CVC in a numeric one; an MFA-relay page asks for a
  six-digit code in a `tel` box. Guard reads the autocomplete token, the type,
  and the field's own labelling (name, id, placeholder, `aria-label`, and its
  `<label>`), and names what it caught: "do not enter your one-time code here"
  is a different sentence from "this site is flagged". The recovery-phrase case
  gets the strongest wording there is, because that loss is the one with no
  chargeback. It warns once per KIND, so a card form is one warning and not
  four, and it stays silent on a search box, an email field or a name field:
  a guard that warns on everything teaches you to dismiss the one that
  mattered.

## How loud Guard is allowed to get

One table decides, for every surface: silent, ambient (the toolbar mark, with its
symbol drawn in the tile), pre-emptive (hold the action you are taking and show the
receipts first), conversational (a dismissible word on the page), blocking (the
full-page stop). Most of the table is silent, and the whole no-evidence row is
silent, which is where the overwhelming majority of browsing lands. Guard
escalates only when the finding is urgent, actionable, and you are the right
person to act on it. De-noising is never hiding: the raw verdict is always one
popup click away, whatever the table decided.

The table has a column per moment, and the moments are genuinely different.
Answering the page verdict answers the page: click through a known-threat
warning and Guard does not re-block it, re-banner it, or ask again. Typing a
password into that site is a different moment with a different stake, so the
caution at the password field still appears, once, dismissible, never a block.
A softer verdict you waved through stays fully silent.

## Honest scope

The graph verdict reports UNKNOWN for most of the web, because that is the
truth: absence of evidence is shown as absence of evidence. Coverage is shown as
a category (known-clean, partial, no-data), never dressed up as a percentage or
a safety score. The on-device tier catches look-alikes of major brands you
navigate to; it does not catch compromised legitimate sites or brand-new
domains on its own. The fleet, per-endpoint and browser-egress features need an
account; the verdict, the composed picture, the this-browser dashboard and
public identity verification all work with no key.

## Privacy model

- The only browsing datum Guard itself sends is a **hostname**,
  sent to exactly one Whisper endpoint, `graph.whisper.online`, whether or not
  you are signed in. Extraction happens at parse time; path, query, fragment,
  page content, and form data are discarded before any network code runs. Your
  on-device navigation list and session allow-list never leave the device.
- **The Post-quantum row (panel).** On Firefox with Active Shield, the TLS
  details of the page are read in the browser and never sent. Where Guard
  cannot read the connection, opening the panel asks Whisper's graph for its
  stored post-quantum check of the site: the same hostname, to the same
  `graph.whisper.online` endpoint, and only when you open the panel, never as
  you browse. The answer is kept for a day, in memory and in session storage
  for a normal window, and in memory only for a private window.
- **One exception, on an explicit click (2.6.0):** the on-demand page scan reads
  the current page's visible text and sends only the hostnames among the
  indicators it finds there. IP addresses, file hashes and CVE ids are shown as
  Not assessed and never sent. The text itself never leaves the browser. It runs
  only when the reader presses Scan; nothing scans a page in the background.
  This is why the store listings tick Website content from 2.6.0 onward.
- **While routing is on (opt-in), your page loads take a different path.** That
  is not something Guard sends to the graph. Names are resolved at the egress,
  except for the Firefox HTTPS-record lookup described above. Tailnet,
  private-network and intranet destinations connect directly from your own
  address and are resolved on your own network. A `*.ts.net` name is
  first looked up by your own resolver, or your browser's DNS-over-HTTPS
  provider, to tell your tailnet from a public Funnel host. None of this
  changes what Guard sends to `graph.whisper.online`.
- The same host also carries the keyed control plane: your fleet roster,
  enrollment and egress, always with your key and never with a browsing
  hostname. Signed out, that half is never called at all. The two are separate
  calls with separate rules, and the rules are properties of the request, not
  of the hostname: a read is keyless-capable and carries a bare hostname, a
  control call is always keyed and carries no browsing datum.
- `console.whisper.security` is contacted only during sign-in, for the two
  unauthenticated RFC 8628 device-flow endpoints and nothing else (no browsing
  data). It is a sign-in origin, not a destination, with one exception: the
  post-quantum row in the panel has a "Full report" link that opens the home
  page of that host in a new tab when you click it, with no hostname or other
  browsing data in the address. Otherwise the place Guard sends you is
  `edr.whisper.security`, the console itself.
  `get.whisper.online` is contacted only for signed brand-corpus updates (no
  browsing data). `rdap.whisper.online` is contacted only to verify the
  identity of your own endpoints, and only receives IP literals of those
  endpoints, never a browsing hostname. `nic.whisper.online` serves the public
  network statistics document, which is how the live size of the graph reaches
  the panel, the dashboard and the first-run page, and the resolvers' pulse
  reaches the dashboard: a plain GET of a public file, with no
  query string, no header, no body and no cookie, so nothing about you can
  ride on it. The alternative was writing a coverage figure into the build,
  where it would be stale the day after it shipped.
- Verdicts are cached locally and navigations debounced, so revisits paint
  from cache with zero network.
- Hostnames are used to answer the live safety check, not retained to build a
  browsing profile.
- No telemetry, no analytics, no sync. The credential lives in local extension
  storage only. Internal pages (`chrome://`), localhost, private addresses,
  IP literals, and `.local`/`.internal` names are never checked at all.
- The popup's footer states exactly what was sent for the current site and where it was sent, wherever you have scrolled.

Docs: [whisper.online/docs/whisper-guard](https://whisper.online/docs/whisper-guard) ·
Screenshots: [`shots/`](shots/index.html)

A fresh clone's `npm audit` reports 3 low-severity findings, from one advisory, all in
`web-ext`'s dependency tree and none of them in the extension: it declares no
runtime dependencies at all, and `npm audit --omit=dev` is zero. They are
named, explained and tracked in [SECURITY.md](SECURITY.md#known-advisories-in-build-tooling).

## Install

- **Chrome, Edge, Brave, Opera, Vivaldi:** [Chrome Web Store](https://chromewebstore.google.com/detail/whisper-guard/ipiabkcdkhokcanmnfihfhgbjaofpakn)
- **Firefox:** [addons.mozilla.org](https://addons.mozilla.org/en-US/firefox/addon/whisper-guard/)

To run your own build instead:

```bash
npm ci
npm run build
```

Then in Chrome / Edge / Brave / Opera / Vivaldi:

1. Open `chrome://extensions`
2. Enable "Developer mode"
3. "Load unpacked" and pick `dist/chromium`

In Firefox: open `about:debugging#/runtime/this-firefox`, choose "Load
Temporary Add-on", and pick `dist/firefox/manifest.json`.

## Build and development

```bash
npm run typecheck        # strict TypeScript, no emit
npm run build            # typecheck + build dist/chromium and dist/firefox
npm run build:chromium   # one target
npm run package          # zip both targets for store upload
npm run icons            # regenerate the base, not-checked and signed-out icons from assets/logo.png (ImageMagick); the five verdict tiles are designer art and are never regenerated
npm run psl              # refresh the vendored Public Suffix List snapshot
```

The build is esbuild + a manifest transform per target, and it self-checks:
a dist missing any file the manifest references fails the build.

## End-to-end tests

The e2e suite loads the real built extension into Chromium with Playwright.
The hermetic suites point the whole browser at a local capture proxy, so the
request log is a complete record of everything that left the browser; the
hostname-only privacy invariant is asserted against that full capture, not a
sample.

```bash
npm run e2e              # hermetic: protection, dashboard, egress, Active Shield
npm run e2e:firefox      # web-ext lint (zero findings) + headless load gate
WHISPER_GUARD_E2E_KEY=... npm run e2e:live   # against the real production graph
npx playwright test e2e/screenshots.spec.ts  # regenerate shots/
npm run store-shots      # rebuild, capture and frame the five store images
npx playwright test e2e/review.spec.ts       # render every surface, both
                                             # schemes, into shots-review/
```

`e2e:live` is the release gate. It takes its malicious test subject from the
graph's own feed listings at run time (nothing is hardcoded), pins that
hostname to a harmless local page, and fails rather than skips when it has
no key or no subject.

`e2e/review.spec.ts` ships nothing. It exists so a design can be LOOKED at
rather than reasoned about: every surface and every state of the one control,
in both colour schemes, from the real built extension against the same
hermetic mock. Contrast is measured by `e2e/theme.spec.ts`; layout, hierarchy
and whether a thing reads at all are not measurable, so they get looked at.

The browser-as-endpoint feature has its own hard dual-engine e2e
(`e2e/egress.spec.ts`): it flips the toggle, then proves the browser is actually
routed through the Whisper egress endpoint (its own registered identity), that
the identity appears in the account roster, and that keyless RDAP
verify-identity of the routed address returns `is_whisper_agent: true`. It is
never a structural pass. `e2e/enroll.spec.ts` proves the control's two
guarantees: the identity is reserved with zero proxy permissions granted (and
no traffic routed), and a REAL second proxy-holding extension cannot dead-end
the flow: the browser still enrols and the conflict renders as an explanation
with a way forward. It also reads the state chip, the routing sentence and the
button label off BOTH surfaces and compares them, so the panel and the
dashboard cannot drift into two vocabularies for one thing.
`e2e/theme.spec.ts` measures every rendered glyph on every surface, composited
against the real ground behind it, in both colour schemes, against the WCAG AA
floor. `e2e/console-links.spec.ts` clicks the console links and reads the tab
that opens, because a link is only correct if it arrives somewhere.
`e2e/links.spec.ts` proves the page-link SWEEP against the full capture: only
registrable hostnames reach the graph; the links' paths, queries and the
page's text never leave the browser.

`e2e/page-scan.spec.ts` does the same for the on-demand page SCAN, which is the
one feature that reads page text: it asserts, against the full capture, exactly
what leaves on a page carrying a file hash, a CVE id, an IP address and a
secret-bearing path. The hostname goes; the hash, the CVE id, the IP address and
the secret-bearing path never appear in any request. A privacy claim about a
text-reading feature is worth only as much as the capture that proves it.

The live suite picks a currently-listed malicious hostname, pins its DNS to
a local harmless page, and verifies the real verdict end to end; the key is
read from the environment and never appears in any artifact. Fail-open
(graph unreachable means UNKNOWN, never a block) is a tested path.

## Store packaging

`npm run package` produces `dist/whisper-guard-chromium-<v>.zip` and
`dist/whisper-guard-firefox-<v>.zip`. Listing copy, permission
justifications, and reviewer notes live in [`store/`](store/). Microsoft Edge
Add-ons takes the same Chromium zip as the Chrome Web Store; its fields are in
[`store/edge-addons.md`](store/edge-addons.md).

For every Firefox submission, refresh the "What changed since" point in
[`store/firefox-amo.md`](store/firefox-amo.md) (both the paste-ready and the
background notes) for the new build, and attach the source zip described in its
"Source code" section (answer Yes to the add-ons store's source-code question).

## Architecture

```
src/
  shared/      config, types, messages, the offline Public Suffix List,
               the hostname chokepoint (the one place URLs are parsed), and
               the escalation ladder (the one place loudness is decided)
  detector/    the on-device engine: punycode decode, confusable skeleton,
               the bundled brand corpus, candidate generation
  background/  MV3 service worker: navigation pipeline, verdict cache,
               per-tab icon state, graph client (assess/explain/identify/
               submit), RFC 8628 device flow, context menu, corpus updater,
               Active Shield (DNR rules + injection), the pre-emptive target
               check, and the local daily-wins tally
  content/     the on-page layers, injected programmatically (there is no
               declared content script) and only where the browser's own
               permission model already allows it: the pre-emptive click and
               form-submit guard plus the cookie-consent decline on any
               eligible page, the amber banner and the password-field caution
               only on flagged hosts and only after the Active Shield opt-in.
               Everything is drawn inside closed shadow roots
  popup/       the click panel
  options/     settings, sign-in, privacy panel
  pages/       full-page warning + pre-click check result
manifests/     manifest.chromium.json, manifest.firefox.json
icons/         pre-rendered PNG state sets (five verdict tiles are designer art, masters in assets/icons/; the rest are built from the brand mark in assets/logo.png)
```

Default permissions are deliberately minimal: `activeTab`, `webNavigation`,
`storage`, `scripting`, `contextMenus`, `declarativeNetRequest`, `alarms`,
`proxy`, and host access to the five Whisper endpoints above. `proxy` is
declared but inert: Chrome does not allow it to be optional, and Guard never
touches the browser's proxy setting until you turn routing on (in Firefox it is
genuinely optional and requested on that click). Firefox also declares `dns`.
It cannot be optional there, and Firefox grants it without a prompt. Guard uses
it only while routing is on, to look up `*.ts.net` names. Firefox also lists
`webRequest` and `webRequestBlocking` as optional permissions, requested only
together with Active Shield and granted without a prompt; they are used only to
read the security details of a page's own connection for the Post-quantum row. There is no
`<all_urls>` grant and no standing content script; broad host access exists
only as the optional, revocable Active Shield permission, requested at runtime.

## Browser support

- **Chromium** (Chrome, Edge, Brave, Opera, Vivaldi): the primary target,
  MV3, `dist/chromium`.
- **Firefox** (142+): built from the same code via a manifest transform,
  `dist/firefox`; verified with web-ext (AMO lint, zero findings) and a
  headless temporary-install load test.
- **Safari**: planned; requires the Safari Web Extension converter and Xcode.

## Fail-open by design

If the graph is slow or unreachable, the icon shows UNKNOWN (never a false
green, never a false red), the on-device protection keeps running, and
browsing is never blocked. An expired sign-in says so plainly and offers to
sign in again.

## License

MIT (c) 2026 viaGraph B.V. (Whisper Security). See `LICENSE`.

The bundled Public Suffix List snapshot is maintained by Mozilla and the PSL
community under the Mozilla Public License 2.0; see `NOTICE`.

The bundled fonts, Lato and JetBrains Mono, are under the SIL Open Font
License 1.1; the licence texts sit beside the files in `assets/fonts/` and in
each build's `fonts/` folder, and `NOTICE` records their source and version.

[moz-2013465]: https://bugzilla.mozilla.org/show_bug.cgi?id=2013465
