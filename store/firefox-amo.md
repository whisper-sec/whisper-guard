# Firefox AMO submission

Upload `dist/whisper-guard-firefox-<version>.zip` (built by
`npm run package`) at addons.mozilla.org. `web-ext lint` must be clean first
(`npm run e2e:firefox` runs it plus a headless load gate).

## Listing

- **Name:** Whisper Guard
- **Add-on ID:** `guard@whisper.security` (already in the manifest)
- **Summary:** The chain behind every site: address, prefix, network, operator, building - and what its neighbours are listed for.
- **Categories:** Privacy & Security
- **License:** MIT
- **Homepage:** https://whisper.online/docs/whisper-guard
- **Support site:** https://github.com/whisper-sec/whisper-guard/issues

**Description:** use the Chrome Web Store description from
`store/chrome-web-store.md` verbatim; it is engine-neutral.

## Data collection (the manifest declares this; keep the two in step)

- `websiteActivity`: the live safety check sends the hostname of the site you
  visit to `graph.whisper.online`, on by default, to answer "is this site
  safe?". Only the bare hostname leaves, never the page, path, or your history,
  and hostnames are not retained to build a browsing profile. One switch in
  settings turns the live check off, after which only the on-device look-alike
  detector runs and nothing leaves at all.

- `websiteContent`: the on-demand page scan reads the current page's visible
  text when the reader clicks Scan, extracts indicators from it, and sends only
  the hostnames among them. IP addresses, file hashes and CVE ids are shown as
  Not assessed and never sent. The page text itself never leaves the browser.

  It is declared because reading the page IS collecting website content, even
  though the text does not leave. This is the same answer we give Google, whose
  "Website content" box has been ticked since 2.6.0, and the symmetry is
  deliberate: two stores being told two different things about one feature is
  how a disclosure stops being trustworthy. It sits under `required` rather than
  `optional` because there is no separate grant for it; a click is not a
  permission, so the capability is present in every install and should be
  declared that way. Added in 2.6.1, which is the release that noticed the
  Chrome answer had been ticked for two releases while Firefox's was not.

## Review notes (paste into "Notes for reviewers")

- **What changed since 2.9.1 (in 2.9.2 and 2.9.3).** Fixes to the on-device
  look-alike detector only: Dun & Bradstreet's sites (dnb.com and its
  country sites) and other brands' own country sites, such as
  mercedes-benz.de, are no longer flagged as look-alikes, and the toolbar
  icons are redrawn. The bundled Public Suffix List gained one field marking
  where its private section starts; its rules are unchanged. The permission
  lists, the endpoints and the data categories are unchanged; both manifests
  differ from 2.9.1 in the version alone.
- `dns`: declared, not optional on Firefox. Used only for `*.ts.net` names; one
  connects directly only if it resolves to a Tailscale address.
- `proxy`: optional, requested on a click when the user turns on "Protect
  this browser". Off by default. Uses `proxy.onRequest` with a
  `proxyAuthorizationHeader`.
- `<all_urls>`: optional, runtime-requested. The default install has no broad
  host access.
- `webRequest` and `webRequestBlocking`: optional, requested only together with
  the Active Shield grant, and Firefox shows no prompt for them. A single
  blocking `webRequest.onHeadersReceived` listener, filtered to `https` main
  frames, calls `webRequest.getSecurityInfo` to read the page's own connection
  (key-exchange group, TLS version, leaf certificate key type and signature
  algorithm) for the panel's Post-quantum row. It returns at once, never
  changes or cancels a request or a header, and nothing it reads is
  transmitted. Blocking is needed only because Firefox allows
  `getSecurityInfo` inside a blocking listener.
- No remote code, no analytics, no external scripts. All assets are bundled.
- No declared content script. `content.js` is injected with
  `scripting.executeScript`, only where the browser's permission model allows
  it (the optional `<all_urls>` grant, or the one tab the user invoked the
  add-on on).
- Build from source: `npm ci && npm run build`; the Firefox package is
  `dist/firefox`. Node 22, esbuild; deterministic and self-checking.

Full notes: https://github.com/whisper-sec/whisper-guard/blob/main/store/firefox-amo.md

## Review notes, background (do not paste)

The full text behind the paste-ready notes above.

- **What changed since 2.9.1 (in 2.9.2 and 2.9.3).** Fixes to the on-device
  look-alike detector only. No new permission, endpoint or data category;
  both manifests differ from 2.9.1 in the version alone.
  - 2.9.3: a brand's own country site is no longer read as a disguise. The
    brand-subdomain rule now skips a host that is itself the registrable
    domain on a registry suffix (dnb.com.sg, google.com.au), and still runs
    on the Public Suffix List's private section, where anyone can get such a
    name. To tell the two apart, the bundled list gained one field,
    `privateFrom`, the index of its first private rule; the rules are
    unchanged. The combosquat rule no longer matches a brand's own token
    inside its own name (mercedes-benz.de). Dun & Bradstreet's country sites
    are listed as its own.
  - 2.9.2: Dun & Bradstreet (dnb.com) added to the brand list, so it is no
    longer flagged as a look-alike of dnb.no (DNB Bank). The toolbar icons are
    redrawn so the outer edges of the rings are round.
- **What changed in 2.9.1.** A fix to the on-device look-alike detector
  only: a site name that carries a number, such as a year, is no longer
  wrongly flagged as a look-alike of a brand. No new permission, endpoint or
  data category; both manifests differed from 2.9.0 in the version alone.
- **What changed in 2.9.0.** A Post-quantum row in the panel. Two optional
  permissions, `webRequest` and `webRequestBlocking`, requested only together
  with the Active Shield grant; Firefox shows no prompt for them. One more
  query to the same endpoint, `graph.whisper.online`: the stored check
  `whisper.pq.readiness`, carrying only the site's hostname, sent when the
  user opens the panel (never while browsing), kept for a day, and not sent
  when the live check is off. The row's "Full report" link opens
  `https://console.whisper.security` on the user's click. No new data
  category.
- **What changed in 2.8.0.** A redesign of the panel and settings. No new
  permission, endpoint or data category.
- **What changed in 2.7.2.** Fixes only, no new permission, endpoint or
  data category; both manifests differed from 2.7.1 in the version alone.
  Page scan: it sends less. The scan makes no explain call any more, so only
  the hostnames it finds are sent. In 2.7.1 the file hashes, CVE ids and IP
  addresses it found were sent as well, for an explanation the list never
  showed; they now read "Not assessed" and stay in the browser. Flagged rows
  are listed first.
  Private windows: 2.7.1 stopped writing a private-window tab's settled
  state, and 2.7.2 applies that rule to the destination log, the session risk
  list and the answer cache. For a private-window tab, or when the window
  kind cannot be read, that state, the destination log and the session risk
  list are not written, and the page check, the click hold, the link scan and
  the indicator scan do not cache their answers; a block on a known threat, a
  "continue anyway" the user chooses there, and what the warning page or the
  panel reads for the site it shows can last until the browser closes. A held
  middle, Ctrl, Cmd
  or Shift click that the check clears is still reopened by the background
  with `tabs.create` or `windows.create`; it now opens in the kind of window
  the click came from, and a tab opens in the clicking tab's own window
  (`windows.getAll` finds a window of that kind when the clicking tab has
  gone).
  Messages: the background handles each message kind only from the senders
  that send it. A page under the add-on's own base URL may send any kind, and
  any other sender may send only the four kinds the on-page layer sends. The
  `dashboard` port is kept only from the dashboard page. The warning page
  acts only as the top-level page of its tab; it asks the background whether
  it is blocking the host it names, and states a block, reads its evidence
  and offers Continue only when the answer is yes. On-page layer: the banner
  and password-field caution settings are sent to the tab's top frame only,
  and the cookie-decline pass runs only in the frames of the page it was
  started for and ends when the tab navigates. Account changes: a sign-in, a
  pasted key or a sign-out re-checks the http(s) tabs already open, with the
  same hostname-only request to the same endpoint, under the same live-check
  setting and private-host rules as any other check. A tab the background
  has not seen is found with `tabs.query` and its address is read from its
  main frame with `webNavigation.getFrame`; that address is held in memory
  only and nothing but its hostname is sent. With the Fleet view open, the
  control plane is read once per refresh period instead of twice, and a
  failed read is shown as offline. Wording: first run and Settings show a
  protection that needs Active Shield as not on, and say where the cookie
  auto-decline can run.
- **What changed in 2.7.1.** Five fixes, no new permission, endpoint or
  data category; both manifests differed from 2.7.0 in the version alone.
  "Open in console" and "Open the console" now open `edr.whisper.security`,
  the console's new name, instead of its old name, which only redirects
  there; it is opened in a tab and never fetched, so it needs no host
  permission. The toolbar mark is repainted after every main-frame
  navigation, because the browser resets it there. A check answer that
  arrives after the tab has navigated elsewhere is discarded before it can
  paint, store, block or inject anything. Each tab's settled state (a
  hostname, the verdict and the mark, never a URL) is mirrored to
  `storage.session` so the popup still has it after the background script is
  suspended; it is never written for a private-window tab, or when the window
  kind cannot be read. The dashboard's 30 second refresh alarm now exists only
  while a dashboard is open.
- **What changed in 2.7.0.** With the opt-in routing on, tailnet,
  private-network and intranet destinations connect directly. Firefox now
  declares `dns`, which is required because Firefox does not allow it as
  optional. `dns` is used only while routing is on, and only to look up
  `*.ts.net` names, to tell a tailnet node from a public Funnel host. The
  shared background code now generates a PAC script for Chromium. The Firefox
  build carries that generator (egressPacScript) but never runs it; on Firefox
  the same decision runs in `proxy.onRequest`. No endpoint or data-collection
  category changed.
- **What changed in 2.6.1, and why a new data category appears.** The code
  change is small: the proxy hooks that route this browser through Whisper
  egress are now registered in the background script's first turn instead of
  after a storage read, because registering them late meant Chromium asked the
  user for a proxy password on every restart and Firefox routed direct until
  the handler existed. No permission, endpoint or capability changed, and the
  permission lists are byte-identical to 2.6.0. The manifest does declare one
  additional data collection category, `websiteContent`, and that is a
  disclosure correction rather than a behaviour change: the on-demand page scan
  has read page text since 2.6.0 and the Chrome listing has declared the
  equivalent category since then, while this manifest declared only
  `websiteActivity`. Two stores were being told different things about one
  feature, so this release makes them agree. Nothing new is collected in 2.6.1;
  what was already collected is now declared here too.
- Build from source: `npm ci && npm run build`; the Firefox package is
  `dist/firefox`. Node 22, esbuild; the build is deterministic and
  self-checking.
- The network endpoints are: `graph.whisper.online` (both graph arms on one
  host: the safety check + destination enrichment, hostname only, the only
  thing a browsing hostname ever reaches; and the signed-in control plane,
  the user's own fleet roster, enrollment and egress, always keyed and never
  carrying a browsing hostname), `console.whisper.security` (RFC 8628
  device-flow sign-in only, two unauthenticated endpoints, no browsing data;
  it is a sign-in origin; its only other use is the post-quantum "Full report"
  link, which opens its home page when clicked, with no hostname or browsing
  data in the address), `get.whisper.online` (signed
  brand-corpus updates, no browsing data), `rdap.whisper.online` (public
  identity verification of the user's own endpoints, IP literals only, no
  browsing hostname), and `nic.whisper.online` (the public network statistics
  document: a plain GET of one public JSON file, no query string, no header,
  no body, no cookie, so nothing about the user can ride on it; it is how the
  live size of the graph and the resolvers' latency reach the UI instead of
  being written into the build as a constant that would be stale on release
  day. `e2e/graph-endpoints.spec.ts` asserts that shape from the outside). The add-on also OPENS `edr.whisper.security` in a tab
  when the user asks for the console; it is never fetched from, which is why
  it is not in the host permissions. The e2e suite (`e2e/mocked.spec.ts`)
  proves the hostname-only invariant with a full network capture, and
  `e2e/console-links.spec.ts` proves where each console link actually lands.
- No remote code, no analytics, no external scripts. All assets are bundled.
- There is NO declared content script. `content.js` is injected programmatically
  with `scripting.executeScript`, and only where the browser's own permission
  model already allows it: on every eligible page under the optional
  `<all_urls>` Active Shield grant, and otherwise on the one tab the user
  invoked the add-on on (activeTab, via opening the popup). It carries the
  capture-phase click and form-submit hold that checks a destination HOSTNAME
  before the action lands, the local cookie-consent decline (which clicks a
  consent banner's own reject control, at most once per document, and which
  runs in a page's sub-frames as well as its top document, because that is
  where most large publishers render the wall, under the same rules
  everywhere, so a page carrying both a top-level banner and a framed consent
  wall may see one click in each), and, under Active Shield, the amber banner
  and the password-field caution. Everything it draws lives in a closed
  shadow root. The only things it ever hands the background are a bare
  hostname and a win category. The on-demand page scan (2.6.0) reads the visible
  text of the current page when the reader clicks Scan, and transmits only the
  hostnames among the indicators it finds. Nothing else reads or transmits page
  text, paths,
  queries, or form values.
- `proxy` is an OPTIONAL permission, requested only on a user click when the
  user turns on "Protect this browser" (routes this browser through Whisper
  egress so it becomes a first-class endpoint on the user's account). It is off
  by default; keyless users never grant it. Firefox uses `proxy.onRequest` with
  a `proxyAuthorizationHeader`.
- `dns` is a declared permission (Firefox does not allow it as optional). It is
  used only while routing is on, to look up `*.ts.net` names and nothing else.
  The lookup tells a tailnet node from a public Tailscale Funnel host: a
  `*.ts.net` name connects directly only when it resolves to a Tailscale
  address, otherwise it stays on the route. While routing is on,
  private-network, intranet and tailnet destinations connect directly.
- `<all_urls>` is optional and runtime-requested (Active Shield on-page
  warnings, the pre-click link sweep with this-site access requested per site,
  and the egress route); the default install has no broad host access.
- The brand corpus is bundled and works offline from first install. The
  daily update channel to `get.whisper.online` activates only once the
  corpus signing key is published; until then no request is made to that
  host, and an unsigned corpus payload is always rejected. So the declared
  `get.whisper.online` host permission may show no traffic during review;
  that is expected.

## Source code

When the add-ons store asks "Do you need to submit source code?", answer Yes:
`scripts/build.mjs` bundles the TypeScript with esbuild, so the package is not
the source. Make the source zip from the release tag and upload it:

```
git archive --format=zip --prefix=whisper-guard-<v>/ \
  -o dist/whisper-guard-source-<v>.zip v<v>
```

Check it before uploading: unzip it into an empty directory, run `npm ci` and
`node scripts/build.mjs firefox` there, and compare `dist/firefox` with the
unpacked upload package (`diff -r`); the files must be identical. Node 22.

## Screenshots

The same five as the Chrome listing, in the same order (regenerate with
`npm run store-shots`):

1. `01-phishing-stopped.png` (a phishing site stopped before it loads) <- `store-01-phishing-stopped.png`
2. `02-lookalike-caught.png` (the look-alike bar naming the real address) <- `store-02-lookalike-caught.png`
3. `03-dangerous-click-held.png` (a click held before it opens) <- `store-03-dangerous-click-held.png`
4. `04-verdict-and-evidence.png` (the popup's verdict and the facts behind it) <- `store-04-verdict-and-evidence.png`
5. `05-private-by-design.png` (what leaves the browser, in Settings) <- `store-05-private-by-design.png`
