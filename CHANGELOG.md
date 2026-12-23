# Changelog

What changed for people who use Whisper Guard, newest release first.

## Unreleased

### Fixed

- The look-alike bar now warns on a site that puts one of a brand's other own sites in front of its name, such as amazon.co.uk.example-login.com, and names the site it copies. Before, only the brand's main site was caught this way, such as paypal.com.example-login.com.

## 2.9.3

No new permissions, no new endpoints, and no new data collected.

### Fixed

- The look-alike bar no longer warns on Dun & Bradstreet's sites for Singapore, Malaysia, Taiwan, Indonesia, Egypt, Ukraine and the Maghreb, or on dnb.ai. Before, dnb.com.sg was said to look like dnb.com, and the others like dnb.no, the site of DNB Bank in Norway.
- The look-alike bar no longer warns on a brand's own country site typed without www, such as google.com.au. Before, it was read as the brand's name used to disguise another site.
- The look-alike bar no longer warns on Mercedes-Benz's country sites, such as mercedes-benz.de. Before, they were said to look like mercedes-benz.com.

## 2.9.2

No new permissions, no new endpoints, and no new data collected.

### Fixed

- The look-alike bar no longer warns on dnb.com, the Dun & Bradstreet site. Before, it was said to look like dnb.no, the site of DNB Bank in Norway.

### Improved

- The rings of the toolbar icon have round outer edges. Before, they were cut flat.

## 2.9.1

No new permissions, no new endpoints, and no new data collected.

### Fixed

- The look-alike bar no longer warns on a site name that carries a number, such as a year. Before, a name like igf2026.ke was said to look like o2.co.uk.

## 2.9.0

Firefox gains two optional permissions, `webRequest` and `webRequestBlocking`, requested only together with Active Shield. Updating asks for nothing.

### New

- The panel has a Post-quantum row for each https site.
  - On Firefox with Active Shield it reads the real connection in the browser: the key-exchange group (for example X25519MLKEM768), the TLS version, and the certificate's key type, key size and signature algorithm. Nothing read is sent.
  - On Chrome, Edge, and Firefox without Active Shield it shows Whisper's check of the site, labelled with when it was read. A part with no data reads "not in our data". The check is read only when you open the panel and is kept for a day.
  - One switch in settings hides the row. A private window keeps nothing.

### Improved

- The Firefox lint check now fails on warnings as well as errors.

## 2.8.0

No new permissions, no new endpoints, and no new data collected.

### New

- The panel is one scrolling page that opens on the verdict for the site, with seven facts and the path the answer took, then the link check and page scan, then what this browser has done in the last 24 hours.
- An Auto, Light or Dark switch in the panel header.
- First run is a three-step setup in place of the welcome page.
- Settings are grouped into five sections with a side menu.
- After Guard holds a click, the panel asks once whether you want to sign in. It shows the sign-in code, a countdown and the next step.
- Firefox puts Guard's button on the toolbar when you install it.

### Improved

- New look: Whisper colours and fonts across the panel, the toolbar icon, the click-hold card, the password-field caution, the look-alike bar and the full-page stop.
- The toolbar icon is a coloured tile that shows the verdict.
- The panel never opens blank. It shows a loader until the whole verdict is in, then the answer.

### Fixed

- The address reservation in protection finishes and shows each step.

## 2.7.2

No new permissions, no new endpoints, and no new data collected.

### Improved

- Page scan: flagged rows come first, then the rows that were checked, then the rows that were never assessed. Hovering a row shows its full value.
- First run and Settings say where cookie auto-decline can run: only on a tab where you open Guard, or on every page once Active Shield is on.
- The Fleet view shows when your fleet cannot be read. Before, it kept the last data on screen.
- The page scan sends less: only the hostnames it finds. IP addresses, file hashes and CVE ids found on the page are no longer sent, and the store listings say so.

### Fixed

- Page scan: IP addresses, file hashes and CVE ids read "Not assessed". Before, each showed a green chip although nothing had assessed it.
- First run and Settings: a protection that needs Active Shield says "needs Active Shield" and is shown as off until Active Shield is on. Before, it was shown as on from the first install.
- First run and Settings always show the protections as off after you remove the all-sites permission while either page is open.
- Signing in, pasting a key or signing out updates the tabs that are already open. Before, a tab could keep the earlier answer in its toolbar mark and panel until its next page load.
- Private windows: a check there adds nothing to the destination log behind "This browser", to the answer cache or to the session risk list.
- A link opened with a middle, Ctrl, Cmd or Shift click that Guard holds for a check reopens where the browser would have put it: in the same kind of window, and for a tab, in the window you clicked in.
- Cookie auto-decline runs only on the page it was started for. When the tab moves on, the next page gets it only when it is started there too.
- The warning banner and the password-field caution appear once, at the top of the page. A frame inside the page no longer draws its own.
- The warning page states a block, shows its evidence and offers Continue only when Guard is blocking that site. Otherwise it says no block is in effect. It works only as a tab's own page, not inside a frame.

## 2.7.1

No new permissions, no new endpoints, and no new data collected.

### Improved

- "Open in console" in the panel and "Open the console" in Settings go straight to the Whisper console at its new address, without a redirect.
- The panel says when a check is still running or could not be done.

### Fixed

- The toolbar mark stays on every page. Before, a flagged site could lose its warning mark after one click on an internal link, while the panel still showed the right verdict.
- A slow answer for a site you have already left no longer lands on the page you moved to. It cannot change that page's mark, panel, warning or block.
- Each tab keeps its verdict when the browser puts the extension's background to sleep, so the panel no longer says "Nothing to check on this page" about a site that was checked.
- The dashboard's live refresh, every 30 seconds, stops when the last dashboard closes. Before, it kept running once a dashboard had been opened.
