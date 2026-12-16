# Microsoft Edge Add-ons submission

Edge takes the same package as the Chrome Web Store. Upload
`dist/whisper-guard-chromium-<version>.zip` (built by `npm run package`) in
[Partner Center](https://partner.microsoft.com/dashboard/microsoftedge/public/login?ref=dd). The
file name does not matter: Partner Center reads only the manifest and files
inside the zip. Certification can take up to seven business days.

Microsoft's walkthrough of every page:
https://learn.microsoft.com/en-us/microsoft-edge/extensions/publish/publish-extension

Most answers are the ones Google gets, so this file points at
[`cws-submission-fields.md`](cws-submission-fields.md) rather than copying
them. Two stores told two different things about one feature is how a
disclosure stops being trustworthy (see [`firefox-amo.md`](firefox-amo.md)).

## Before the first submission

- Load `dist/chromium` in Edge: edge://extensions, turn on Developer mode,
  then "Load unpacked". Check the panel's verdict, the look-alike bar and
  "Protect this browser".
- A Partner Center account enrolled in the Microsoft Edge program (free).
  Partner Center shows no way to add an extension until the account is
  enrolled. Start from the Edge sign-in link
  (https://partner.microsoft.com/dashboard/microsoftedge/public/login?ref=dd)
  or from Programs
  (https://partner.microsoft.com/dashboard/account/v3/settings/programs),
  "Get started" on the Microsoft Edge card. A generic Partner Center sign-up
  page that does not carry the program ends in "We don't recognize the
  program you are trying to enroll in". The account's primary owner must be a personal
  Microsoft account (Outlook.com, Live.com or Hotmail.com, or one made from
  a GitHub sign-in). A work or school account cannot enroll.
- Choose Company as the account type. The publisher name must be the
  registered business name, and Microsoft verifies it with the named company
  approver, which can take a few days to a few weeks. Country and account
  type cannot be changed after enrollment.
  Registration guide:
  https://learn.microsoft.com/en-us/microsoft-edge/extensions/publish/create-dev-account

## Availability

- **Visibility:** Public
- **Markets:** all markets

## Properties

- **Category:** the closest match to Privacy & Security, the Chrome category.
- **Website:** https://whisper.online/docs/whisper-guard
- **Support contact:** https://github.com/whisper-sec/whisper-guard/issues
- **Mature content:** not ticked

## Privacy

Paste each field from the PRIVACY TAB section of
[`cws-submission-fields.md`](cws-submission-fields.md).

- **Single purpose:** the "Single purpose description" block.
- **Permission justification:** Partner Center lists the permissions from the
  manifest. Each has a block of the same name. In the `proxy` block, write
  "Chromium" where it says "Chrome", to keep the word Chrome out of the Edge
  listing.
- **Remote code:** "No, I am not using remote code."
- **Data usage:** tick the boxes that match the two ticked for Google, web
  history and website content, for the reasons in the "Data usage" block.
  Nothing else.
- **Privacy policy URL:** https://whisper.online/privacy

## Store listing (English)

The extension name and short description come from the manifest and are
read-only here.

- **Description:** the "Description" block of
  [`cws-submission-fields.md`](cws-submission-fields.md), about 3,300
  characters (Edge takes 250 to 10,000). It does not mention Chrome.
- **Extension logo:** `store/store-icon-300.png` (300x300, the size Microsoft
  recommends; 128x128 is the minimum).
- **Small promotional tile:** `store/cws-screenshots/promo-small-440x280.png`
- **Large promotional tile:** `store/cws-screenshots/promo-marquee-1400x560.png`
- **Screenshots** (at most 6, 640x480 or 1280x800): the five 1280x800 images
  in `store/cws-screenshots/`, in the order listed in
  [`chrome-web-store.md`](chrome-web-store.md#screenshots-1280x800-or-640x400).
- **Search terms** (at most 7, 30 characters each, 21 words in all):
  phishing protection, lookalike domains, website safety, typosquatting,
  cookie consent decline, threat intelligence, DNS security

Keep the word Chrome out of the listing text and the screenshots. Microsoft's
own pages do not require this, but a third-party publishing guide reports it
as a common cause of failed certification.

## Notes for certification (paste into "Notes for certification")

On every update after the first, add a first point saying what changed since
the previous Edge version, as `firefox-amo.md` does for Firefox.

```text
Whisper Guard warns before phishing and look-alike sites and shows a live safety verdict for each site in its toolbar panel.

How to test: no account is needed. Install, open any site and click the toolbar icon to see its verdict. The look-alike check runs on the device. "Protect this browser" (routing this browser through Whisper) needs a Whisper account and is off by default.

Permissions:
- proxy: declared required because Chromium does not allow it as optional, but only activated when the user turns on "Protect this browser". Off by default.
- webRequest, webRequestAuthProvider, privacy: optional, requested at runtime on that same click.
- <all_urls>: optional, requested only when the user turns on Active Shield, the pre-click link sweep, or browser routing. The default install has no broad host access.
- Only the bare hostname of the visited site is sent to graph.whisper.online for the live check, never the page, path or history. One switch in settings turns it off.
- No remote code, no analytics, no external scripts. All assets are bundled.

Source: https://github.com/whisper-sec/whisper-guard (MIT). Build: npm ci && npm run build; the package is dist/chromium.
```

## After certification

- Add the Edge Add-ons listing link to the README's Install section.
- Every release from then on goes to three stores: the same Chromium zip to
  Chrome and Edge, and the Firefox zip to Firefox.

## The 300x300 logo

`store/store-icon-300.png` is the toolbar's `base` tile (the brand mark from
`assets/logo.png` on the dark plate), built with the recipe in
`scripts/gen-icons.mjs` at its 512 working size and downsampled to 300. One
step differs: a transparent margin goes around the mark before it is
thickened. `gen-icons.mjs` trims the mark tight and then thickens it, so the
outer edge of each ring is cut flat by the edge of its own image. That is
hard to see at 128 pixels and plain at 300. The rim is drawn at full
strength, as on the shipped toolbar tiles and `store-icon-128.png`: the
plate's 0.45 rim opacity was ignored by the renderer that drew those, and a
current ImageMagick applies it and dims the rim.
