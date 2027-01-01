<p align="center"><img src="The-Sentinel-Standard-Desktop.jpg" alt="The Remote Viewer Network — the Sentinel Standard" width="100%"></p>

<p align="center"><strong>TRVN — your identity, yours to burn.</strong></p>

# ⬇️ DOWNLOAD THE APP — FREE

**The Remote Viewer Network** — a private, local-first app that lives on your phone. Your data stays on your device. No cloud, no tracking.

- **Free.** No charge, ever, to download and install.
- **An account, made on your own device.** The first run walks you through it: title, tutorial, the Terms, then you register with a TRVN email and climb the verification ladder. No Google account, no outside sign-up.
- **No app store, and no download from this page.** New installs ride the QR card or a shared install link to TRVN's own update feed, which serves the install file, TRVN.apk. Once TRVN stands on your device, the app updates itself from that same feed, in place, straight to the newest build.
- **Works on Android** phones and tablets (Android 5.0 and up).

### How to install (about a minute)

1. Scan the QR card, or open a shared install link. A file (about 55 MB, roughly the size of a short video) will download from the update feed.
2. Tap the downloaded file.
3. Your phone may show a warning — that is normal for any app that does not come from a store. Tap **Install anyway**, or go to **Settings** and turn on **Allow from this source**, then tap the file again.
4. Tap **Open**. The first run takes you through the title, the tutorial, and the Terms, then registration with a TRVN email. You are in.

---

# The Remote Viewer Network

A sovereign, local-first, zero-trust network — social, communications,
education, and safety in one native app, built for We The People.
Everything runs on your device. No cloud, no tracking, no backdoors.

## Download & install

Builds do not stand on GitHub — no binaries are posted to this
repository. Each build is fed to TRVN's own update feed as it is
made, and the app itself is the update road: an installed copy
checks the feed and jumps straight to the newest build standing,
with no stepping through versions.

1. New installs ride the QR card or a shared install link, which
   serves the install file (TRVN.apk, about 55 MB) from the feed.
2. Tap the downloaded file and install. If the app is already installed, it
   updates in place. If your phone asks, allow installs from your browser or
   Files app.
3. Open "The Remote Viewer Network". The first run is the title,
   the tutorial, the Terms, then registration with a TRVN email
   and the verification ladder.

No Play Store, no Google account, no terminal. Works on Android 5.0 and up —
phones and tablets. Verified running in the field
on the shield on launch night, Oct 20, 2026.

> **Field note:** TRV is required, by rule, to sustain connection resets.
> The people TRV is built for are the ones whose connections drop.

## About this repository

This is the public home of The Remote Viewer Network. It is public —
this page and the proof record are open to everyone. The builds
themselves do not stand here; they ride the update feed. The source
code lives in a separate repo, which stays private.

Only what is already commonly known lives in public. The source repo
stays private; this repo — made public on Nov 18, 2026 — carries
this page and the public record. Get the app by the QR card or a
shared link, install it, and explore The Remote Viewer
Network on your own device.

## Principles

- **Native stack only.** No web wrappers, no corporate SDKs.
- **Zero bloat, zero corporate, zero backdoors.** minimal dependencies.
- **Public record, not open source.** The LICENSE and
  NO-TRAINING-LICENSE.md in this repository govern use.
- **Everything on-device.** Your data stays on your device.
- **Encrypted per individual Remote Viewer** — design goal; profile
  encryption is not implemented yet.
- **The user retains full ownership.** Your device, your data, your Sentinel.
- **Children protected by design.** Suspected child exploitation is
  reported anonymously to NCMEC and law enforcement by design.

## Status

Public. Current build standing in the update feed: **0.9.120**
(fed Jan 1, 2027; its full build gate ran green — 5,139 checks
passed, none failed — and the feed was read back after feeding).
Fed is not proven — a build's standing is earned on devices,
never on the feed. This one has been judged on all three fronts.

Newest hardware-proven build: **0.9.120**, proven on the forge,
the Shield, and the 6a on Jan 1, 2027, each by the app's own
update road. **0.9.116** stands proven on the Shield and the
forge (Dec 30, 2026) and on the 6a (Dec 31, 2026). **0.9.115**
stands proven on the Shield and the forge (Dec 30, 2026), and
**0.9.114** on the 6a (Dec 30, 2026).
The app was first verified on real devices on launch night, Oct 20, 2026.

Real and proven: the My Card QR — proven Dec 28, 2026: the card
draws clean, its consent toggles gate exactly what rides on it,
and Share opens the share sheet with the card and the install
link. QR install-over is proven on the 6a, Dec 28, 2026: scan,
download, installed over the old build with no refusal. Not yet
proven: a cold QR scan — an install by scanning the card on a
phone that has never held TRVN. Every first install so far rode
the shared link; that one scan is still owed, and is named here
until it is done.

Not yet real: on-device AI model, profile encryption, optical air-gap,
native hardware bindings, and SQLite storage are still stubs. The Solana
identity registry was deployed to devnet on Nov 17, 2026, but its
devnet standing has **lapsed** — the program account was not found in
a Dec 24, 2026 check, and redeploy is owed (corrected Dec 27, 2026);
the token/governance track was deployed to devnet Nov 2026 (token, staking, referral,
transfer hook, anti-dump, and gateway programs deployed Nov 17–18, 2026).
Mainnet is not deployed.

## How it fits together

```mermaid
flowchart LR
  Src["The-Remote-Viewer-Native-Source (Rust code, private)"] -->|builds, fed as made| Feed["TRVN update feed (install file and updates)"]
  Lib["The-Remote-Viewer-Library (documents, private)"] --> App["TRV app on the phone (local-first)"]
  Feed --> App
  Page["trv-page (public web page)"] --> Feed
  App -. planned .-> Sol["Solana (identity registry; devnet only today)"]
  Feed -. planned .-> IPFS["IPFS (pinned copies of builds and this page)"]
```
Solid lines exist today. Dotted lines are plans, not live yet. Details: `docs/DECENTRALIZATION.md` in The-Remote-Viewer-Native-Source.

## Proven record

- **Shield** — native screenshot, keyboard, Ask, Gateways, automatic sync.
- **Forge** — desktop opens; Black Box packages built and flashed.
- **Black Box** — wake, shhh, date, time, and temperature synced; battery
  drain still failing and named plainly.
