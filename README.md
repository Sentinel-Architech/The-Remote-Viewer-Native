# ⬇️ DOWNLOAD THE APP — FREE

# [📥 TAP HERE TO DOWNLOAD THE REMOTE VIEWER](https://github.com/Sentinel-Architech/The-Remote-Viewer-Native/releases/latest/download/TRV-latest.apk)

**The Remote Viewer Network** — a private, local-first app that lives on your phone. Your data stays on your device. No cloud, no tracking.

- **Free.** No charge, ever, to download and install.
- **No account.** No sign-up, no email, no Google account.
- **No app store.** The file comes straight from this page to your phone.
- **Works on Android** phones and tablets (Android 5.0 and up).

### How to install (about a minute)

1. Tap the big download link above. A file (about 34 MB, roughly the size of a short video) will download.
2. Tap the downloaded file.
3. Your phone may show a warning — that is normal for any app that does not come from a store. Tap **Install anyway**, or go to **Settings** and turn on **Allow from this source**, then tap the file again.
4. Tap **Open**. You are in.

---

# The Remote Viewer Network

A sovereign, local-first, zero-trust network — social, communications,
education, and safety in one native app, built for We The People.
Everything runs on your device. No cloud, no tracking, no backdoors.

## Download & install

This repo is public — anyone can open the
[Releases page](https://github.com/Sentinel-Architech/The-Remote-Viewer-Native/releases):

1. Open the latest release (v0.9.7, published Nov 17, 2026) and download
   the APK: TRV-debug-v0.9.7.apk.
2. Tap the downloaded file and install. If the app is already installed, it
   updates in place. If your phone asks, allow installs from your browser or
   Files app.
3. Open "The Remote Viewer Network".

No Play Store, no Google account, no terminal. Works on Android 5.0 and up —
phones and tablets. Verified running in the field
on the shield on launch night, Oct 20, 2026.

> **Field note:** TRV is required, by rule, to sustain connection resets.
> The people TRV is built for are the ones whose connections drop.

## About this repository

This is the download home of The Remote Viewer Network. It is public —
the releases and this page are open to everyone. The source code lives
in a separate repo, which stays private.

Only what is already commonly known lives in public. The source repo
stays private; this repo — made public on Nov 18, 2026 — carries the
releases and this page. Download, install, and explore The Remote Viewer
Network on your own device.

## Principles

- **Native stack only.** No web wrappers, no corporate SDKs.
- **Zero bloat, zero corporate, zero backdoors.** minimal dependencies.
- **Public releases, not open source.** The LICENSE and
  NO-TRAINING-LICENSE.md in this repository govern use.
- **Everything on-device.** Your data stays on your device.
- **Encrypted per individual Remote Viewer** — design goal; profile
  encryption is not implemented yet.
- **The user retains full ownership.** Your device, your data, your Sentinel.
- **Children protected by design.** Suspected child exploitation is
  reported anonymously to NCMEC and law enforcement by design.

## Status

Public. Current release: **v0.9.7**. Releases so far: v0.8.0 (v9),
v0.9.1 (v11), v0.9.2 (v12), v0.9.6 (v16), v0.9.7.
The app was first verified on real devices on launch night, Oct 20, 2026.

Not yet real: on-device AI model, profile encryption, QR, optical air-gap,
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
  Src["The-Remote-Viewer-Native-Source (Rust code, private)"] -->|release workflow| Rel["The-Remote-Viewer-Native (APK releases, public)"]
  Lib["The-Remote-Viewer-Library (documents, private)"] --> App["TRV app on the phone (local-first)"]
  Rel --> App
  Page["trv-page (public web page)"] --> Rel
  App -. planned .-> Sol["Solana (identity registry; devnet only today)"]
  Rel -. planned .-> IPFS["IPFS (pinned copies of releases and this page)"]
```
Solid lines exist today. Dotted lines are plans, not live yet. Details: `docs/DECENTRALIZATION.md` in The-Remote-Viewer-Native-Source.

## Proven record

- **Shield** — native screenshot, keyboard, Ask, Gateways, automatic sync.
- **Forge** — desktop opens; Black Box packages built and flashed.
- **Black Box** — wake, shhh, date, time, and temperature synced; battery
  drain still failing and named plainly.
