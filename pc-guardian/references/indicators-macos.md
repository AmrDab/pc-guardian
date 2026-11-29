# Judging findings on a Mac

Use this guide for each finding type from `scan.sh` to decide whether a hit is **likely bad**, **likely fine** or **unknown**. One weak signal on its own is usually fine. Several signals that point to the same file or process are what a real infection looks like. Most Macs come out of the scan with zero high findings.

## Strength of signals

**Strong. Treat as likely bad unless the user explains it:**
- An app, installer or program that claims a big brand (Zoom, Chrome, Telegram, a crypto wallet, ChatGPT, Claude) but is **unsigned or ad-hoc signed**. Genuine vendors always sign and notarize their Mac apps.
- An app called "MetaMask". MetaMask has no Mac app; it is a browser extension only.
- Apple has **revoked** the app's or installer's developer certificate (`gatekeeper: revoked`). Apple does this to certificates used for malware.
- A launch agent/daemon, cron job or shell startup line that downloads and runs code (`curl … | sh`), decodes base64 and runs it, or opens a reverse shell (`/dev/tcp`, `nc -e`).
- A launch item whose label starts with `com.apple.` outside `/System/Library`, running a program that is not Apple-signed.
- An autostart that runs an **unsigned** program or a script from `/tmp`, `/Users/Shared`, a hidden folder (`~/.something`, not a known developer tool folder) or an odd folder directly in `~/Library` (`~/Library/abc123/`).
- Double extensions (`invoice.pdf.command`, `Statement.pdf.app`) or a hidden right-to-left character in a file name.
- A process with a macOS system name (`WindowServer`, `trustd`, `launchd`…) running from outside `/System` or `/usr`, or an unsigned one-letter-off copy (`WindowServe`, `syspolicyd2`).
- A crypto-miner (`xmrig`, `stratum+tcp://` in the command line) that the user did not install.
- A shell or `osascript` process holding an internet connection (reverse shell).
- On a Mac **not** managed by an organisation: configuration profiles that set proxies, trusted root certificates or browser settings, or browser extensions forced by policy.
- A hosts-file entry that sends a security, update, bank, crypto or big-brand domain to an IP.
- A browser extension that is not from the store and can read all sites; a Firefox extension that is not signed by Mozilla.

**Medium. Needs context:**
- An app that claims a brand but is signed by a **different** Apple Team ID. It may be an add-on, an App Store edition or an older build signed under a previous company name (Telegram Desktop vs. Telegram for macOS, Trezor after its rename). Look at `evidence.signer`: "Developer ID Application: Telegram FZ-LLC" is fine; an unrelated company or a person's name is not.
- Unsigned programs running or connecting out from `~/Library/Application Support`, Downloads, Desktop, temp or hidden folders. Small developer tools look the same.
- Double-clickable scripts (`.command`, `.tool`, `.scpt`) and unsigned `.pkg` installers in Downloads/Desktop.
- A launch item with a hidden file name, a proxy or PAC file, a changed search engine, an extension that overrides search/homepage.
- SIP or Gatekeeper turned off. Malware cannot turn SIP off by itself, but fake installers do tell people to disable Gatekeeper.
- Automatic security updates (XProtect / security responses) turned off, or XProtect definitions older than 90 days.
- Configuration profiles on an unmanaged Mac without risky payloads (often a VPN, a DNS filter such as NextDNS, or school Wi-Fi).

**Low or info:**
- Launch items pointing at missing files. They are usually leftovers from uninstalled apps.
- Unsigned apps in /Applications that are not recent. Many open-source apps are like this.
- Third-party kernel extensions, extra `/etc/periodic` scripts, custom hosts entries that only block (0.0.0.0 / 127.0.0.1).
- Firewall off (the macOS default), FileVault off, Remote Login or Screen Sharing on, Guest account, automatic login, unfamiliar manual DNS servers.
- Anything set by MDM on a work/school Mac (profiles, forced browser settings, login-window plugins such as Jamf Connect).

## How to verify a single item

1. **Signature.** `evidence.signature` / `file.signature`:
   - `apple`: an Apple system binary.
   - `signed` + `team_id`: a Developer ID or App Store signature. Compare the team ID with the vendor's real one (the scan does this for big brands).
   - `adhoc`: no developer identity. Normal for Homebrew builds and code you compiled; suspicious for anything downloaded as a finished app.
   - `unsigned`: no signature at all.
   To double-check by hand: `codesign -dv --verbose=2 <path>` and `spctl -a -t exec -vv <app>` ("source=Notarized Developer ID" is the normal result for a downloaded app).
2. **Origin.** `downloaded_from` comes from the quarantine flag and the LaunchServices download history. Compare it with the vendor's real domain. Look-alike domains (`zoom-app.download`, `telegram-desktop.org`), file-sharing links, Discord/Telegram CDNs, Dropbox or GitHub accounts that are not the vendor's are red flags. `quarantine_agent` shows which app downloaded it.
3. **Location.** Real apps live in `/Applications` or `~/Applications` and keep helpers inside the app bundle or in `~/Library/Application Support/<Vendor>`. Malware likes `/Users/Shared`, `/tmp`, `~/Library/<random>`, hidden folders and fake `com.apple.*` launch agents.
4. **Persistence and network.** Is the same path in `inventory.autostarts`, `inventory.background_items`, `inventory.external_connections` or `inventory.listening_ports`? Running + auto-starting + phoning home + unsigned is the classic malware profile.
5. **Reputation.** Check the SHA-256 (`evidence.sha256` or `main_executable_sha256`) with the reputation script when one is available for this platform, or by hand on VirusTotal (hash search only, never upload the user's files).
6. **Deeper.** `deep-scan.sh --tool yara --path <folder>` or `--tool clamav --path <folder>`. YARA rule names hint at the family (`MAL_AMOS_Stealer`, `*_RAT_*`).

## Fake-app checklist (the "is this app legit?" question)

- Run `scan.sh --path '<the .app, .dmg or .pkg>'`, then look at the signer/team ID, `gatekeeper` and `downloaded_from`.
- The most common Mac lures are:
  - fake crypto wallets (Ledger Live, Exodus, Trezor Suite)
  - "ChatGPT/Claude desktop" apps
  - cracked apps ("free" Adobe, Final Cut, games)
  - fake browser or Flash/video-player updates
  - fake meeting apps (Zoom, Teams) sent in a chat
  - disk images that tell you to right-click > Open, or to paste a command into Terminal
- The Atomic (AMOS) / Poseidon / Cuckoo stealer families arrive exactly like this. They ask for your login password in a fake dialog and steal browser passwords, cookies, Keychain and wallets.
- "Paste this in Terminal to verify you are human / fix your Mac" pages (ClickFix) are always scams. If the user did that, treat the Mac as compromised.
- Ads in search results often lead to fake download sites. Ask where the user got the app.

## Common false positives

- **Homebrew:** formulae in `/opt/homebrew` or `/usr/local/Cellar` are ad-hoc signed (Apple silicon requires at least that), so they are never flagged. Their `homebrew.mxcl.*` launch agents point there.
- **Developer tools:** binaries in `~/.cargo`, `~/.rustup`, `~/.nvm`, `~/.bun`, `~/.local`, `~/go/bin` or project folders are unsigned or ad-hoc. Go and Swift test builds run from `/var/folders/…/T/`. Hidden developer folders on the allow-list in `scan.sh` (`DEV_HIDDEN`) are not treated as "hidden".
- **Electron and helper apps:** Slack, Discord, VS Code and others run many "Helper" processes. They are signed by the vendor; the scan only checks processes outside `/Applications`.
- **Web-app shims:** Chrome/Edge/Brave "Install app" and Safari "Add to Dock" create small apps named after websites (Slack, Zoom). They are skipped by bundle ID.
- **App Store editions:** some apps use a different Team ID in the App Store than on the vendor site. A brand app signed by a different but plausible company name is medium, not high, for this reason.
- **MDM-managed Macs:** configuration profiles, forced browser settings, proxies, login-window plugins and system extensions from the organisation are normal. `inventory.security.mdm_managed` says whether the Mac is enrolled. Ask the user whether a work or school manages the Mac.
- **Security and VPN tools** install system extensions, network filters, DNS profiles and proxies (Little Snitch, LuLu, Cisco, NextDNS, Proxyman, Charles).

## Limits

- Without root (`sudo bash scan.sh`), these are not checked; see `skipped`:
  - login items and background items (Background Task Management)
  - computer-level configuration profiles
  - other users' processes and connections
- macOS privacy protection (TCC) can block Downloads/Desktop until the user allows the Terminal app access. Safari's data and Mail are not read at all. The scan never tries to get around these prompts.
- A surface scan cannot prove a Mac is clean.

## Manual procedures

**Remove a configuration profile:** System Settings > General > Device Management (Privacy & Security > Profiles on older macOS). Select it, click minus (-), enter the password. MDM-installed profiles cannot be removed this way: ask the organisation.

**hosts file:** the user runs `sudo nano /etc/hosts` in their own Terminal, deletes the unknown lines and saves. Back it up first with `sudo cp /etc/hosts /etc/hosts.bak`.

**Browser cleanup after adware:**
1. Remove any configuration profile that forces settings.
2. Remove the extension in the browser's Extensions page.
3. Reset the search engine and startup pages in Settings.
4. Run `scan.sh --checks browser,persistence` again: adware often has a launch agent that reinstalls the extension.

**After a stealer (AMOS-style):**
1. Disconnect the Mac from the network.
2. Disable the autostart, quarantine the app, stop the process (with consent).
3. From a different, clean device, change the passwords of the accounts that matter (email first) and revoke their sessions.
4. Move crypto to a new wallet created on a clean device.
5. Consider erasing the Mac (System Settings > General > Transfer or Reset > Erase All Content and Settings).

## Tools

- **YARA + YARA-Forge rules** (`deep-scan.sh --tool install --package yara`, then `--tool yara --path <dir>`). Pattern rules for Mac malware families. Archives, `.dmg` and `.pkg` are skipped because they are compressed; scan them with ClamAV.
- **ClamAV** (`--package clamav`, then `--tool clamav --path <dir>`). A second-opinion signature engine that unpacks archives and disk images. It has weaker Mac coverage than YARA-Forge.
- Both install through **Homebrew** only if it is already there. Otherwise the user installs Homebrew themselves from https://brew.sh.
- **Objective-See** (free, open source, objective-see.org; suggest them, the user installs them):
  - **KnockKnock** lists everything that auto-starts and checks it against VirusTotal.
  - **BlockBlock** alerts when something new installs persistence.
  - **LuLu** is an outbound firewall that shows which apps phone home.
  - **TaskExplorer** and **Netiquette** show processes and connections with signatures.
- **Malwarebytes for Mac** (free scanner, malwarebytes.com) is a good second opinion for adware and stealers. Its real-time protection is the paid part. Download it only from the official site: fake "Malwarebytes" apps exist, and the scan checks its Team ID.
- **Built in:** XProtect and XProtect Remediator run automatically. Keep "Install Security Responses and system files" on in Software Update.
