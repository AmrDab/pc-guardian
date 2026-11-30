# Judging findings

Use this guide for each finding type to decide whether a hit is **likely bad**, **likely fine** or **unknown**. One weak signal on its own is usually fine. Several signals that point to the same file or process are what a real infection looks like.

## Strength of signals

**Strong. Treat as likely bad unless the user explains it:**
- A Windows system name (svchost, lsass, csrss…) running or stored outside `C:\Windows\System32` / `SysWOW64`.
- `svchost.exe` / `lsass.exe` with the wrong parent, or more than one `lsass.exe`.
- A one-letter-off name of a system file (`scvhost.exe`, `lsasss.exe`) that is unsigned.
- A file that claims a big brand (Chrome, Zoom, a crypto wallet) in its name or metadata but is **unsigned**.
- An autostart that uses an encoded PowerShell command, a download cradle, `mshta`, the `regsvr32 /i:` trick or `certutil -urlcache`.
- A Winlogon Shell or Userinit value that was changed, AppInit_DLLs, or a WMI CommandLine/ActiveScript consumer.
- Double extensions (`invoice.pdf.exe`) or a hidden right-to-left character in a file name.
- Defender exclusions covering a whole drive, a user folder or `.exe`, when the user did not add them.
- A hosts-file entry that redirects a security, update, bank or big-brand domain to an IP.
- A `mshta` / `rundll32` / `regsvr32` / `certutil` process with an internet connection.
- A browser extension that is not from the store and can read all sites, or extensions force-installed by policy on a home PC.
- A Defender detection marked *not cleaned*.

**Medium. Needs context:**
- An unsigned program in AppData, Temp or Downloads that runs or connects out.
  - Many indie and dev tools are unsigned.
  - Software installed by winget lives in `%LOCALAPPDATA%\Microsoft\WinGet\Packages\` and was hash-checked against the winget manifest, which lowers the risk.
- A file that claims a brand but is signed by someone else. This could be a plugin, or a repackaged app.
- A startup entry that runs `.vbs` / `.js` or hidden PowerShell. Some OEM and admin tools do this.
- A web proxy is configured. That is normal for work or school networks and VPN apps.
- Handled Defender detections. Look at `resources` to see where they came from. Repeats of the same threat mean the source is still there, such as a browser cache, a dev project or a USB stick.
  - Detections named `HackTool:` or `PowerShell/...` are often the user's own dev or security work.
  - Ask the user before assuming they are an attack.

**Low or info:**
- Startup entries pointing at missing files. These are usually leftovers from uninstalled programs.
- Hidden scheduled tasks. Chrome, Edge and other updaters often use them.
- Store extensions with broad permissions. Password managers, ad blockers and VPNs need them, but free VPN and "coupon" extensions are a common source of adware and data harvesting, so mention them.
- Remote Desktop is turned on.

## How to verify a single item

1. **Signature.** `evidence.file.signature` is `Valid` and `signer` matches the vendor: likely genuine. `NotSigned`, `HashMismatch` or `UnknownError` on something claiming a big brand: likely fake.
2. **Origin.** `downloaded_from` (Mark-of-the-Web) shows the download URL. Compare it with the vendor's real domain. Lookalike domains (`zoom-app.download`, `teams-microsoft.net`) and file-sharing or Discord CDN links for "official" installers are red flags.
3. **Location.** Real apps install to Program Files, `%LOCALAPPDATA%\Programs` or WindowsApps. Malware prefers the root of `%APPDATA%`, Temp, `C:\Users\Public`, `C:\ProgramData` or random-named folders.
4. **Persistence and network.** Is the same path in `inventory.autostarts` or `inventory.external_connections`? Running + auto-starting + phoning home + unsigned is the classic malware profile.
5. **Reputation.** Run `reputation.ps1 -Path <file> -Confirmed`.
   - A MalwareBazaar hit or VirusTotal `malicious >= 5` is strong evidence.
   - `malicious` of 1–2 is often a false positive.
   - "Unknown everywhere" is not proof of anything, though new malware is often unknown.
6. **Deeper.** Run `deep-scan.ps1 -Tool yara -Path <folder>` or `-Tool clamav`. YARA rule names hint at the family, e.g. `*_Stealer_*` or `*_RAT_*`.

## Fake-app checklist (the "is this app legit?" question)

- Run `scan.ps1 -Path '<installer or install folder>'`. Then check the signer, `downloaded_from` and `inventory.recently_installed_programs` (its publisher).
- Fake wallets, AI tools ("ChatGPT desktop", "Claude for PC"), cracked games, "free" Adobe/Office copies, browser updates and video downloaders are the most common lures. Fake browser updates are any "update" file that did not come from the browser itself.
- Ads in search results lead to fake download sites very often. Ask where the user got the app.
- A genuine app is signed by its publisher. For example, Discord is signed `Discord Inc.`, Zoom is signed `Zoom Communications/Video Communications`, and Ledger Live is signed `Ledger SAS`.

## Common false positives

- Store / MSIX apps: these are skipped. Their files are covered by the package signature.
- Dev tools, CLIs (cloud CLIs, `node` builds, Go/Rust binaries), game mods and emulators are often unsigned.
- Electron apps' updaters (`Squirrel`, `Update.exe`) live in `%LOCALAPPDATA%\<App>` and are signed by the app vendor.
- Security tools themselves (Process Explorer replacing Task Manager via IFEO, antivirus browser extensions).
- Corporate PCs: proxies, forced extensions, exclusions and extra admins can be policy. Ask whether the PC is managed by work or school.

## Manual procedures

**WMI subscriptions** (admin PowerShell; show the user each item before removing it):

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding
```

To remove one, delete its binding first, then its consumer, then its filter:

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding | Where-Object { $_.Consumer -match '<name>' } | Remove-CimInstance
```

Then remove the consumer and the filter with `Remove-CimInstance`.

**hosts file:** open Notepad as administrator, open `C:\Windows\System32\drivers\etc\hosts`, and delete the unknown lines. Save a copy first.

**Browser cleanup after adware:** remove the extension, then reset the browser's settings, which restores the search engine and the startup pages. If extensions are force-installed, remove the policy value with `remediate.ps1 -Action DisableRegValue`; HKLM needs admin.
