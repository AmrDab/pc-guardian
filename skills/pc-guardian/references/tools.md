# Free / open-source tools

Everything below is free, and most of it is open source.

- **Built-in:** PowerShell and Microsoft Defender need no install.
- **Optional:** install only after the user agrees.
- **Installs and downloads:** always from the official source.

## Scripted in `deep-scan.ps1`

| Tool | winget id | License | What it adds |
|---|---|---|---|
| YARA 4.x | `VirusTotal.YARA` | BSD-3 | Pattern rules for malware families, hack tools, webshells |
| YARA-Forge core rules | download from github.com/YARAHQ/yara-forge | per-rule upstream licenses (e.g. DRL 1.1 for signature-base) | Curated rules with few false positives, rebuilt weekly from 45+ vetted repos |
| ClamAV | `Cisco.ClamAV` | GPL-2.0 | Second-opinion signature antivirus |
| Autoruns (autorunsc) | `Microsoft.Sysinternals.Autoruns` | Sysinternals EULA (free) | Every autostart location, including drivers, codecs, Winsock, print monitors, Explorer add-ons |
| Sigcheck | `Microsoft.Sysinternals.Sigcheck` | Sysinternals EULA (free) | Signature report for every executable in a folder |
| winget | built-in | MIT | `outdated`: apps with pending updates |

**Notes:**
- YARA-Forge rules are cached in `%LOCALAPPDATA%\pc-guardian\yara` and refreshed every 14 days. Don't bundle them: each rule carries its own license metadata.
- **YARA skips compressed archives (zip/7z/rar/cab/jar...), files over 256 MB and cloud-only placeholders when scanning a folder.**
  - YARA does not unpack archives, so byte-pattern rules hit random compressed data. In testing, a 16 GB vendor installer `.zip` matched two "APT" rules, a false alarm.
  - Use `-Tool clamav` for archives, since it unpacks them.
  - A YARA hit on a single huge or compressed file is weak evidence on its own.
- `-Rules <file.yar>` scans with your own rules instead of YARA-Forge.
- **`-Tool yara-procs`** scans the **memory** of running programs that have no valid signature. This catches fileless or self-unpacking malware.
  - It scans at most 15 processes, 20 s each (one process with a lot of memory takes about 30–40 s to scan fully). Pass `-ProcessId` for one specific process.
  - Protected and other users' processes need admin.

## macOS and Linux (`deep-scan.sh`)

| Tool | macOS | Linux | Notes |
|---|---|---|---|
| YARA + YARA-Forge core | `brew install yara` | apt/dnf/pacman/zypper `yara` | Same skip rules as Windows (archives, .dmg/.pkg/.deb/.rpm/AppImage, files over 256 MB) |
| ClamAV | `brew install clamav` | `clamav` package | Private `freshclam.conf` and signature folder under the state folder |
| rkhunter / chkrootkit | — | package manager | Rootkit checks; need root |
| Lynis | — | package manager | Security audit; needs root for a full run |
| outdated | `softwareupdate -l`, `brew outdated` | apt / dnf / pacman / zypper, plus flatpak / snap | Lists only; updating is the user's call |

Installs that need `sudo` return the exact command for the user to run in their own terminal. The agent never types passwords.
- **Autoruns** lists entries that point to missing files under `missing_target`. Windows placeholders (Known DLLs, old drivers) are hidden. Store apps are not flagged as "Not verified".
- ClamAV signatures (~300 MB) go in `%LOCALAPPDATA%\pc-guardian\clamav\db`, with our own `freshclam.conf`, so no admin is needed after install. The ClamAV MSI install itself shows a UAC prompt.
- **VirusTotal with Sysinternals:** `-VirusTotal` adds `-v -vt`, which does hash lookups only. Never pass `-vs` or `-vr`: `-vs` uploads unknown files.

## Defender (built-in), via `remediate.ps1`

- `Start-MpScan -ScanType QuickScan|FullScan|CustomScan -ScanPath`
- `Update-MpSignature`
- `Get-MpThreatDetection` / `Get-MpThreat` (history)
- `Get-MpComputerStatus` (health)
- `Get-MpPreference` (exclusions; needs admin to read)

If a third-party antivirus is active, Defender is in passive mode and these cmdlets may fail. That is expected.

Microsoft Defender Offline scan: Windows Security > Virus & threat protection > Scan options. It reboots and scans before Windows starts, which helps against rootkits. Suggest it; the user starts it.

## Reputation services (`reputation.ps1`, hashes only)

| Service | Key | Limits | Endpoint |
|---|---|---|---|
| CIRCL hashlookup | none | fair use | `GET https://hashlookup.circl.lu/lookup/sha256/<hash>` (404 = not in known-good sets) |
| MalwareBazaar (abuse.ch) | free Auth-Key, required since 2025-06-30, from https://auth.abuse.ch/ | fair use | `POST https://mb-api.abuse.ch/api/v1/` with `query=get_info&hash=<h>` and header `Auth-Key` |
| VirusTotal v3 | free API key | 4 lookups/min, 500/day, non-commercial | `GET https://www.virustotal.com/api/v3/files/<hash>` with header `x-apikey` |

The user sets the keys as environment variables `ABUSECH_AUTH_KEY` and `VT_API_KEY`, e.g. with `setx` in their own terminal. The agent never handles key values.

## Manual-only tools (not on winget; suggest them to advanced users)

| Tool | Source | License | Use |
|---|---|---|---|
| Loki-RS | github.com/Neo23x0/Loki-RS/releases (`loki-windows-x86_64-*.zip` + `.sha256`) | GPL-3.0 | IOC + YARA scanner for files **and process memory**. `loki-util update` pulls YARA-Forge rules. The old Python Loki is unmaintained. |
| Hayabusa | github.com/Yamato-Security/hayabusa/releases | AGPL-3.0 | Sigma-rule hunting in Windows event logs (admin) |
| Chainsaw | github.com/WithSecureLabs/chainsaw/releases | GPL-3.0 | Fast event-log search and Sigma detection |
| osquery | winget `osquery.osquery` | Apache-2.0 / GPL-2.0 | SQL queries over the OS state |

Before running a GitHub download:
1. Check its SHA-256 against the published `.sha256` file or release notes. Use `Get-FileHash`.
2. Extract it into its own new folder.
3. Run it from there, with paths passed as arguments.

## Not used, and why

- **THOR Lite:** free but closed source, needs a license request, and the EULA restricts use.
- **Paid or freemium "cleaners":** often PUPs themselves. Don't recommend them.
