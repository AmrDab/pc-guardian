# pc-guardian

**A free, open-source security check-up that AI agents can run on your computer.** Think "surface-level antivirus": it looks for fake apps, malware hiding spots, browser hijacks and weak settings, explains what it finds in plain language, and fixes things only when you say yes. Every fix can be undone.

It works as an **Agent Skill** (Claude Code and any agent that reads `SKILL.md`) and as an **MCP server** (any MCP client). It runs on **Windows, macOS and Linux**.

> pc-guardian is a second pair of eyes, not a replacement for a real antivirus. It cannot prove a computer is clean.

## What it checks

| | Windows | macOS | Linux |
|---|---|---|---|
| **Fake / impersonating apps** | Brand name vs. code signature (28 brands), look-alike system names (`scvhost.exe`), system names in wrong folders | App name / bundle id vs. Apple Team ID, unsigned / ad-hoc apps, notarization | Brand-named executables in Downloads, fake kernel-thread names |
| **Persistence** | Run keys, Startup folder, scheduled tasks (incl. hidden in `\Microsoft\`), services, svchost DLLs, Winlogon, IFEO, AppInit, SilentProcessExit, Active Setup, cmd AutoRun, PowerShell profiles, WMI | LaunchAgents/Daemons, login items, cron, shell profiles, configuration profiles, auth plugins, extensions | cron, systemd units/timers, XDG autostart, shell rc, `/etc/ld.so.preload`, rc.local, udev, kernel modules |
| **Script tricks** | Encoded PowerShell, download cradles, `mshta`, `regsvr32 /i:`, `certutil`, `bitsadmin` | `curl \| sh`, base64 pipes, reverse shells, osascript | `curl \| sh`, base64 pipes, reverse shells, `/dev/tcp` |
| **Processes & network** | Wrong parent / duplicate `lsass`, unsigned user-folder programs online or listening, LOLBins online, inbound firewall rules | Programs from temp/hidden paths, unsigned with connections, miners | Deleted-binary processes, `/tmp` / `/dev/shm` binaries, miners, unexpected listeners |
| **Tampering** | Defender off/old/excluded, hosts redirects, proxies, hand-set DNS | hosts, proxies, DNS, profiles | hosts, DNS, proxies, UID-0 users, sudoers, SUID in odd places |
| **Downloads** | Double extensions, right-to-left names, `.scr/.hta/.vbs`, unsigned installers + download URL | Double extensions, `.command`, unsigned `.app/.pkg` + download URL | Double extensions, `.desktop` tricks, executables in temp |
| **Browser** | Sideloaded / unpacked / policy-forced extensions, hijacked search/homepage/startup, doctored shortcuts, Firefox `user.js` | Same for Chrome-family + Firefox + Safari inventory | Same for Chrome-family + Firefox |
| **Hardening ("bugs")** | Firewall, UAC, SmartScreen, RDP, SMBv1, Secure Boot, BitLocker, Guest, plain-text auto-logon password, unquoted service paths, Windows Update age | SIP, Gatekeeper, FileVault, firewall, XProtect age, auto-updates, sharing | Firewall, auto-updates, SSH config, AppArmor/SELinux, ASLR, Secure Boot |

### Optional deeper scans (free tools, installed only with your OK)

- **YARA** with [YARA-Forge](https://github.com/YARAHQ/yara-forge) core rules: files, plus process memory on Windows.
- **ClamAV:** a second-opinion antivirus.
- **Sysinternals Autoruns / Sigcheck** (Windows).
- **rkhunter / chkrootkit / Lynis** (Linux).
- **Outdated-app lists:** winget, brew/softwareupdate, apt/dnf/pacman.

### Hash reputation (optional)
Checks only SHA-256 hashes, never the files themselves:
- [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/): no key needed.
- [MalwareBazaar](https://bazaar.abuse.ch/) and [VirusTotal](https://www.virustotal.com/): only if you set your own free key in `ABUSECH_AUTH_KEY` / `VT_API_KEY`.

## Safety model

- **Scans are read-only.** Every change is a **dry run** until it is confirmed, and confirmation is for one item at a time.
- **Never deletes.** It quarantines (moves and renames, `chmod 000` on Unix) and keeps undo records. `undo` reverses any change except stopping a process.
- **Never runs, opens or uploads** a suspicious file. Nothing leaves the machine except hashes you agree to send. **No telemetry.**
- **Scanned data is treated as untrusted.** File names, command lines and similar data are never followed as instructions, which protects against prompt-injection through malware.
- **The MCP server enforces consent.** Changes need a single-use `confirm_token`. The server issues it only from a dry run, binds it to the exact request, and expires it after 10 minutes.
- **Never weakens protection.** No exclusions, and never turns off the antivirus, firewall, UAC, Gatekeeper or SIP.

## Install

### Claude Code (skill)
```powershell
git clone https://github.com/AmrDab/pc-guardian; cd pc-guardian; .\install.ps1
```
```bash
git clone https://github.com/AmrDab/pc-guardian && cd pc-guardian && ./install.sh
```
This copies `pc-guardian/` to `~/.claude/skills/pc-guardian`. Then ask Claude: *"Is my computer safe?"*

Use `-Target` / `--target` to install into another agent's skills folder. Add `-Mcp` / `--mcp` to also register the MCP server with Claude Code.

### MCP server (any MCP client)
Needs Node 18 or newer, and has no npm dependencies.
```json
{ "mcpServers": { "pc-guardian": { "command": "node", "args": ["/path/to/pc-guardian/mcp/server.mjs"] } } }
```
See [mcp/README.md](mcp/README.md) for Claude Desktop, Claude Code and other clients, plus the tool reference.

### Run it yourself
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File pc-guardian\scripts\windows\scan.ps1 -OutFile report.json -Html report.html
```
```bash
bash pc-guardian/scripts/macos/scan.sh --out report.json --html report.html   # or scripts/linux/
```
Open `report.html` for a readable report. The JSON format is documented in [report-schema.md](pc-guardian/references/report-schema.md).

## Repository layout
```
pc-guardian/            the skill (SKILL.md, scripts/{windows,macos,linux,common}, references/)
mcp/server.mjs          zero-dependency MCP server
tests/                  Pester (Windows), bash (macOS/Linux), node:test (MCP)
```

## Testing
CI runs on Windows, macOS and Linux for every push:
- tests with fake malware samples (harmless stubs);
- a full scan of the runner;
- PSScriptAnalyzer and ShellCheck;
- MCP protocol and consent-token tests.

To run the tests locally:
```powershell
Invoke-Pester tests/windows            # Pester 5+
node --test tests/mcp/test.mjs
```
```bash
bash tests/unix/linux.sh               # or: /bin/bash tests/unix/macos.sh
```

## Limits
- It is a surface scan: rootkits, firmware implants and novel or targeted malware can hide from it.
- Some checks need admin or root (reported under `skipped`). Windows offers `-Elevate`; on macOS and Linux, run with `sudo` yourself.
- macOS: some locations need Full Disk Access. They are skipped, never prompted for.
- Linux has no code signatures, so fake-app detection there relies on names, locations and package ownership.

## Contributing
Issues and pull requests are welcome, especially for false positives, with the finding and why it is benign. Report security problems privately: see [SECURITY.md](SECURITY.md).

## License
[MIT](LICENSE). Third-party tools and rule sets keep their own licenses (see [tools.md](pc-guardian/references/tools.md)).
