# Changelog

## 1.0.0 — 2026-11-28

First public release.

- **Platforms:** Windows (PowerShell 5.1+), macOS (bash 3.2+), Linux (bash).
- **Read-only scan:** fake/impersonating apps, look-alike system processes, persistence, script-trick autostarts, network and DNS/hosts/proxy tampering, risky downloads, browser extensions and hijacks, antivirus health, hardening.
- **Fixes with undo:** every fix is a dry run until confirmed, and every fix is logged. Quarantine, autostart disabling (registry, tasks, services, launch items, systemd units, cron, shell profiles, XDG autostart) and stopping processes.
- **Deeper scans with free tools:**
  - Windows: YARA + YARA-Forge rules (files and process memory), ClamAV, Sysinternals Autoruns/Sigcheck.
  - Linux: rkhunter/chkrootkit/Lynis.
  - All platforms: outdated-app lists.
- **Hash reputation:** CIRCL (no key), plus MalwareBazaar and VirusTotal with your own optional keys.
- **Reports:** JSON plus a self-contained HTML report.
- **MCP server:** zero dependencies, with single-use consent tokens for every change.
