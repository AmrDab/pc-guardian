# Security policy

pc-guardian runs on people's computers with their permissions. Treat bugs in it as security issues.

## Reporting a vulnerability

Please report vulnerabilities privately through **GitHub Security Advisories**: on this repository, open the Security tab and choose "Report a vulnerability". Don't open a public issue for them. We aim to answer within 7 days.

Especially interested in:
- ways to make a script **change the machine without `-Confirmed` / `--confirmed`**, or to get past the MCP server's consent tokens;
- **command or option injection** through file names, registry values, plist/unit contents or other scanned data;
- anything that makes a script **run, open or upload** a scanned file, or send more than SHA-256 hashes off the machine;
- **prompt-injection** paths where text from the scanned machine could steer an agent past the safety rules in `SKILL.md`;
- detection bypasses for the common, cheap tricks the scan claims to cover. (Report missed detections in general as normal issues.)

## Scope and limits

pc-guardian is a surface-level check-up, not an antivirus engine. It does not stop malware from running and cannot prove a machine is clean. Missed advanced or kernel-level malware is a known limit, not a vulnerability.
