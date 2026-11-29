# Judging findings on Linux

Use this guide to decide whether a `scan.sh` hit is **likely bad**, **likely fine** or **unknown**. One weak signal on its own is usually fine. Several signals that point to the same file or process are what a real infection looks like: for example a program in `/tmp` that runs, starts again from a cron job and holds an outside connection.

Linux programs carry no code signatures, so the questions are different from Windows:
- Did a package install it?
- Where does it live?
- How does it start?
- What does it talk to?

## Strength of signals

**Strong. Treat as likely bad unless the user explains it:**
- Any entry in `/etc/ld.so.preload`. Normal systems have this file empty or missing. It is the classic hiding place of userland rootkits (Azazel, Jynx, libprocesshider).
- `LD_PRELOAD` set in a shell startup file or `/etc/environment`, pointing into `/tmp` or a hidden folder.
- A second account with UID 0, or a login account with an empty password field.
- An autostart (cron line, systemd unit, XDG autostart, `rc.local`, udev `RUN+=`, shell rc file) that does any of these:
  - pipes a download into a shell (`curl … | sh`, `wget -O- … | bash`);
  - decodes base64 and runs it;
  - opens a reverse shell (`/dev/tcp/…`, `nc -e`, `socat … exec`, `python -c … socket`);
  - starts a program stored in `/tmp`, `/var/tmp` or `/dev/shm`.
- A process that runs from `/tmp`, `/var/tmp`, `/dev/shm` or a hidden folder outside home directories.
- A process whose program file was deleted, when it lived in a temp or hidden folder. A process that runs from `memfd:` (fileless) is strong too, unless it is `runc` for a moment.
- A process with an `[kworker/…]`-style name that has a command line or program file. Real kernel threads have neither.
- A process name one letter off a system daemon (`sshdd`, `systemd-` look-alikes, `NetworkManger`) whose binary no package owns.
- Miner names or pool arguments: `xmrig`, `stratum+tcp://`, `--donate-level`, `kdevtmpfsi`, `kinsing`. This matters most with high CPU.
- `alias sudo=…` that runs something other than sudo, which captures passwords.
- A hosts entry that sends a bank, security, update or big-brand domain to an IP.
- A browser extension that is not from the store and can read all sites.
- Browser policies that force extensions or a proxy on a home machine.
- `--load-extension=` on a running browser or in a launcher, pointing into a temp or hidden folder.
- Double extensions (`invoice.pdf.sh`), a right-to-left character in a file name, or a `.desktop` launcher in Downloads that runs `sh -c`/`curl`.
- SUID/SGID programs in `/tmp`, `/dev/shm` or a home directory.
- World-writable `/etc/passwd`, `/etc/shadow`, sudoers or system binary folders.
- A kernel module with a known rootkit name (`diamorphine`, `reptile`, …).

**Medium. Needs context:**
- Autostarts that run inline `python -c`/`perl -e` or `nohup`, or that mention temp folders in their arguments. Admin scripts do this too.
- Programs in unusual dot-folders in a home directory. Many dev tools live in `~/.local`, `~/.cargo`, `~/.nvm` or `~/.vscode-server` and are not flagged; others may be legitimate too.
- A listener on the network from a binary no package owns:
  - dev servers (`node`, `python -m http.server`), games (Steam) and sync tools are the usual harmless cause;
  - check the port and the path.
- `NOPASSWD: ALL` sudo rules. Cloud images (`ubuntu`, `ec2-user`) and CI runners set this on purpose.
- SSH `authorized_keys` that changed recently or use `command=`. Cloud providers write keys at first boot.
- New boot scripts in `/etc/init.d` or new unpackaged services. Installers that are not packages (VPN clients, vendor agents) add these.
- A web proxy in `/etc/environment`, shell rc files or GNOME settings. This is normal on corporate networks.
- Search engine or start page changed to a "search" site: classic adware, unless the user chose it.
- Brand-named scripts or AppImages in Downloads (`zoom-installer.sh`, `whatsapp.AppImage`) with no official origin.
- An extension sideloaded without broad permissions.
- Kernel taint from a forced module load.
- ASLR weakened, or SSH that allows root or password logins while it is reachable.

**Low or info:**
- Programs still running after an update replaced them ("still use an old version"). Restart them or reboot.
- Missing autostart targets. These are leftovers of uninstalled software.
- A tainted kernel from proprietary, out-of-tree or unsigned modules: NVIDIA, VirtualBox, VMware, ZFS, DKMS.
- Firewall off on a machine with no open ports. Automatic updates off.
- Secure Boot off. AppArmor or SELinux not enforcing. An unencrypted laptop disk.
- Unfamiliar public DNS servers. These may belong to an ISP, VPN or company.
- `chrome-sandbox` SUID helpers in `/opt`. These are browsers and Electron apps.

## How to verify a single item

1. **Package owner.**
   - Run `dpkg -S /path` (Debian/Ubuntu), `rpm -qf /path` (Fedora/RHEL/openSUSE) or `pacman -Qo /path` (Arch).
   - If a package owns it, check the file was not modified:
     - Debian/Ubuntu: `debsums -s <pkg>` (or `dpkg --verify <pkg>`);
     - RPM distros: `rpm -V <pkg>` (or `rpm -Va` for everything);
     - Arch: `pacman -Qkk <pkg>`.
   - Snap (`/snap/...`), Flatpak (`/var/lib/flatpak`, `~/.local/share/flatpak`) and Nix (`/nix/store`) paths belong to those systems.
2. **Location.** Real software lives in `/usr`, `/opt`, `/snap`, Flatpak folders, or tool folders in home (`~/.local/bin`, `~/.cargo/bin`). `/tmp`, `/var/tmp`, `/dev/shm`, random dot-folders and `/usr/lib/.something` are what malware uses.
3. **Process facts.** Run these and compare against the autostart findings:
   - `ls -l /proc/<pid>/exe`
   - `tr '\0' ' ' </proc/<pid>/cmdline`
   - `ls -l /proc/<pid>/cwd`
   - `cat /proc/<pid>/environ | tr '\0' '\n'` (look for `LD_PRELOAD`)
   - `ss -tpn | grep pid=<pid>`
   - `systemctl status <pid>` (shows which unit started it)
4. **Hash reputation.** Each finding carries `sha256`. Look it up with `reputation.sh` (or by hand on VirusTotal / MalwareBazaar). A deleted binary can still be hashed from `/proc/<pid>/exe` while it runs.
5. **Download origin.** `downloaded_from` comes from the browser's `user.xdg.origin.url` attribute (Chrome/Chromium family), also shown by `getfattr -d <file>`. Compare it with the vendor's real domain.
6. **Rootkit doubt.** If `ld.so.preload`, a fake kernel thread or a rootkit module shows up, tools on the running system may lie. Check from a live USB, or with statically linked tools, before you trust "nothing found".
7. **Deeper.** Run `deep-scan.sh --tool yara --path <dir>`, `--tool clamav`, or as root `--tool rkhunter` / `--tool chkrootkit`.

## Common false positives

- **Package upgrades.** After `apt upgrade` or `dnf upgrade`, running daemons show `(deleted)` binaries. The scan groups these as "still use an old version" (low) when a new file exists at the same path. `needrestart` or `dnf needs-restarting` lists them too.
- **Containers.** Docker, Podman and LXC processes have their own file system:
  - `in_container_or_sandbox: true` in evidence means the path is inside the container;
  - `docker-proxy` and `containerd-shim` listen and connect a lot;
  - a miner inside a container is still a real problem (cryptojacking via exposed Docker APIs is common).
- **Dev machines.** These are common and harmless:
  - dev servers listening on `0.0.0.0`;
  - `go run` binaries under `/tmp/go-build*`;
  - VS Code / Cursor servers in `~/.vscode-server` (a running old version may show as deleted after an update);
  - Playwright/Puppeteer browsers with `--load-extension`;
  - `node_modules/.bin` tools;
  - pyenv and nvm shims.
- **AppImages.** These run from `/tmp/.mount_*` (a FUSE mount), which is normal for AppImages and is not flagged as "temp". Judge the `.AppImage` file itself by its origin.
- **Snap / Flatpak.** Their paths (`/snap/...`, `/app/...` inside the sandbox) are not package-database owned but are managed by snapd or flatpak.
- **VPN clients and corporate agents.** These include:
  - proxies and custom DNS servers;
  - `NOPASSWD` sudo rules for helper tools;
  - listeners (WireGuard / OpenVPN UDP);
  - kernel modules (out-of-tree taint);
  - browser policies on managed machines. Ask whether the computer is managed by work or school.
- **Cloud VMs and CI runners.** Expect `NOPASSWD: ALL` for the default user, recently written `authorized_keys`, cloud DNS resolvers (e.g. Azure `168.63.129.16`) and agents in `/etc/systemd/system`.
- **Self-built software.** Programs in `/usr/local` or `/opt` installed by hand (tarballs, `make install`) are not owned by a package. Ask the user.

## Manual procedures

**Rootkit-style preload** (as root, keep a copy first): `sudo cp /etc/ld.so.preload /root/ld.so.preload.bak`, then remove the line with `remediate.sh --action remove-profile-line --file /etc/ld.so.preload --line '<entry>'` (run with sudo). Then quarantine the library, reboot and scan again. Verify with `ldd /bin/ls`: it should show no unknown library.

**Extra UID 0 account:** `sudo usermod -L -s /usr/sbin/nologin <name>`. To remove the line, use `sudo vipw` (and `sudo vipw -s` for shadow). Check `/etc/sudoers.d/` and `~<name>/.ssh/authorized_keys` too.

**User crontab:** `crontab -l` shows the lines. Remove them with `remediate.sh --action remove-cron-line --line '<exact line>'`.

**hosts file:** `sudo cp /etc/hosts /etc/hosts.bak && sudo nano /etc/hosts`, and delete the unknown lines.

**After a confirmed compromise:** credentials typed on the machine are exposed, so change them from a clean device. SSH keys in `~/.ssh` are exposed too: rotate them and remove the old keys from servers and GitHub. Reinstalling is the only way to be sure after a root-level compromise.

## Tools

Free / open-source, all optional, via `deep-scan.sh`:
- **YARA + YARA-Forge rules** (`--tool yara`): pattern rules for malware families, hack tools and webshells. Hits name the family (`*_Miner_*`, `*_RAT_*`, `*_Webshell_*`). Generic "suspicious" rules are hints, not verdicts.
- **ClamAV** (`--tool clamav`): signature antivirus. It unpacks archives. Detections named `PUA.*` are "potentially unwanted" (often tools such as miners or crackers), not necessarily malware.
- **rkhunter** (`--tool rkhunter`, root): rootkit and file-property checks. It produces many false alarms after updates and for hidden files like `/etc/.updated`. Run `sudo rkhunter --propupd` only on a system you trust.
- **chkrootkit** (`--tool chkrootkit`, root): classic rootkit signatures. "PACKET SNIFFER" for `dhclient`/NetworkManager is a known false alarm.
- **Lynis** (`--tool lynis`): hardening audit with a score and suggestions. It is not a malware scanner.
- **osquery** (manual, not wrapped): SQL over the system (`SELECT * FROM processes WHERE on_disk = 0;`, `SELECT * FROM listening_ports;`). It is useful for a second, independent view on servers.
