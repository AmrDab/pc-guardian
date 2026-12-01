#!/usr/bin/env bash
# pc-guardian read-only security scan for Linux. Changes nothing on the machine.
#
# Looks for malware persistence (cron, systemd units, XDG autostart, shell rc files, ld.so.preload,
# udev, rc.local, init.d, kernel modules, at jobs), suspicious processes (deleted or temp-folder
# binaries, fake kernel threads, look-alike daemon names, crypto-miners), network exposure,
# hosts/DNS/proxy tampering, risky files (double extensions, fake installers, odd SUID files),
# browser hijacks and sideloaded extensions, extra root accounts, and weak settings.
# Prints the JSON report described in references/report-schema.md.
#
#   bash scan.sh --out /tmp/pcg-report.json [--html /tmp/pcg-report.html]
#   bash scan.sh --checks processes,persistence
#   bash scan.sh --path ~/Downloads/thing.AppImage        # one file/folder, any age
#   sudo bash scan.sh --out ...   # root also sees other users' processes, sudoers, shadow, firewall rules
#
# Test hook: PCG_SYSROOT=/some/dir makes system paths (/etc, /usr/lib/systemd, /var/spool/cron, ...)
# resolve under that directory. /proc, /sys and live tools (ss, systemctl, crontab -l) stay real.

if [ -z "${BASH_VERSINFO[0]:-}" ] || [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
    echo "scan.sh needs bash 4 or newer." >&2
    exit 2
fi
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "$SCRIPT_DIR/../common/lib.sh"

ALL_CHECKS="processes,persistence,accounts,network,files,browser,hardening"
REM="remediate.sh"

usage() {
    cat <<'EOF'
Usage: scan.sh [--checks a,b] [--path P]... [--recent-days N] [--out FILE] [--html FILE]
  --checks       processes,persistence,accounts,network,files,browser,hardening (default: all)
  --path P       check this file or folder (any age, repeatable). Alone it runs only this.
  --recent-days  how far back the files / new-unit / new-key checks look (default 30)
  --out FILE     write the JSON report to FILE (otherwise it is printed)
  --html FILE    also write a readable HTML report
EOF
}

CHECKS=""
CHECKS_GIVEN=0
PATHS=()
DAYS=30
OUT=""
HTML=""
need_val() { [ "$2" -ge 2 ] || { echo "$1 needs a value (see --help)" >&2; exit 2; }; }
while [ $# -gt 0 ]; do
    case "$1" in
        --checks) need_val "$1" $#; CHECKS="$2"; CHECKS_GIVEN=1; shift 2 ;;
        --checks=*) CHECKS="${1#*=}"; CHECKS_GIVEN=1; shift ;;
        --path) need_val "$1" $#; PATHS+=("$2"); shift 2 ;;
        --path=*) PATHS+=("${1#*=}"); shift ;;
        --recent-days) need_val "$1" $#; DAYS="$2"; shift 2 ;;
        --recent-days=*) DAYS="${1#*=}"; shift ;;
        --out) need_val "$1" $#; OUT="$2"; shift 2 ;;
        --out=*) OUT="${1#*=}"; shift ;;
        --html) need_val "$1" $#; HTML="$2"; shift 2 ;;
        --html=*) HTML="${1#*=}"; shift ;;
        -h | --help) usage; exit 0 ;;
        *) echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
    esac
done
CHECKS="${CHECKS// /}"
if [ "$CHECKS_GIVEN" = 0 ]; then
    if [ ${#PATHS[@]} -gt 0 ]; then CHECKS=""; else CHECKS="$ALL_CHECKS"; fi
fi
IFS=',' read -r -a _req <<<"$CHECKS"
for _c in "${_req[@]}"; do
    [ -n "$_c" ] || continue
    case ",$ALL_CHECKS," in *",$_c,"*) ;; *) echo "Unknown check: $_c. Valid: $ALL_CHECKS" >&2; exit 2 ;; esac
done
[[ $DAYS =~ ^[0-9]+$ ]] || { echo "--recent-days must be a number" >&2; exit 2; }
has_check() { case ",$CHECKS," in *",$1,"*) return 0 ;; esac; return 1; }

SR="$PCG_SYSROOT"
MYUID="$(id -u)"
CUR_USER="$(id -un 2>/dev/null)"
UHOME="$HOME"
CFG="${XDG_CONFIG_HOME:-$HOME/.config}"
# "sudo bash scan.sh" resets HOME to /root on many distros: look at the invoking user's files instead.
if pcg_is_root && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    _h="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)"
    if [ -n "$_h" ] && [ -d "$_h" ]; then UHOME="$_h"; CFG="$_h/.config"; CUR_USER="$SUDO_USER"; fi
fi

# ---------------------------------------------------------------- small helpers
sq() { local q="'\\''"; local s="${1//\'/$q}"; printf "'%s'" "$s"; }
trunc() { local s="$1" n="${2:-400}"; [ "${#s}" -gt "$n" ] && s="${s:0:$n}..."; printf '%s' "$s"; }
plural() { if [ "$1" = 1 ]; then printf '%s' "$2"; else printf '%s' "${3:-${2}s}"; fi; }
# Note appended to fixes for files only root can change.
sudo_note() {
    if ! pcg_is_root && [ -e "$1" ] && [ ! -w "$1" ]; then printf ' (system file: the user must run it with sudo in their own terminal)'; fi
}
ltrim() { local s="$1"; printf '%s' "${s#"${s%%[![:space:]]*}"}"; }
# jget <var> <json text> <key>: first "key":"value" string in the text (no JSON parser needed)
jget() {
    local rx="\"$3\"[[:space:]]*:[[:space:]]*\"([^\"]*)\""
    if [[ $2 =~ $rx ]]; then printf -v "$1" '%s' "${BASH_REMATCH[1]}"; else printf -v "$1" '%s' ""; fi
}

# Regexes kept in variables so the shell never mis-parses quotes or ; inside [[ =~ ]].
RX_LDPRE='(^|[[:space:];])(export[[:space:]]+)?LD_PRELOAD=([^[:space:];]*)'
RX_ALIAS_SUDO="^alias[[:space:]]+sudo=([\"']?)(.*)$"
RX_PLAIN_SUDO="^sudo([[:space:]]|[\"']|$)"
RX_UDEV_RUN='(RUN|PROGRAM)(\{[a-z]+\})?\+?="([^"]*)"'
RX_PROXY='^(export[[:space:]]+)?(http|https|ftp|all)_proxy[[:space:]]*=[[:space:]]*[^[:space:]]'
RX_BANK='(^|[.-])[a-z0-9-]*bank[a-z0-9-]*\.[a-z]{2,}$'
RX_DESKTOP_RISK='(^|[[:space:]/])(sh|bash|dash|zsh)[[:space:]]+-c|curl|wget|base64|python[0-9.]*[[:space:]]+-c'
RX_CODEHOST='(^|\.)(github\.com|githubusercontent\.com|gitlab\.com|sourceforge\.net|flathub\.org|appimagehub\.com)$'
RX_ALLURLS='"(<all_urls>|\*://\*/\*|https?://\*/\*)"'
RX_SEARCHY='(search|find|query|seek|srch|results?)[a-z0-9-]*\.'
RX_FFID='^\{"id":"([^"]*)"'
RX_FFSIG='"signedState":(-?[0-9]+)'
RX_FFACT='"active":(true|false)'
RX_QURL='"(https?://[^"]*)"'
RX_POL_FORCE='"ExtensionInstallForcelist"'
RX_POL_FORCE2='"(force_installed|normal_installed)"'
RX_POL_FFINST='"Extensions"[[:space:]]*:[[:space:]]*\{[^}]*"Install"'
RX_POL_PROXY='"(ProxySettings|ProxyServer|ProxyPacUrl|Proxy)"[[:space:]]*:'
RX_POL_HOME='"(HomepageLocation|RestoreOnStartupURLs|Homepage)"[[:space:]]*:'
RX_POL_SEARCH='"(DefaultSearchProviderSearchURL|SearchEngines)"[[:space:]]*:'
RX_KEYTYPE='^(ssh-|ecdsa-|sk-)'

# Folders under $HOME whose first dot-component is a well-known tool/runtime location.
known_hidden() {
    case "$1" in
        .local | .cache | .config | .cargo | .rustup | .nvm | .volta | .fnm | .bun | .deno | .pyenv | .rbenv | .rvm | \
            .sdkman | .asdf | .goenv | .go | .npm | .npm-global | .yarn | .pnpm-store | .node-gyp | .vscode | \
            .vscode-server | .vscode-oss | .vscode-insiders | .cursor | .cursor-server | .windsurf | .windsurf-server | \
            .dotnet | .nuget | .gradle | .m2 | .jdks | .sbt | .ivy2 | .steam | .var | .mozilla | .thunderbird | \
            .dropbox-dist | .conda | .mamba | .micromamba | .linuxbrew | .opam | .ghcup | .cabal | .stack | .elan | \
            .juliaup | .julia | .platformio | .arduino15 | .wine | .docker | .rd | .lima | .colima | .minikube | .krew | \
            .tfenv | .terraform.d | .claude | .codeium | .continue | .ollama | .fzf | .atuin | .oh-my-zsh | .zinit | \
            .tmux | .vim | .emacs.d | .pub-cache | .android | .java | .jbang | .pulumi | .fly | .nix-profile | \
            .wasmtime | .wasmer | .foundry | .spicetify | .pixi | .rye | .poetry | .bin | .tor-browser | .zoom | \
            .AndroidStudio* | .IntelliJIdea* | .PyCharm* | .WebStorm* | .GoLand* | .CLion*) return 0 ;;
    esac
    return 1
}

# Sets LOC for a path: appimage | temp | hidden-system | home-hidden | home | system
loc_class() {
    local p="$1" rel="" part n=0 first=1 firstok=0
    LOC=system
    case "$p" in
        /tmp/.mount_*) LOC=appimage; return ;;
        /tmp/* | /var/tmp/* | /dev/shm/* | /run/shm/*) LOC=temp; return ;;
    esac
    if [[ $p == "$UHOME"/* ]]; then rel="${p#"$UHOME"/}"
    elif [[ $p =~ ^/home/[^/]+/(.*)$ ]]; then rel="${BASH_REMATCH[1]}"
    elif [[ $p =~ ^/root/(.*)$ ]]; then rel="${BASH_REMATCH[1]}"
    fi
    if [ -n "$rel" ]; then
        local -a parts
        IFS=/ read -r -a parts <<<"$rel"
        for part in "${parts[@]}"; do
            if [[ $part == .* && $part != "." && $part != ".." ]]; then
                n=$((n + 1))
                [ $first = 1 ] && known_hidden "$part" && firstok=1
            fi
            first=0
        done
        if [ $n -eq 0 ] || { [ $n -eq 1 ] && [ $firstok = 1 ]; }; then LOC=home; else LOC="home-hidden"; fi
        return
    fi
    local -a parts
    IFS=/ read -r -a parts <<<"$p"
    for part in "${parts[@]}"; do
        if [[ $part == .* && $part != "." && $part != ".." ]]; then LOC="hidden-system"; return; fi
    done
}

# Package ownership. Prints the owner; returns 0 owned, 1 not owned, 2 no package database to ask.
PKG_TOOL=""
if pcg_has dpkg && [ -d /var/lib/dpkg/info ]; then PKG_TOOL=dpkg
elif pcg_has rpm && rpm -q rpm >/dev/null 2>&1; then PKG_TOOL=rpm
elif pcg_has pacman && [ -d /var/lib/pacman/local ]; then PKG_TOOL=pacman
fi
declare -A PKG_CACHE
pkg_owner() {
    local p="$1" o="" c
    case "$p" in
        /snap/*) printf snap; return 0 ;;
        /var/lib/flatpak/* | */.local/share/flatpak/*) printf flatpak; return 0 ;;
        /nix/store/*) printf nix; return 0 ;;
    esac
    [ -n "$PKG_TOOL" ] || return 2
    if [ -n "${PKG_CACHE[$p]+x}" ]; then
        o="${PKG_CACHE[$p]}"
    else
        local -a cands=("$p")
        case "$p" in
            /usr/bin/* | /usr/sbin/* | /usr/lib/* | /usr/lib64/*) cands+=("${p#/usr}") ;;
            /bin/* | /sbin/* | /lib/* | /lib64/*) cands+=("/usr$p") ;;
        esac
        for c in "${cands[@]}"; do
            case "$PKG_TOOL" in
                dpkg) o="$(dpkg -S "$c" 2>/dev/null | awk -F': ' '!/^diversion/ { print $1; exit }')" ;;
                # rpm prints "file X is not owned by any package" on stdout (exit 1): trust output only on success.
                rpm) o="$(rpm -qf --qf '%{NAME}\n' "$c" 2>/dev/null)" && o="${o%%$'\n'*}" || o="" ;;
                pacman) o="$(pacman -Qqo "$c" 2>/dev/null)" && o="${o%%$'\n'*}" || o="" ;;
            esac
            [ -n "$o" ] && break
        done
        PKG_CACHE[$p]="$o"
    fi
    [ -n "$o" ] || return 1
    printf '%s' "$o"
}

# Simple shell-like word split with '..' and ".." quoting. Sets TOKS.
tokenize() {
    local s="${1:0:2000}" i c tok="" q="" have=0
    TOKS=()
    for ((i = 0; i < ${#s}; i++)); do
        c="${s:i:1}"
        if [ -n "$q" ]; then
            if [ "$c" = "$q" ]; then q=""; else tok+="$c"; fi
        else
            case "$c" in
                "'" | '"') q="$c"; have=1 ;;
                ' ' | $'\t') if [ $have = 1 ]; then TOKS+=("$tok"); fi; tok=""; have=0 ;;
                ';' | '|' | '&') if [ $have = 1 ]; then TOKS+=("$tok"); fi; TOKS+=("$c"); tok=""; have=0 ;;
                *) tok+="$c"; have=1 ;;
            esac
        fi
    done
    if [ $have = 1 ]; then TOKS+=("$tok"); fi
}

# The program a command line starts (skips env assignments, wrappers, systemd prefixes; looks inside sh -c).
# Sets TARGET.
cmd_target() {
    local depth="${2:-0}" i=0 n t j inner
    tokenize "$1"
    TARGET=""
    n=${#TOKS[@]}
    while [ $i -lt $n ]; do
        t="${TOKS[i]}"
        while [[ $t == [-@+!:]* ]]; do t="${t:1}"; done
        case "$t" in
            '' | exec | nohup | sudo | env | /usr/bin/env | /bin/env | nice | ionice | setsid | stdbuf | command | then | do | '(' | '{' | ';' | '&' | '|') i=$((i + 1)); continue ;;
            [A-Za-z_]*=*) i=$((i + 1)); continue ;;
        esac
        TARGET="$t"
        break
    done
    case "${TARGET##*/}" in
        sh | bash | dash | zsh | ksh | ash)
            [ "$depth" -lt 2 ] || return 0
            j=$((i + 1))
            while [ $j -lt $n ]; do
                if [[ ${TOKS[j]} == -c || ${TOKS[j]} =~ ^-[a-z]*c$ ]]; then
                    inner="${TOKS[j + 1]:-}"
                    if [ -n "$inner" ]; then cmd_target "$inner" $((depth + 1)); fi
                    return 0
                fi
                j=$((j + 1))
            done
            ;;
    esac
}

RISK_PRE='curl|wget|fetch|base64|/dev/tcp|nc[[:space:]]|ncat|socat|mkfifo|python|perl|osascript|eval|nohup|/tmp/|/var/tmp/|/dev/shm/|echo'
risk_of() {
    RISK=""
    local l="${1,,}"
    [[ $l =~ $RISK_PRE ]] || return 0
    RISK="$(pcg_cmd_risk "$1")"
}

# Judge an autostart command. Sets SEV / REASON / KIND (empty SEV = nothing found).
#   assess_cmd <command> <allow_weak 0|1> <check_missing 0|1>
assess_cmd() {
    local cmd="$1" weak="$2" missing="$3" t
    SEV=""; REASON=""; KIND=""
    risk_of "$cmd"
    case "$RISK" in
        strong\|*) SEV=high; REASON="${RISK#*|}"; KIND=strong ;;
        weak\|*) if [ "$weak" = 1 ]; then SEV=medium; REASON="${RISK#*|}"; KIND=weak; fi ;;
    esac
    cmd_target "$cmd"
    t="$TARGET"
    case "$t" in \~/*) t="$UHOME/${t#\~/}" ;; esac
    [[ $t == /* ]] || return 0
    loc_class "$t"
    case "$LOC" in
        temp) SEV=high; REASON="runs a program stored in a temporary folder ($t)"; KIND=temp ;;
        hidden-system) SEV=high; REASON="runs a program from a hidden folder ($t)"; KIND=hidden ;;
        home-hidden) if [ "$SEV" != high ]; then SEV=medium; REASON="runs a program from a hidden folder in a home directory ($t)"; KIND=hidden; fi ;;
    esac
    if [ -z "$SEV" ] && [ "$missing" = 1 ] && [[ $t != *[%\$]* ]] && [ ! -e "$t" ]; then
        SEV=low; KIND=missing; REASON="points to a missing program ($t)"
    fi
}
# emit_assess <category> <subject> <fix> <evidence_json>
emit_assess() {
    local why
    case "$SEV:$KIND" in
        low:missing) why="Usually a leftover from uninstalled software (harmless), sometimes malware that was partly removed." ;;
        high:temp) why="This starts automatically and $REASON. Temporary folders are writable by every user and real software is never installed there, so malware likes them." ;;
        high:hidden) why="This starts automatically and $REASON. Hiding a program in a dot-folder is a common malware trick; packaged software lives in /usr or /opt." ;;
        high:*) why="This starts automatically and $REASON. That pattern is rarely legitimate." ;;
        *) why="Autostarts that $REASON are used by malware, but also by some admin and developer tools. Check what it does and whether you set it up." ;;
    esac
    pcg_finding "$1" "$SEV" "$2 $REASON" "$why" "$3" "$4"
}

# ELF / script sniffing without spawning a process. Sets KIND_F: elf | script | ""
sniff() {
    local m=""
    KIND_F=""
    { IFS= read -r -n 4 -d '' m <"$1"; } 2>/dev/null
    if [ "$m" = $'\x7fELF' ]; then KIND_F=elf; elif [ "${m:0:2}" = '#!' ]; then KIND_F=script; fi
}

# Download origin recorded by Chrome/Chromium-family browsers (xattr user.xdg.origin.url). Sets ORIGIN.
get_origin() {
    ORIGIN=""
    if pcg_has getfattr; then
        ORIGIN="$(getfattr --only-values --absolute-names -n user.xdg.origin.url -- "$1" 2>/dev/null)"
    elif pcg_has python3; then
        ORIGIN="$(python3 -I -c 'import os, sys
try:
    sys.stdout.write(os.getxattr(sys.argv[1], "user.xdg.origin.url").decode("utf-8", "replace"))
except Exception:
    pass' "$1" 2>/dev/null)"
    fi
}
url_host() { local u="$1"; u="${u#*://}"; u="${u%%[/:?#]*}"; printf '%s' "${u,,}"; }

file_facts() { # <path> -> JSON object with path, size, modified, sha256 (if <= 200 MB)
    local f="$1" sz mt h=""
    sz="$(pcg_size "$f")"
    mt="$(pcg_mtime "$f")"
    if [ -n "$sz" ] && [ "$sz" -le 209715200 ] 2>/dev/null; then h="$(pcg_sha256 "$f")"; fi
    pcg_obj path "$f" '#size' "${sz:-null}" modified "$([ -n "$mt" ] && pcg_iso "$mt")" sha256 "$h"
}

is_private_ip() {
    local ip="${1#::ffff:}"
    case "$ip" in
        '' | '*' | 0.0.0.0 | :: | 127.* | ::1 | 10.* | 192.168.* | 169.254.* | fe80:* | fc* | fd* | localhost) return 0 ;;
        172.1[6-9].* | 172.2[0-9].* | 172.3[01].*) return 0 ;;
        100.6[4-9].* | 100.[7-9][0-9].* | 100.1[01][0-9].* | 100.12[0-7].*) return 0 ;;
    esac
    return 1
}
is_loopback() { case "${1#::ffff:}" in 127.* | ::1 | localhost) return 0 ;; esac; return 1; }
# "host:port" (ss/netstat form) -> ADDR_HOST ADDR_PORT
split_addr() {
    local a="$1" h
    ADDR_PORT="${a##*:}"
    h="${a%:*}"; h="${h#[}"; h="${h%]}"; h="${h%%\%*}"
    ADDR_HOST="$h"
}

# ================================================================ processes
KTHREAD_COMM_RX='^(kworker/|ksoftirqd/|kthreadd$|migration/|rcu_(sched|bh|preempt|gp|par_gp|tasks)|rcuo[sp]?/|watchdog/|kswapd[0-9]|jbd2/|kblockd$|khugepaged$|kcompactd[0-9]|kdevtmpfs$|netns$|writeback$|kauditd$|oom_reaper$|cpuhp/|idle_inject/|kintegrityd$|ksmd$|kthrotld$|khungtaskd$|kstrp$|scsi_eh_|irq/[0-9]|xfsaild/|kerneloops)'
KTHREAD_ARGV_RX='^(kworker|ksoftirqd|kthreadd|migration|rcu_|rcuo|watchdog|kswapd|jbd2|kblockd|khugepaged|kcompactd|kdevtmpfs|netns|writeback|kauditd|oom_reaper|cpuhp|kintegrityd|ksmd|khungtaskd|scsi_eh|irq/|kstrp|kthrotld)'
MINER_RX='(xmrig|xmr-stak|minerd|cpuminer|cgminer|bfgminer|ethminer|nbminer|lolminer|phoenixminer|nanominer|teamredminer|srbminer|kdevtmpfsi|kinsing|stratum\+(tcp|ssl|tls)://|stratum2\+tcp|--donate-level|supportxmr|nanopool\.org|minexmr|hashvault|moneroocean|2miners\.com|f2pool|c3pool)'
DAEMONS="sshd systemd crond dbus-daemon dbus-broker NetworkManager rsyslogd polkitd udisksd upowerd avahi-daemon cupsd snapd dockerd containerd kthreadd gnome-shell pulseaudio pipewire wireplumber Xorg Xwayland lightdm sddm accounts-daemon bluetoothd wpa_supplicant ModemManager thermald irqbalance chronyd auditd firewalld agetty sudo login gvfsd colord packagekitd fwupd"
DAEMON_OK="ssh snap docker upower polkit getty cups mysql mysqld http https gdm gdm3 cron crond audit chrony thermal pipewire-pulse dash bash rbash nmbd smbd colord-sane"

proc_ev() { # pid comm exe cmd -> evidence JSON
    local h="" cont=false
    [ -r "/proc/$1/exe" ] && h="$(pcg_sha256 "/proc/$1/exe")"
    [ -n "$MY_MNT" ] && [ "$(readlink "/proc/$1/ns/mnt" 2>/dev/null)" != "$MY_MNT" ] && cont=true
    pcg_obj '#pid' "$1" name "$2" path "$3" command_line "$(trunc "$4" 500)" sha256 "$h" '#in_container_or_sandbox' "$cont"
}

check_processes() {
    local clk me="$$" d pid stat rest comm state ppid uid exe path cmd argv0 k v _ unreadable=0 inner fix ev
    clk="$(getconf CLK_TCK 2>/dev/null)"
    [[ $clk =~ ^[0-9]+$ ]] || clk=100
    MY_MNT="$(readlink /proc/self/ns/mnt 2>/dev/null)"
    local -A PCOMM PCMD PEXE MINER T1
    local -a sf upgraded=()
    : >"$PCG_WORK/pnames"
    for d in /proc/[0-9]*; do
        pid="${d#/proc/}"
        [ "$pid" = "$me" ] && continue
        stat=""
        { IFS= read -r stat <"$d/stat"; } 2>/dev/null
        [ -n "$stat" ] || continue
        comm="${stat#*(}"; comm="${comm%)*}"
        rest="${stat##*) }"
        read -r -a sf <<<"$rest"
        state="${sf[0]}"; ppid="${sf[1]}"
        # kernel threads (children of kthreadd) and zombies have nothing to check
        if [ "$pid" = 2 ] || [ "$ppid" = 2 ] || [ "$state" = Z ]; then continue; fi
        uid=""
        { while read -r k v _; do if [ "$k" = "Uid:" ]; then uid="$v"; break; fi; done <"$d/status"; } 2>/dev/null
        cmd="$(tr '\0' ' ' 2>/dev/null <"$d/cmdline")"
        cmd="${cmd% }"
        argv0=""
        { IFS= read -r -d '' argv0 <"$d/cmdline"; } 2>/dev/null
        exe="$(readlink "$d/exe" 2>/dev/null)"
        if [ -z "$exe" ] && [ -n "$uid" ] && [ "$uid" != "$MYUID" ]; then unreadable=$((unreadable + 1)); fi
        PCOMM[$pid]="$comm"; PCMD[$pid]="$cmd"; PEXE[$pid]="$exe"
        printf '%s\t%s\n' "$pid" "$comm" >>"$PCG_WORK/pnames"
        path="${exe% (deleted)}"
        fix="Stop it: $REM --action stop-process --pid $pid"

        # 1. userland process dressed up as a kernel thread
        if [ -n "$cmd" ] || [ -n "$exe" ]; then
            if [[ $comm =~ $KTHREAD_COMM_RX ]]; then
                pcg_finding processes high "Process $pid pretends to be kernel thread '$comm'" \
                    "Names like '$comm' belong to kernel threads, which have no program file or command line. A normal program using that name is hiding in plain sight, a classic trick of Linux malware and miners." \
                    "$fix; then quarantine its program: $REM --action quarantine --path $(sq "$path")" "$(proc_ev "$pid" "$comm" "$exe" "$cmd")"
            elif [[ $argv0 == \[*\] ]]; then
                inner="${argv0#[}"; inner="${inner%]}"
                if [[ $inner =~ $KTHREAD_ARGV_RX ]]; then
                    pcg_finding processes high "Process $pid disguises itself as kernel thread '$argv0'" \
                        "Kernel threads show up as [name] in ps, but they have no program file. This one is a normal program ('$comm') that renamed itself to look like one." \
                        "$fix" "$(proc_ev "$pid" "$comm" "$exe" "$cmd")"
                else
                    pcg_finding processes medium "Process $pid shows its name in [brackets] like a kernel thread: '$(trunc "$argv0" 60)'" \
                        "Only kernel threads normally appear as [name]. A few programs (e.g. Celery workers) do this on purpose; otherwise it is a way to hide." \
                        "Check what it is (ls -l /proc/$pid/exe). If unknown: $fix" "$(proc_ev "$pid" "$comm" "$exe" "$cmd")"
                fi
            fi
        fi

        # 2. program file deleted after start / fileless
        if [ -n "$exe" ] && [ "$path" != "$exe" ]; then
            loc_class "$path"
            if [[ $path == /memfd:* ]]; then
                if [[ $path != *runc* ]]; then
                    pcg_finding processes high "Process $pid ($comm) runs from memory only, with no file on disk" \
                        "Its program was loaded from an anonymous memory file ($path). This 'fileless' technique is used by malware so nothing can be scanned on disk. Container runtimes do it briefly (runc), other software almost never." \
                        "$fix" "$(proc_ev "$pid" "$comm" "$exe" "$cmd")"
                fi
            elif [ "$LOC" = temp ] || [ "$LOC" = hidden-system ] || [ "$LOC" = home-hidden ]; then
                pcg_finding processes high "Process $pid ($comm) deleted its own program file from $path" \
                    "The file it was started from is gone, and it lived in a temporary or hidden folder. Malware often deletes itself after starting so it cannot be found or scanned." \
                    "$fix" "$(proc_ev "$pid" "$comm" "$exe" "$cmd")"
            elif [ -e "/proc/$pid/root$path" ]; then
                upgraded+=("$comm ($pid): $path")
            else
                case "$path" in
                    /usr/* | /opt/* | /bin/* | /sbin/* | /lib/* | /lib64/* | /snap/* | /nix/*) local s=medium ;;
                    *) local s=high ;;
                esac
                [ "$LOC" = home ] && [[ ${path#"$UHOME"/} == .* ]] && s=medium
                pcg_finding processes "$s" "Process $pid ($comm) is running a program file that no longer exists" \
                    "$path was deleted while the program kept running. In system folders this usually means the software was uninstalled without a restart. Elsewhere it is a typical malware move: start, then delete yourself." \
                    "Check it (ls -l /proc/$pid/exe; cat /proc/$pid/cmdline). If unknown: $fix" "$(proc_ev "$pid" "$comm" "$exe" "$cmd")"
            fi
        elif [ -n "$exe" ]; then
            # 3. running from a temp or hidden folder
            loc_class "$exe"
            case "$LOC" in
                temp)
                    pcg_finding processes high "Program running from a temporary folder: $comm (PID $pid)" \
                        "$exe is in a world-writable temporary folder. Real software is installed in /usr, /opt or your home; droppers, miners and botnets run from /tmp, /var/tmp and /dev/shm." \
                        "$fix; then quarantine: $REM --action quarantine --path $(sq "$exe")" "$(proc_ev "$pid" "$comm" "$exe" "$cmd")" ;;
                hidden-system)
                    pcg_finding processes high "Program running from a hidden system folder: $comm (PID $pid)" \
                        "$exe sits in a dot-folder outside any home directory. Packaged software never does this; malware does it to stay out of sight." \
                        "$fix; then quarantine: $REM --action quarantine --path $(sq "$exe")" "$(proc_ev "$pid" "$comm" "$exe" "$cmd")" ;;
                home-hidden)
                    pcg_finding processes medium "Program running from a hidden folder in a home directory: $comm (PID $pid)" \
                        "$exe is inside an unusual dot-folder. Developer tools and some apps live in dot-folders (~/.local, ~/.cargo, ...); malware also hides there." \
                        "Check what it is. If unknown: $fix; then quarantine: $REM --action quarantine --path $(sq "$exe")" "$(proc_ev "$pid" "$comm" "$exe" "$cmd")" ;;
            esac
        fi

        # 4. crypto-miner names / pool arguments
        if [[ ${cmd,,} =~ $MINER_RX || ${comm,,} =~ $MINER_RX ]]; then MINER[$pid]="${BASH_REMATCH[1]}"; fi
    done

    # look-alike daemon names and non-ASCII names, one awk pass over unique names
    local name target ex lv
    while IFS=$'\t' read -r name target; do
        [ -n "$name" ] || continue
        while IFS=$'\t' read -r pid comm; do
            [ "$comm" = "$name" ] || continue
            ex="${PEXE[$pid]}"
            ev="$(proc_ev "$pid" "$comm" "$ex" "${PCMD[$pid]}")"
            if [ "$target" = NONASCII ]; then
                pcg_finding processes medium "Process $pid has a name with non-English look-alike characters: '$comm'" \
                    "Look-alike letters (e.g. Cyrillic 'о') make a fake name read like a real one. Linux programs almost never use them in process names." \
                    "Check it (ls -l /proc/$pid/exe). If unknown: $REM --action stop-process --pid $pid" "$ev"
                continue
            fi
            if [ -n "$ex" ]; then
                pkg_owner "${ex% (deleted)}" >/dev/null && continue
                loc_class "${ex% (deleted)}"
                case "$LOC" in system) lv=medium ;; *) lv=high ;; esac
            else lv=medium; fi
            pcg_finding processes "$lv" "Process name '$comm' (PID $pid) imitates system program '$target'" \
                "A one-letter-off copy of a well-known daemon name is a common way to hide malware in process lists.$([ -z "$ex" ] && printf ' Its program path is not readable without root.')" \
                "Check it (ls -l /proc/$pid/exe). If unknown: $REM --action stop-process --pid $pid" "$ev"
        done <"$PCG_WORK/pnames"
    done < <(cut -f2 "$PCG_WORK/pnames" | sort -u | LC_ALL=C awk -v targets="$DAEMONS" -v legit="$DAEMON_OK" '
        function dist(a, b,   m, n, i, j, c, v, d) {
            m = length(a); n = length(b)
            for (i = 0; i <= m; i++) d[i, 0] = i
            for (j = 0; j <= n; j++) d[0, j] = j
            for (i = 1; i <= m; i++) for (j = 1; j <= n; j++) {
                c = (substr(a, i, 1) == substr(b, j, 1)) ? 0 : 1
                v = d[i-1, j] + 1; if (d[i, j-1] + 1 < v) v = d[i, j-1] + 1; if (d[i-1, j-1] + c < v) v = d[i-1, j-1] + c
                if (i > 1 && j > 1 && substr(a, i, 1) == substr(b, j-1, 1) && substr(a, i-1, 1) == substr(b, j, 1) && d[i-2, j-2] + 1 < v) v = d[i-2, j-2] + 1
                d[i, j] = v
            }
            return d[m, n]
        }
        BEGIN { n = split(targets, T, " "); m = split(legit, L, " ")
                for (i = 1; i <= m; i++) ok[tolower(L[i])] = 1; for (i = 1; i <= n; i++) ok[tolower(T[i])] = 1 }
        {
            name = $0
            if (name ~ /[\200-\377]/) { print name "\tNONASCII"; next }
            ln = tolower(name)
            if ((ln in ok) || length(ln) < 4) next
            for (i = 1; i <= n; i++) {
                t = tolower(T[i]); if (length(t) < 4) continue
                dl = length(ln) - length(t); if (dl > 1 || dl < -1) continue
                if (dist(ln, t) == 1) { print name "\t" T[i]; break }
            }
        }')

    # CPU sample: two snapshots 2 s apart
    local t2 dt cpu
    for pid in "${!PCOMM[@]}"; do
        stat=""
        { IFS= read -r stat <"/proc/$pid/stat"; } 2>/dev/null
        [ -n "$stat" ] || continue
        read -r -a sf <<<"${stat##*) }"
        T1[$pid]=$((${sf[11]:-0} + ${sf[12]:-0}))
    done
    sleep 2
    for pid in "${!T1[@]}"; do
        stat=""
        { IFS= read -r stat <"/proc/$pid/stat"; } 2>/dev/null
        [ -n "$stat" ] || continue
        read -r -a sf <<<"${stat##*) }"
        t2=$((${sf[11]:-0} + ${sf[12]:-0}))
        dt=$((t2 - T1[$pid]))
        cpu=$((dt * 100 / (clk * 2)))
        if [ "$cpu" -ge 80 ]; then
            pcg_inv_add high_cpu "$(pcg_obj '#pid' "$pid" name "${PCOMM[$pid]}" '#cpu_percent' "$cpu" path "${PEXE[$pid]}" command_line "$(trunc "${PCMD[$pid]}" 200)")"
        fi
        CPU[$pid]=$cpu
    done
    for pid in "${!MINER[@]}"; do
        cpu="${CPU[$pid]:-0}"
        ev="$(proc_ev "$pid" "${PCOMM[$pid]}" "${PEXE[$pid]}" "${PCMD[$pid]}")"
        ev="${ev%\}},$(pcg_json_str matched):$(pcg_json_str "${MINER[$pid]}"),$(pcg_json_str cpu_percent):$cpu}"
        pcg_finding processes high "Crypto-miner running: ${PCOMM[$pid]} (PID $pid, ${cpu}% CPU)" \
            "Its name or arguments match crypto-mining software ('${MINER[$pid]}'). Hidden miners are the most common Linux malware: they burn your CPU and power for someone else. Fine only if you started mining yourself." \
            "Stop it: $REM --action stop-process --pid $pid; then find how it starts (check the persistence findings) and quarantine: $REM --action quarantine --path $(sq "${PEXE[$pid]% (deleted)}")" "$ev"
    done

    if [ ${#upgraded[@]} -gt 0 ]; then
        local items=() u
        for u in "${upgraded[@]:0:30}"; do items+=("$u"); done
        pcg_finding processes low "${#upgraded[@]} running $(plural ${#upgraded[@]} program) still use an old version that an update replaced" \
            "Their program file was replaced on disk (package update or rebuild) after they started, so they keep running the old code, including any security holes the update fixed. Harmless otherwise." \
            "Restart those programs, or reboot." "$(pcg_obj '#processes' "$(pcg_arr "${items[@]}")")"
    fi
    if [ "$unreadable" -gt 0 ] && ! pcg_is_root; then
        pcg_skip "program paths of $unreadable processes owned by other users (needs root: sudo bash scan.sh)"
    fi
}
declare -A CPU

# ================================================================ persistence
check_cron() {
    local f d label owned n=0
    if ! pcg_is_root; then
        if pcg_has crontab && crontab -l >"$PCG_WORK/crontab.user" 2>/dev/null; then
            cron_scan "$PCG_WORK/crontab.user" "your crontab ($CUR_USER)" 0 user 0
        fi
    fi
    for f in "$SR/etc/crontab" "$SR"/etc/cron.d/*; do
        [ -f "$f" ] || continue
        if [ ! -r "$f" ]; then pcg_skip "cron file ${f#"$SR"} (needs root)"; continue; fi
        owned=0
        pkg_owner "$f" >/dev/null && owned=1
        cron_scan "$f" "${f#"$SR"}" 1 file "$owned"
    done
    for d in "$SR"/var/spool/cron/crontabs "$SR"/var/spool/cron/tabs "$SR"/var/spool/cron; do
        [ -d "$d" ] || continue
        if [ ! -r "$d" ] || [ ! -x "$d" ]; then
            pcg_skip "per-user crontabs in ${d#"$SR"} (needs root)"
            continue
        fi
        for f in "$d"/*; do
            [ -f "$f" ] || continue
            if [ -r "$f" ]; then cron_scan "$f" "${f#"$SR"}" 0 file 0; else n=$((n + 1)); fi
        done
    done
    [ "$n" -gt 0 ] && pcg_skip "$n per-user crontab(s) of other users (needs root)"
    # run-parts folders: scripts, judged by content
    local per line t hit
    for per in hourly daily weekly monthly; do
        for f in "$SR/etc/cron.$per"/*; do
            [ -f "$f" ] && [ -r "$f" ] || continue
            case "${f##*/}" in .placeholder | *.dpkg-* | *.rpm*) continue ;; esac
            hit=0
            local pkg=""
            pkg="$(pkg_owner "$f" 2>/dev/null)" || pkg=""
            while IFS= read -r line || [ -n "$line" ]; do
                t="${line#"${line%%[![:space:]]*}"}"
                [ -z "$t" ] || [[ $t == \#* ]] && continue
                risk_of "$t"
                if [[ $RISK == strong\|* ]]; then
                    hit=1
                    if [ -n "$pkg" ]; then
                        # Vendor repo-setup scripts (Chrome, Edge, VS Code...) decode their signing key with base64.
                        pcg_finding persistence low "Script /etc/cron.$per/${f##*/} (from package $pkg) ${RISK#*|}" \
                            "It belongs to the installed package '$pkg'. Browser and editor packages ship scripts like this to keep their update source and signing key in place. Only a concern if the file was changed after install." \
                            "Check it matches the package: sudo dpkg --verify $pkg (Debian/Ubuntu) or sudo rpm -V $pkg (Fedora/RHEL); no output = unchanged." \
                            "$(pcg_obj file "$f" package "$pkg" line "$line")"
                    else
                        pcg_finding persistence high "Script /etc/cron.$per/${f##*/} ${RISK#*|}" \
                            "Scripts in /etc/cron.$per run automatically as root every ${per%ly}. This line ${RISK#*|}, which is rarely legitimate, and no installed package owns the script." \
                            "Quarantine the script (needs sudo): $REM --action quarantine --path $(sq "$f")" \
                            "$(pcg_obj file "$f" line "$line")"
                    fi
                    break
                fi
            done <"$f"
            pcg_inv_add autostarts "$(pcg_obj location "cron.$per" entry "${f##*/}" command "$f")"
            if [ $hit = 0 ] && [ -n "$PKG_TOOL" ] && ! pkg_owner "$f" >/dev/null; then
                pcg_finding persistence low "Script ${f#"$SR"} runs as root every ${per%ly} and is not from any package" \
                    "Distribution scripts here come from packages. A hand-made one is often an admin's backup job, but malware drops scripts here too. Check you know it." \
                    "Review it: less $(sq "$f"). If unknown: $REM --action quarantine --path $(sq "$f")$(sudo_note "$f")" "$(file_facts "$f")"
            fi
        done
    done
}

# cron_scan <file> <label> <has_user_field 0|1> <fixmode user|file> <package_owned 0|1>
cron_scan() {
    local f="$1" label="$2" uf="$3" fm="$4" owned="$5" line t sched cmd user a b c d e rest fix
    while IFS= read -r line || [ -n "$line" ]; do
        t="${line#"${line%%[![:space:]]*}"}"
        [ -z "$t" ] && continue
        [[ $t == \#* ]] && continue
        [[ $t =~ ^[A-Za-z_][A-Za-z0-9_]*[[:space:]]*= ]] && continue
        if [[ $t == @* ]]; then
            read -r sched rest <<<"$t"
        else
            read -r a b c d e rest <<<"$t"
            sched="$a $b $c $d $e"
        fi
        if [ "$uf" = 1 ]; then read -r user cmd <<<"$rest"; else user="$CUR_USER"; cmd="$rest"; fi
        [ -n "$cmd" ] || continue
        pcg_inv_add autostarts "$(pcg_obj location cron entry "$label" schedule "$sched" user "$user" command "$(trunc "$cmd" 300)")"
        assess_cmd "$cmd" $((1 - owned)) 0
        [ -n "$SEV" ] || continue
        if [ "$fm" = user ]; then fix="$REM --action remove-cron-line --line $(sq "$line")"
        else fix="$REM --action remove-cron-line --file $(sq "$f") --line $(sq "$line")$(sudo_note "$f")"; fi
        emit_assess persistence "Cron job in $label" "$fix" "$(pcg_obj file "$f" schedule "$sched" user "$user" command "$cmd" line "$line")"
    done <"$f"
}

check_units() {
    local -A enabled scope_of local_of seen flagged
    local d l name entry sc lo real f
    for d in "$SR/etc/systemd/system" "$SR/etc/systemd/user" "$CFG/systemd/user"; do
        [ -d "$d" ] || continue
        while IFS= read -r -d '' l; do
            name="${l##*/}"
            enabled[$name]=1
            [[ $name == *@*.* ]] && enabled["${name%%@*}@.${name##*.}"]=1
        done < <(find "$d" -mindepth 2 -maxdepth 2 -type l \( -path '*.wants/*' -o -path '*.requires/*' -o -path '*.upholds/*' \) -print0 2>/dev/null)
    done
    local -a files_local=() files_vendor=()
    for entry in "system|1|$SR/etc/systemd/system" "system|1|$SR/usr/local/lib/systemd/system" "system|0|$SR/usr/lib/systemd/system" \
        "system|0|$SR/lib/systemd/system" "user|1|$CFG/systemd/user" "user|1|$UHOME/.local/share/systemd/user" \
        "user|1|$SR/etc/systemd/user" "user|0|$SR/usr/lib/systemd/user"; do
        sc="${entry%%|*}"; lo="${entry#*|}"; lo="${lo%%|*}"; d="${entry#*|*|}"
        [ -d "$d" ] || continue
        real="$(readlink -f "$d")"
        [ -n "${seen[$real]:-}" ] && continue
        seen[$real]=1
        while IFS= read -r -d '' f; do
            if [ -L "$f" ]; then
                l="$(readlink -f "$f")"
                case "$l" in /dev/null | "$SR"/usr/lib/* | "$SR"/lib/* | /usr/lib/* | /lib/*) continue ;; esac
            fi
            scope_of[$f]="$sc"; local_of[$f]="$lo"
            if [ "$lo" = 1 ]; then files_local+=("$f"); else files_vendor+=("$f"); fi
        done < <(find "$d" -maxdepth 2 \( -name '*.wants' -o -name '*.requires' -o -name '*.upholds' \) -prune -o \
            \( -type f -o -type l \) \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' -o -path '*.d/*.conf' \) -print0 2>/dev/null)
    done

    local file rest key val unit en fix ev sname
    # local units: every Exec line, full judgement. Vendor units: only lines with risky words, strong patterns.
    _unit_lines() {
        if [ "$1" = local ]; then
            [ ${#files_local[@]} -gt 0 ] && grep -HZE '^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=' -- "${files_local[@]}" 2>/dev/null
        else
            [ ${#files_vendor[@]} -gt 0 ] && printf '%s\0' "${files_vendor[@]}" | xargs -0 grep -HZiE \
                '^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=.*(curl|wget|base64|/dev/tcp|nc[[:space:]]|ncat|socat|mkfifo|/tmp/|/var/tmp/|/dev/shm/|python|perl|echo)' -- 2>/dev/null
        fi
        return 0
    }
    local which
    for which in local vendor; do
        while IFS= read -r -d '' file && IFS= read -r rest; do
            key="$(ltrim "${rest%%=*}")"; key="${key%"${key##*[![:space:]]}"}"
            val="$(ltrim "${rest#*=}")"
            [ -n "$val" ] || continue
            sc="${scope_of[$file]:-system}"
            unit="${file##*/}"
            if [[ $file == *.d/*.conf ]]; then unit="${file%/*}"; unit="${unit##*/}"; unit="${unit%.d}"; fi
            [ "$sc" = user ] && val="${val//%h/$UHOME}"
            en=false; [ -n "${enabled[$unit]:-}" ] && en=true
            if [ "$which" = local ]; then
                [ "$key" = ExecStart ] && pcg_inv_add autostarts "$(pcg_obj location "systemd ($sc)" entry "$unit" command "$(trunc "$val" 300)" '#enabled' "$en" file "$file")"
                local miss=0
                [ "$key" = ExecStart ] && miss=1
                assess_cmd "$val" 1 "$miss"
            else
                assess_cmd "$val" 0 0
            fi
            [ -n "$SEV" ] || continue
            [ -n "${flagged[$unit|$REASON]:-}" ] && continue
            flagged[$unit|$REASON]=1; flagged[$unit]=1
            if [ "$sc" = user ]; then
                fix="$REM --action disable-unit --unit $(sq "$unit") --user-unit; then quarantine the unit file: $REM --action quarantine --path $(sq "$file")"
            else
                fix="$REM --action disable-unit --unit $(sq "$unit") (needs sudo: the user runs it in their own terminal); then quarantine the unit file: $REM --action quarantine --path $(sq "$file")"
            fi
            ev="$(pcg_obj unit "$unit" scope "$sc" file "$file" directive "$key" command "$val" '#enabled' "$en")"
            emit_assess persistence "Service '$unit' ($sc)" "$fix" "$ev"
        done < <(_unit_lines "$which")
    done
    unset -f _unit_lines

    # timers (inventory) and new, unpackaged local units
    for f in "${files_local[@]}"; do
        sname="${f##*/}"
        case "$sname" in
            *.timer)
                pcg_inv_add timers "$(pcg_obj unit "$sname" scope "${scope_of[$f]}" file "$f" schedule "$(grep -hE '^[[:space:]]*On[A-Za-z]+[[:space:]]*=' "$f" 2>/dev/null | tr '\n' ' ')")" ;;
        esac
    done
    while IFS= read -r -d '' f; do
        sname="${f##*/}"
        [ -n "${flagged[$sname]:-}" ] && continue
        [ -n "${local_of[$f]:-}" ] || continue
        pkg_owner "$f" >/dev/null && continue
        sc="${scope_of[$f]}"
        pcg_finding persistence low "New $sc service '$sname' was added in the last $DAYS days" \
            "New services are normal after installing software, but malware also adds one to survive reboots. Check that you recognise it." \
            "Review it: cat $(sq "$f"). If unknown: $REM --action disable-unit --unit $(sq "$sname")$([ "$sc" = user ] && printf ' --user-unit')" \
            "$(pcg_obj unit "$sname" scope "$sc" file "$f" '#enabled' "$([ -n "${enabled[$sname]:-}" ] && echo true || echo false)")"
    done < <(for f in "${files_local[@]}"; do case "$f" in *.service | *.timer) [ -f "$f" ] && printf '%s\0' "$f" ;; esac; done |
        xargs -0 -r -I{} find {} -maxdepth 0 -mtime -"$DAYS" -print0 2>/dev/null)
}

check_autostart() {
    local f sc exe line hidden fix ev disp
    for f in "$CFG"/autostart/*.desktop "$SR"/etc/xdg/autostart/*.desktop; do
        [ -f "$f" ] && [ -r "$f" ] || continue
        sc=system; [[ $f == "$CFG"/* ]] && sc=user
        exe=""; hidden=false
        while IFS= read -r line || [ -n "$line" ]; do
            case "$line" in
                Exec=*) [ -z "$exe" ] && exe="${line#Exec=}" ;;
                Hidden=true | Hidden=True | X-GNOME-Autostart-enabled=false) hidden=true ;;
            esac
        done <"$f"
        [ -n "$exe" ] || continue
        exe="${exe//%[fFuUdDnNickvm]/}"
        disp="${f##*/}"
        pcg_inv_add autostarts "$(pcg_obj location "xdg-autostart ($sc)" entry "$disp" command "$(trunc "$exe" 300)" '#disabled' "$hidden" file "$f")"
        if [ "$sc" = user ]; then assess_cmd "$exe" 1 1; else assess_cmd "$exe" 0 0; fi
        [ -n "$SEV" ] || continue
        fix="$REM --action disable-autostart --file $(sq "$f")"
        ev="$(pcg_obj file "$f" scope "$sc" exec "$exe" '#disabled' "$hidden")"
        emit_assess persistence "Login autostart '$disp' ($sc)" "$fix" "$ev"
    done
}

RC_FILES_USER=(.bashrc .bash_profile .bash_login .profile .bash_logout .zshrc .zprofile .zshenv .zlogin .xprofile .xsessionrc .xinitrc .config/fish/config.fish)
RC_FILES_SYS=(/etc/profile /etc/bash.bashrc /etc/bashrc /etc/zsh/zshrc /etc/zsh/zprofile /etc/zsh/zshenv /etc/zshrc /etc/zprofile /etc/environment)
rc_file_list() {
    local r
    for r in "${RC_FILES_USER[@]}"; do [ -f "$UHOME/$r" ] && printf '%s\n' "$UHOME/$r"; done
    for r in "${RC_FILES_SYS[@]}"; do [ -f "$SR$r" ] && printf '%s\n' "$SR$r"; done
    for r in "$SR"/etc/profile.d/*; do [ -f "$r" ] && printf '%s\n' "$r"; done
    return 0
}

check_shell_rc() {
    local f line t n fix ev disp sev val lib
    while IFS= read -r f; do
        [ -r "$f" ] || continue
        disp="${f#"$SR"}"; disp="${disp/#$UHOME/\~}"
        n=0
        while IFS= read -r line || [ -n "$line" ]; do
            n=$((n + 1))
            t="${line#"${line%%[![:space:]]*}"}"
            [ -z "$t" ] || [[ $t == \#* ]] && continue
            fix="$REM --action remove-profile-line --file $(sq "$f") --line $(sq "$line")$(sudo_note "$f")"
            ev="$(pcg_obj file "$f" '#line_number' "$n" line "$line")"
            # LD_PRELOAD makes every program load a library first: userland rootkit technique
            if [[ $t =~ $RX_LDPRE ]]; then
                val="${BASH_REMATCH[3]}"; val="${val//\"/}"; val="${val//\'/}"
                lib="${val%%:*}"
                sev=medium
                if [ -n "$lib" ]; then loc_class "$lib"; case "$LOC" in temp | hidden-system | home-hidden) sev=high ;; esac; fi
                pcg_finding persistence "$sev" "$disp sets LD_PRELOAD (forces a library into every program)" \
                    "LD_PRELOAD injects code into every program started from this shell or session. Userland rootkits and credential stealers use it; a few legitimate tools (e.g. old GTK theming hacks) did too." \
                    "$fix; then quarantine the library: $REM --action quarantine --path $(sq "$lib")" "$ev"
                continue
            fi
            # alias sudo=... that is not plain sudo: classic password theft
            if [[ $t =~ $RX_ALIAS_SUDO ]]; then
                val="${BASH_REMATCH[2]}"
                if [[ ! $val =~ $RX_PLAIN_SUDO ]]; then
                    pcg_finding persistence high "$disp redirects the 'sudo' command to something else" \
                        "An alias makes 'sudo' run a different program, which can capture your password the next time you type it. Malware and 'sudo phishing' scripts do exactly this." \
                        "$fix" "$ev"
                    continue
                fi
            fi
            risk_of "$t"
            case "$RISK" in
                strong\|*)
                    sev=high; [[ $t == alias[[:space:]]* ]] && sev=low
                    pcg_finding persistence "$sev" "$disp ${RISK#*|} every time a shell starts" \
                        "Shell startup files run on every login or terminal. This line ${RISK#*|}, a common way for malware to come back after you remove it." \
                        "$fix" "$ev" ;;
                "weak|runs something from a temporary folder")
                    [[ $t =~ ^(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*= ]] && continue
                    pcg_finding persistence medium "$disp runs something from a temporary folder when a shell starts" \
                        "Programs in /tmp, /var/tmp or /dev/shm are not installed software. Being started from a shell startup file is a persistence trick." \
                        "$fix" "$ev" ;;
            esac
        done <"$f"
    done < <(rc_file_list)
}

check_preload() {
    local f="$SR/etc/ld.so.preload" line t entries=() e
    if [ -f "$f" ]; then
        if [ ! -r "$f" ]; then pcg_skip "/etc/ld.so.preload exists but is not readable (needs root)"
        else
            while IFS= read -r line || [ -n "$line" ]; do
                t="$(ltrim "${line%%#*}")"
                [ -n "$t" ] && entries+=("$t")
            done <"$f"
            if [ ${#entries[@]} -gt 0 ]; then
                local fixes=""
                for e in "${entries[@]}"; do
                    fixes="$fixes $REM --action remove-profile-line --file $(sq "$f") --line $(sq "$e"); $REM --action quarantine --path $(sq "$e");"
                done
                pcg_finding persistence high "/etc/ld.so.preload forces $(plural ${#entries[@]} 'a library' "${#entries[@]} libraries") into every program" \
                    "Every program on the system loads these libraries first. This file is empty or missing on normal systems; it is the classic hiding place of Linux userland rootkits (they hide files, processes and connections from you)." \
                    "Needs sudo (the user runs it in their own terminal):$fixes then reboot and re-scan. Verify with: ldd /bin/ls" \
                    "$(pcg_obj file "$f" '#entries' "$(pcg_arr "${entries[@]}")")"
            fi
        fi
    fi
}

check_rc_local() {
    local f line t cmds=() fix
    for f in "$SR/etc/rc.local" "$SR/etc/rc.d/rc.local"; do
        [ -f "$f" ] && [ -r "$f" ] || continue
        [ -L "$f" ] && [ "$(readlink -f "$f")" = "$(readlink -f "$SR/etc/rc.local")" ] && [ "$f" != "$SR/etc/rc.local" ] && continue
        cmds=()
        while IFS= read -r line || [ -n "$line" ]; do
            t="${line#"${line%%[![:space:]]*}"}"
            [ -z "$t" ] || [[ $t == \#* ]] || [[ $t =~ ^exit[[:space:]]+0[[:space:]]*$ ]] && continue
            cmds+=("$line")
            assess_cmd "$t" 1 0
            if [ -n "$SEV" ]; then
                fix="$REM --action remove-profile-line --file $(sq "$f") --line $(sq "$line")$(sudo_note "$f")"
                emit_assess persistence "Boot script ${f#"$SR"}" "$fix" "$(pcg_obj file "$f" line "$line")"
            fi
        done <"$f"
        if [ ${#cmds[@]} -gt 0 ]; then
            pcg_inv_add autostarts "$(pcg_obj location rc.local entry "${f#"$SR"}" command "$(trunc "${cmds[*]}" 300)")"
            pcg_finding persistence low "${f#"$SR"} runs ${#cmds[@]} $(plural ${#cmds[@]} command) at every boot" \
                "rc.local is an old way to run commands as root at startup. Modern distributions leave it empty, so commands here were added by an admin or by malware." \
                "Review it: cat $(sq "$f")" "$(pcg_obj file "$f" '#commands' "$(pcg_arr "${cmds[@]:0:20}")")"
        fi
    done
}

check_initd() {
    local f line t hit
    [ -d "$SR/etc/init.d" ] || return 0
    while IFS= read -r -d '' f; do
        hit=0
        while IFS= read -r line || [ -n "$line" ]; do
            t="${line#"${line%%[![:space:]]*}"}"
            [ -z "$t" ] || [[ $t == \#* ]] && continue
            risk_of "$t"
            if [[ $RISK == strong\|* ]]; then
                hit=1
                pcg_finding persistence high "Boot script ${f#"$SR"} ${RISK#*|}" \
                    "init.d scripts run as root at boot. This line ${RISK#*|}, which is rarely legitimate." \
                    "Quarantine it (needs sudo): $REM --action quarantine --path $(sq "$f")" "$(pcg_obj file "$f" line "$line")"
                break
            fi
        done <"$f"
        [ $hit = 1 ] && continue
        pkg_owner "$f" >/dev/null && continue
        pcg_finding persistence medium "New boot script ${f#"$SR"} (changed in the last $DAYS days, not from a package)" \
            "init.d scripts start services as root at boot. One that no package installed and that changed recently was added by hand: an admin, an installer script, or malware." \
            "Review it: less $(sq "$f"). If unknown (needs sudo): $REM --action quarantine --path $(sq "$f")" "$(file_facts "$f")"
    done < <(find "$SR/etc/init.d" -maxdepth 1 -type f -mtime -"$DAYS" -print0 2>/dev/null)
}

check_udev() {
    local f line run d lo fix
    for d in "$SR/etc/udev/rules.d|1" "$SR/usr/lib/udev/rules.d|0" "$SR/lib/udev/rules.d|0"; do
        lo="${d##*|}"; d="${d%|*}"
        [ -d "$d" ] || continue
        [ "$lo" = 0 ] && [ "$(readlink -f "$d")" = "$(readlink -f "$SR/usr/lib/udev/rules.d")" ] && [ "$d" != "$SR/usr/lib/udev/rules.d" ] && continue
        for f in "$d"/*.rules; do
            [ -f "$f" ] && [ -r "$f" ] || continue
            while IFS= read -r line; do
                [[ $line =~ $RX_UDEV_RUN ]] || continue
                run="${BASH_REMATCH[3]}"
                assess_cmd "$run" "$lo" 0
                [ -n "$SEV" ] || continue
                [ "$lo" = 0 ] && [ "$KIND" != strong ] && [ "$KIND" != temp ] && continue
                fix="Remove the rule (needs sudo): $REM --action remove-profile-line --file $(sq "$f") --line $(sq "$line")"
                emit_assess persistence "udev rule ${f#"$SR"}" "$fix" "$(pcg_obj file "$f" line "$line" program "$run")"
            done <"$f"
        done
    done
}

check_kernel() {
    local taint=0 bits=() mods=() line name flags bad=0 strange=()
    if [ -r /proc/sys/kernel/tainted ]; then read -r taint </proc/sys/kernel/tainted 2>/dev/null; fi
    [[ $taint =~ ^[0-9]+$ ]] || taint=0
    if [ -r /proc/modules ]; then
        while IFS= read -r line; do
            name="${line%% *}"
            case "${name,,}" in
                diamorphine* | reptile* | suterusu* | adore* | knark* | kovid* | rootkit* | brokepkg* | nuk3gh0st* | bdvl* | khook*)
                    strange+=("$name") ;;
            esac
            if [[ $line =~ \(([A-Z]+)\)$ ]]; then
                flags="${BASH_REMATCH[1]}"
                mods+=("$name ($flags)")
            fi
        done </proc/modules
        pcg_inv_set kernel_modules "$(pcg_obj '#loaded' "$(wc -l </proc/modules | tr -d ' ')" '#tainted_value' "$taint" '#flagged_modules' "$(pcg_arr "${mods[@]:0:40}")")"
    fi
    if [ ${#strange[@]} -gt 0 ]; then
        pcg_finding persistence high "Kernel module with a known rootkit name is loaded: ${strange[*]}" \
            "These names belong to public Linux kernel rootkits, which hide files, processes and network connections from every tool on the system." \
            "Do not trust this system. Boot from a live USB to investigate, or reinstall. Ask an expert before deleting anything." \
            "$(pcg_obj '#modules' "$(pcg_arr "${strange[@]}")")"
    fi
    [ "$taint" -gt 0 ] || return 0
    (( taint & 1 )) && bits+=("proprietary module loaded (P)")
    (( taint & 2 )) && { bits+=("module force-loaded (F)"); bad=1; }
    (( taint & 8 )) && { bits+=("module force-unloaded (R)"); bad=1; }
    (( taint & 1024 )) && bits+=("staging driver (C)")
    (( taint & 4096 )) && bits+=("out-of-tree module (O)")
    (( taint & 8192 )) && bits+=("unsigned module (E)")
    (( taint & 128 )) && bits+=("kernel oops/crash happened (D)")
    (( taint & 512 )) && bits+=("kernel warning happened (W)")
    [ ${#bits[@]} -gt 0 ] || return 0
    local sev=low
    [ $bad = 1 ] && sev=medium
    pcg_finding persistence "$sev" "The kernel is 'tainted': ${bits[*]}" \
        "The kernel marks itself when code it cannot vouch for was loaded. Proprietary, out-of-tree or unsigned modules are normal for NVIDIA, VirtualBox, VMware, ZFS or DKMS drivers. Force-loaded/unloaded modules are unusual; kernel rootkits are out-of-tree modules too, so check that every module listed is one you installed." \
        "Review the modules marked in evidence (modinfo <name>). Unknown ones: ask an expert; do not remove drivers blindly." \
        "$(pcg_obj '#tainted' "$taint" '#reasons' "$(pcg_arr "${bits[@]}")" '#modules_with_flags' "$(pcg_arr "${mods[@]:0:40}")")"
}

check_at() {
    local id rest body line t
    for d in "$SR/var/spool/cron/atjobs" "$SR/var/spool/at"; do
        [ -d "$d" ] && { [ -r "$d" ] && [ -x "$d" ] || pcg_skip "at jobs in ${d#"$SR"} (needs root)"; }
    done
    pcg_has atq || return 0
    while read -r id rest; do
        [[ $id =~ ^[0-9]+$ ]] || continue
        body="$(at -c "$id" 2>/dev/null | tail -n 20)"
        pcg_inv_add autostarts "$(pcg_obj location at entry "job $id" command "$(trunc "$rest" 200)")"
        while IFS= read -r line; do
            t="${line#"${line%%[![:space:]]*}"}"
            [ -n "$t" ] || continue
            assess_cmd "$t" 1 0
            if [ -n "$SEV" ] && [ "$SEV" != low ]; then
                emit_assess persistence "Scheduled 'at' job $id" "Remove it: atrm $id" "$(pcg_obj job "$id" when "$rest" line "$line")"
                break
            fi
        done <<<"$body"
    done < <(atq 2>/dev/null)
}

check_persistence() {
    check_cron
    if pcg_has systemctl || [ -d "$SR/etc/systemd" ] || [ -d "$CFG/systemd" ]; then check_units; fi
    check_autostart
    check_shell_rc
    check_preload
    check_rc_local
    check_initd
    check_udev
    check_kernel
    check_at
}

# ================================================================ accounts
check_accounts() {
    local f="$SR/etc/passwd" name pw uid home shell login
    local -a users=()
    local -A LOGIN_SHELL
    if [ -r "$f" ]; then
        while IFS=: read -r name pw uid _ _ home shell; do
            [ -n "$name" ] || continue
            [[ $name == \#* ]] && continue
            case "$shell" in */nologin | */false | */sync | */halt | */shutdown | "") login=0 ;; *) login=1; LOGIN_SHELL[$name]=1 ;; esac
            if [ "$uid" = 0 ] && [ "$name" != root ]; then
                pcg_finding accounts high "Extra administrator account '$name' has UID 0 (same power as root)" \
                    "Only 'root' should have user ID 0. A second UID-0 account is a classic backdoor: it logs in with full control under a harmless-looking name." \
                    "Confirm nobody set it up on purpose, then lock it from a root terminal: sudo usermod -L -s /usr/sbin/nologin '$name' (or remove the line with sudo vipw)." \
                    "$(pcg_obj file "$f" user "$name" '#uid' "$uid" shell "$shell" home "$home")"
            fi
            if [ -z "$pw" ] && [ $login = 1 ]; then
                pcg_finding accounts high "Account '$name' has no password at all" \
                    "The password field in /etc/passwd is empty, so anyone can log in as '$name' without a password (locally, and over SSH if it allows empty passwords)." \
                    "Set a password or lock it: sudo passwd '$name'  or  sudo passwd -l '$name'" "$(pcg_obj file "$f" user "$name" '#uid' "$uid")"
            elif [ -n "$pw" ] && [ "$pw" != x ] && [[ $pw != [*!]* ]]; then
                pcg_finding accounts medium "Password hash for '$name' is stored in world-readable /etc/passwd" \
                    "Modern systems keep hashes in /etc/shadow, readable only by root. A hash in /etc/passwd can be copied and cracked offline by any user; it is sometimes how an attacker adds a backdoor user." \
                    "Move it to shadow: sudo pwconv (and check you know this account)." "$(pcg_obj file "$f" user "$name" '#uid' "$uid")"
            fi
            if [ $login = 1 ] && { [ "$uid" -ge 1000 ] 2>/dev/null || [ "$uid" = 0 ]; }; then
                users+=("$(pcg_obj name "$name" '#uid' "$uid" shell "$shell")")
            fi
        done <"$f"
        pcg_inv_set login_accounts "$(printf '%s\n' "${users[@]}" | pcg_arr_lines)"
    else
        pcg_skip "/etc/passwd is not readable"
    fi

    # admins = members of sudo / wheel / admin groups
    local grp members admins=()
    if [ -r "$SR/etc/group" ]; then
        while IFS=: read -r grp _ _ members; do
            case "$grp" in sudo | wheel | admin) [ -n "$members" ] && admins+=("$grp: $members") ;; esac
        done <"$SR/etc/group"
        pcg_inv_set admins "$(pcg_arr "${admins[@]}")"
    fi

    # shadow: empty passwords
    if [ -r "$SR/etc/shadow" ]; then
        while IFS=: read -r name pw _; do
            if [ -z "$pw" ] && [ -n "${LOGIN_SHELL[$name]:-}" ]; then
                pcg_finding accounts high "Account '$name' has an empty password" \
                    "/etc/shadow allows logging in as '$name' without any password." \
                    "Set a password or lock it: sudo passwd '$name'  or  sudo passwd -l '$name'" "$(pcg_obj user "$name")"
            fi
        done <"$SR/etc/shadow"
    elif [ -e "$SR/etc/shadow" ]; then
        pcg_skip "accounts with empty passwords in /etc/shadow (needs root)"
    fi

    # sudoers NOPASSWD ALL
    local sf unread=0 line t
    for sf in "$SR/etc/sudoers" "$SR"/etc/sudoers.d/*; do
        [ -f "$sf" ] || continue
        if [ ! -r "$sf" ]; then unread=$((unread + 1)); continue; fi
        while IFS= read -r line || [ -n "$line" ]; do
            t="${line#"${line%%[![:space:]]*}"}"
            [[ $t == \#include* || $t == @include* ]] && continue
            [[ $t == \#* ]] && continue
            if [[ $t =~ NOPASSWD:[[:space:]]*ALL[[:space:]]*$ ]]; then
                pcg_finding accounts medium "sudo rule lets '${t%%[[:space:]]*}' become root without a password" \
                    "Anything running as that user (including malware) can take full control silently. Cloud images and CI runners set this on purpose for their default user; on a personal machine it is unusual." \
                    "If you did not set it up: edit with sudo visudo -f $(sq "${sf#"$SR"}") and remove NOPASSWD." "$(pcg_obj file "$sf" line "$line")"
            fi
        done <"$sf"
    done
    [ "$unread" -gt 0 ] && pcg_skip "sudo rules in /etc/sudoers and /etc/sudoers.d (needs root)"

    # SSH authorized_keys (counts only, never key material)
    local -a homes=("$UHOME")
    [ "$UHOME" != "$SR/root" ] && homes+=("$SR/root")
    if pcg_is_root && [ -r "$f" ]; then
        while IFS=: read -r _ _ uid _ _ home _; do
            [ "$uid" -ge 1000 ] 2>/dev/null && [ -d "$SR$home" ] && [ "$SR$home" != "$UHOME" ] && homes+=("$SR$home")
        done <"$f"
    fi
    local h ak keys cmdk recent opt
    for h in "${homes[@]}"; do
        for ak in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
            [ -f "$ak" ] || continue
            if [ ! -r "$ak" ]; then
                [ "$h" = "$SR/root" ] && pcg_skip "root's SSH authorized_keys (needs root)"
                continue
            fi
            keys=0; cmdk=0
            while IFS= read -r line || [ -n "$line" ]; do
                t="${line#"${line%%[![:space:]]*}"}"
                [ -z "$t" ] || [[ $t == \#* ]] && continue
                keys=$((keys + 1))
                if [[ ! $t =~ $RX_KEYTYPE ]]; then
                    opt="${t%%[[:space:]]*}"
                    [[ $opt == *command=* ]] && cmdk=$((cmdk + 1))
                fi
            done <"$ak"
            recent=false
            [ -n "$(find "$ak" -maxdepth 0 -mtime -"$DAYS" 2>/dev/null)" ] && recent=true
            pcg_inv_add authorized_keys "$(pcg_obj file "$ak" '#keys' "$keys" '#with_forced_command' "$cmdk" '#changed_recently' "$recent")"
            if [ "$cmdk" -gt 0 ]; then
                pcg_finding accounts medium "$cmdk SSH $(plural "$cmdk" key) in ${ak#"$SR"} run a forced command" \
                    "A command= option runs a fixed program whenever that key logs in. Backup tools and git servers use it; attackers use it to hide a backdoor in an innocent-looking key." \
                    "Review the file: cat $(sq "$ak"). Remove keys you do not recognise (keep a copy first)." "$(pcg_obj file "$ak" '#keys' "$keys" '#with_forced_command' "$cmdk")"
            fi
            if [ "$recent" = true ] && [ "$keys" -gt 0 ]; then
                pcg_finding accounts medium "SSH login keys in ${ak#"$SR"} changed in the last $DAYS days ($keys $(plural "$keys" key))" \
                    "Each key in this file can log in to this account without a password. Attackers add their own key to keep access. Fine if you (or your cloud provider) just added one." \
                    "Check every key is yours: ssh-keygen -lf $(sq "$ak"). Remove unknown lines (keep a copy first)." "$(pcg_obj file "$ak" '#keys' "$keys" '#changed_recently' true)"
            fi
        done
    done
}

# ================================================================ network
collect_sockets() {
    [ -n "${SOCK_DONE:-}" ] && return 0
    SOCK_DONE=1
    SOCK_FILE="$PCG_WORK/sockets"
    : >"$SOCK_FILE"
    if pcg_has ss; then
        ss -tuanp 2>/dev/null | awk 'NR > 1 && ($1 == "tcp" || $1 == "udp") {
            pid = "-"; name = "-"; p = ""
            for (i = 7; i <= NF; i++) p = p $i
            if (match(p, /pid=[0-9]+/)) pid = substr(p, RSTART + 4, RLENGTH - 4)
            if (match(p, /\(\("[^"]*"/)) name = substr(p, RSTART + 3, RLENGTH - 4)
            print $1 "\t" $2 "\t" $5 "\t" $6 "\t" pid "\t" name }' >"$SOCK_FILE"
    elif pcg_has netstat; then
        netstat -tunap 2>/dev/null | awk '$1 ~ /^(tcp|udp)/ {
            proto = ($1 ~ /^tcp/) ? "tcp" : "udp"
            if (proto == "udp" && $6 !~ /^[A-Z_0-9]+$/) { st = "UNCONN"; pp = $6 } else { st = $6; pp = $7 }
            if (st == "ESTABLISHED") st = "ESTAB"
            pid = "-"; name = "-"
            if (pp ~ /^[0-9]+\//) { pid = pp; sub(/\/.*/, "", pid); name = pp; sub(/^[0-9]+\//, "", name) }
            print proto "\t" st "\t" $4 "\t" $5 "\t" pid "\t" name }' >"$SOCK_FILE"
    else
        pcg_skip "network connections (neither ss nor netstat is installed)"
    fi
}
EXPOSED_LISTENERS=0
count_exposed() {
    collect_sockets
    EXPOSED_LISTENERS="$(awk -F '\t' '($2 == "LISTEN") { a = $3; sub(/:[^:]*$/, "", a); gsub(/[][]/, "", a); sub(/%.*/, "", a)
        if (a !~ /^(127\.|::1$|::ffff:127\.)/) n++ } END { print n + 0 }' "$SOCK_FILE")"
}

check_network() {
    collect_sockets
    local proto state lcl peer pid pname exe path key n_unknown=0 n_ext=0 lv fix ev
    local -A flagged
    while IFS=$'\t' read -r proto state lcl peer pid pname; do
        [ "$pid" = - ] && pid=""
        [ "$pname" = - ] && pname=""
        exe=""
        [ -n "$pid" ] && exe="$(readlink "/proc/$pid/exe" 2>/dev/null)"
        path="${exe% (deleted)}"
        if [ "$state" = ESTAB ]; then
            split_addr "$peer"
            is_private_ip "$ADDR_HOST" && continue
            n_ext=$((n_ext + 1))
            [ $n_ext -le 150 ] && pcg_inv_add external_connections "$(pcg_obj process "${pname:-?}" '#pid' "${pid:-null}" remote "$peer" local "$lcl" proto "$proto" path "$exe")"
            [ -n "$exe" ] || continue
            key="c|$exe"
            [ -n "${flagged[$key]:-}" ] && continue
            loc_class "$path"
            lv=""
            if [ "$path" != "$exe" ]; then lv=high
            else case "$LOC" in temp | hidden-system) lv=high ;; home-hidden) lv=medium ;; esac; fi
            [ -n "$lv" ] || continue
            flagged[$key]=1
            pcg_finding network "$lv" "$(if [ "$path" != "$exe" ]; then printf 'Program whose file was deleted'; elif [ "$LOC" = home-hidden ]; then printf 'Program from a hidden folder'; else printf 'Program from a temporary or hidden folder'; fi) is talking to the internet: ${pname:-$path}" \
                "$exe (PID $pid) has a connection to $peer. Remote-control bots, miners and stealers look exactly like this: a program that is not installed software, running from a throw-away location, phoning home." \
                "$REM --action stop-process --pid $pid; then quarantine: $REM --action quarantine --path $(sq "$path")" \
                "$(pcg_obj '#pid' "$pid" process "$pname" path "$exe" remote "$peer" local "$lcl" proto "$proto")"
        elif [ "$state" = LISTEN ] || { [ "$state" = UNCONN ] && [ "$proto" = udp ]; }; then
            split_addr "$lcl"
            is_loopback "$ADDR_HOST" && continue
            pcg_inv_add listeners "$(pcg_obj proto "$proto" address "$lcl" process "$pname" '#pid' "${pid:-null}" path "$exe")"
            if [ -z "$exe" ]; then n_unknown=$((n_unknown + 1)); continue; fi
            key="l|$exe"
            [ -n "${flagged[$key]:-}" ] && continue
            flagged[$key]=1
            lv=""
            loc_class "$path"
            if [ "$path" != "$exe" ] || [ "$LOC" = temp ] || [ "$LOC" = hidden-system ]; then lv=high
            else
                local rc=0
                pkg_owner "$path" >/dev/null || rc=$?
            fi
            if [ -z "$lv" ] && [ "$rc" = 0 ]; then lv=""
            elif [ -z "$lv" ]; then
                case "$LOC" in
                    appimage) lv=low ;;
                    home | home-hidden)
                        if [[ $path =~ /(Steam|steam|spotify|Spotify|syncthing|discord|Discord|zoom|dropbox|\.dropbox-dist)/ ]]; then lv=low
                        elif [ "$proto" = udp ]; then lv=low; else lv=medium; fi ;;
                    *)
                        case "$path" in /usr/local/* | /opt/*) lv=low ;; *) if [ $rc = 2 ]; then lv=low; else lv=medium; fi ;; esac ;;
                esac
            fi
            [ -n "$lv" ] || continue
            fix="If you don't recognise it: $REM --action stop-process --pid $pid; then quarantine: $REM --action quarantine --path $(sq "$path")"
            ev="$(pcg_obj '#pid' "$pid" process "$pname" path "$exe" address "$lcl" proto "$proto" package "")"
            if [ "$lv" = high ]; then
                pcg_finding network high "Program from a temporary/hidden folder accepts network connections: ${pname:-$path}" \
                    "$exe listens on $lcl, so other machines can connect to it. A listener that runs from /tmp, a hidden folder or a deleted file is how backdoors and botnet agents look." "$fix" "$ev"
            else
                pcg_finding network "$lv" "Program not installed by the package manager accepts network connections: ${pname:-$path} ($proto $ADDR_PORT)" \
                    "$exe listens on $lcl, reachable from the network (not just this computer). Fine for a dev server, game or app you run on purpose; otherwise it could be a backdoor." "$fix" "$ev"
            fi
        fi
    done <"${SOCK_FILE:-/dev/null}"
    [ "$n_unknown" -gt 0 ] && ! pcg_is_root && pcg_skip "which programs own $n_unknown listening $(plural "$n_unknown" port) (needs root)"

    check_hosts
    check_dns
    check_proxy
}

HOSTS_BRAND_RX='(^|\.)(google\.[a-z.]+|googleapis\.com|gstatic\.com|youtube\.com|gmail\.com|microsoft\.com|microsoftonline\.com|windowsupdate\.com|live\.com|office\.com|outlook\.com|apple\.com|icloud\.com|amazon\.[a-z.]+|paypal\.(com|me)|facebook\.com|instagram\.com|whatsapp\.(com|net)|twitter\.com|x\.com|github\.com|githubusercontent\.com|gitlab\.com|binance\.com|coinbase\.com|kraken\.com|blockchain\.com|metamask\.io|ledger\.com|trezor\.io|exodus\.com|virustotal\.com|malwarebytes\.com|kaspersky\.[a-z]+|avast\.com|norton\.com|mcafee\.com|eset\.com|bitdefender\.[a-z]+|sophos\.com|clamav\.net|ubuntu\.com|canonical\.com|debian\.org|fedoraproject\.org|redhat\.com|archlinux\.org|opensuse\.org|snapcraft\.io|flathub\.org|launchpad\.net|mozilla\.(org|net)|firefox\.com|chase\.com|bankofamerica\.com|wellsfargo\.com|citi(bank)?\.com|hsbc\.[a-z.]+|barclays\.[a-z.]+|santander\.[a-z.]+|revolut\.com|wise\.com|stripe\.com|steamcommunity\.com|steampowered\.com|discord\.com|telegram\.org|signal\.org|dropbox\.com|openai\.com|chatgpt\.com|anthropic\.com|claude\.ai)$'
check_hosts() {
    local f="$SR/etc/hosts" line ip names nm hn hs entries=() bad=() all_std lnm
    [ -r "$f" ] || return 0
    hn="$(cat /proc/sys/kernel/hostname 2>/dev/null)"; hs="${hn%%.*}"
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%%#*}"
        read -r ip names <<<"$line"
        [ -n "$ip" ] && [ -n "$names" ] || continue
        read -r -a nmarr <<<"$names"
        [ "$ip" = 127.0.1.1 ] && continue
        all_std=1
        for nm in "${nmarr[@]}"; do
            case "${nm,,}" in
                localhost | localhost.localdomain | localhost4 | localhost4.localdomain4 | localhost6 | localhost6.localdomain6 | ip6-* | "${hn,,}" | "${hs,,}") ;;
                *) all_std=0 ;;
            esac
        done
        [ $all_std = 1 ] && continue
        entries+=("$ip $names")
        case "$ip" in 0.0.0.0 | 127.* | ::1 | :: | 0:0:0:0:0:0:0:0) continue ;; esac
        for nm in "${nmarr[@]}"; do
            lnm="${nm,,}"
            case "$lnm" in *.internal | *.local | *.lan | *.home | *.localdomain | *.test | *.localhost | *.invalid | *.example | *.arpa) continue ;; esac
            if [[ $lnm =~ $HOSTS_BRAND_RX || $lnm =~ $RX_BANK ]]; then bad+=("$ip $nm"); fi
        done
    done <"$f"
    [ ${#entries[@]} -gt 0 ] || return 0
    local sev=low
    [ ${#bad[@]} -gt 0 ] && sev=high
    pcg_finding network "$sev" "$(if [ $sev = high ]; then printf 'hosts file redirects %s to another server' "${bad[0]#* }"; else printf 'hosts file has %s custom %s' "${#entries[@]}" "$(plural ${#entries[@]} entry entries)"; fi)" \
        "/etc/hosts overrides DNS. Sending a bank, security, update or big-brand site to some other IP is a phishing/malware trick. Blocking lists (0.0.0.0 / 127.0.0.1) and your own dev names are fine." \
        "Edit it as root (keep a copy): sudo cp /etc/hosts /etc/hosts.bak && sudo nano /etc/hosts, then delete the unknown lines.$( [ ${#bad[@]} -gt 0 ] && printf ' Or: %s --action remove-profile-line --file %s --line <exact line> (with sudo)' "$REM" "$(sq "$f")")" \
        "$(pcg_obj file "$f" '#count' "${#entries[@]}" '#entries' "$(pcg_arr "${entries[@]:0:30}")" '#suspicious' "$(pcg_arr "${bad[@]}")")"
}

KNOWN_DNS=" 8.8.8.8 8.8.4.4 1.1.1.1 1.0.0.1 1.1.1.2 1.0.0.2 1.1.1.3 1.0.0.3 9.9.9.9 149.112.112.112 9.9.9.10 9.9.9.11 208.67.222.222 208.67.220.220 208.67.222.123 208.67.220.123 94.140.14.14 94.140.15.15 94.140.14.15 94.140.15.16 76.76.2.0 76.76.10.0 185.228.168.9 185.228.169.9 185.228.168.168 4.2.2.1 4.2.2.2 64.6.64.6 64.6.65.6 168.63.129.16 194.242.2.2 2001:4860:4860::8888 2001:4860:4860::8844 2606:4700:4700::1111 2606:4700:4700::1001 2620:fe::fe 2620:fe::9 2620:119:35::35 2620:119:53::53 2a10:50c0::ad1:ff 2a10:50c0::ad2:ff "
check_dns() {
    local -a ns=() unknown=()
    local k v line s
    if [ -r "$SR/etc/resolv.conf" ]; then
        while read -r k v _; do [ "$k" = nameserver ] && [ -n "$v" ] && ns+=("$v"); done <"$SR/etc/resolv.conf"
    fi
    if [ -z "$SR" ] && pcg_has resolvectl && printf '%s\n' "${ns[@]}" | grep -qE '^127\.0\.0\.5[34]$'; then
        while IFS= read -r line; do
            read -r -a _dl <<<"${line#*:}"
            for s in "${_dl[@]}"; do [[ $s =~ ^[0-9a-fA-F.:]+$ ]] && ns+=("$s"); done
        done < <(timeout 5 resolvectl dns 2>/dev/null)
    fi
    pcg_inv_set dns_servers "$(pcg_arr "${ns[@]}")"
    for s in "${ns[@]}"; do
        is_private_ip "$s" && continue
        case "$KNOWN_DNS" in *" $s "*) continue ;; esac
        unknown+=("$s")
    done
    if [ ${#unknown[@]} -gt 0 ]; then
        pcg_finding network low "DNS uses unfamiliar public server$(plural ${#unknown[@]} '' 's') ${unknown[*]}" \
            "Your DNS server decides where every web address goes. Malware swaps it for its own to redirect sites. Many ISPs, VPNs and companies run their own public resolvers, so this is only worth checking." \
            "Check who runs it (e.g. whois ${unknown[0]}). If unknown, set DNS back to automatic in your network settings." \
            "$(pcg_obj '#servers' "$(pcg_arr "${ns[@]}")" '#unfamiliar' "$(pcg_arr "${unknown[@]}")")"
    fi
}

check_proxy() {
    local f line t hits=() mode
    while IFS= read -r f; do
        [ -r "$f" ] || continue
        while IFS= read -r line || [ -n "$line" ]; do
            t="${line#"${line%%[![:space:]]*}"}"
            [[ $t == \#* ]] && continue
            if [[ ${t,,} =~ $RX_PROXY ]]; then hits+=("${f#"$SR"}: $line"); fi
        done <"$f"
    done < <(rc_file_list)
    if pcg_has gsettings && [ -z "$SR" ]; then
        mode="$(timeout 5 gsettings get org.gnome.system.proxy mode 2>/dev/null)"
        case "$mode" in *manual* | *auto*) hits+=("GNOME settings: proxy mode $mode") ;; esac
    fi
    [ ${#hits[@]} -gt 0 ] || return 0
    pcg_finding network medium "A web proxy is configured ($(plural ${#hits[@]} 'one place' "${#hits[@]} places"))" \
        "Programs send their web traffic through this proxy. Malware sets one to spy on or change traffic. Fine if your work/school network, a VPN app or a dev tool set it." \
        "Remove unknown proxy lines with $REM --action remove-profile-line --file <file> --line <exact line>, or turn the proxy off in Settings > Network." \
        "$(pcg_obj '#settings' "$(pcg_arr "${hits[@]}")")"
}

# ================================================================ files
DOUBLE_EXT_RX='\.(pdf|docx?|xlsx?|pptx?|odt|ods|odp|txt|rtf|csv|jpe?g|png|gif|bmp|webp|mp[34]|mkv|avi|mov|wav|zip|rar|7z|tar|gz|html?|invoice)[[:space:]]*\.(sh|bash|zsh|desktop|appimage|elf|run|bin|py|pl|exe|jar|com|scr|out|x86_64|amd64)$'
# Display;filename regex;official download domains;flag (noapp = no official Linux desktop app)
BRANDS=(
    "Zoom;(^|[^a-z])zoom([^a-z]|$);zoom.us zoom.com;"
    "Discord;discord;discord.com discordapp.net discordapp.com;"
    "Telegram;telegram;telegram.org;"
    "Signal;signal-desktop;signal.org;"
    "WhatsApp;whatsapp;whatsapp.com whatsapp.net;noapp"
    "Slack;(^|[^a-z])slack([^a-z]|$);slack.com slack-edge.com;"
    "Google Chrome;chrome;google.com googleapis.com;"
    "Firefox;firefox;mozilla.org mozilla.net;"
    "Brave;(^|[^a-z])brave([^a-z]|$);brave.com;"
    "Opera;(^|[^a-z])opera([^a-z]|$);opera.com;"
    "Microsoft Teams;(^|[^a-z])teams([^a-z]|$);microsoft.com;"
    "Skype;skype;skype.com microsoft.com;"
    "Spotify;spotify;spotify.com scdn.co;"
    "Steam;(^|[^a-z])steam([^a-z]|$);steampowered.com steamstatic.com;"
    "AnyDesk;anydesk;anydesk.com;"
    "TeamViewer;teamviewer;teamviewer.com;"
    "Ledger Live;ledger[-_ ]?live;ledger.com;"
    "Exodus;exodus;exodus.com;"
    "Trezor;trezor;trezor.io;"
    "MetaMask;metamask;metamask.io;noapp"
    "Electrum;electrum;electrum.org;"
    "Atomic Wallet;atomic[-_ ]?wallet;atomicwallet.io;"
    "ChatGPT;chatgpt|openai;openai.com chatgpt.com;noapp"
    "Claude;(^|[^a-z])claude([^a-z]|$)|anthropic;anthropic.com claude.ai claude.com;"
    "OBS Studio;obs[-_ ]?studio;obsproject.com;"
    "Minecraft;minecraft;minecraft.net mojang.com;"
    "Roblox;roblox;roblox.com;noapp"
    "NVIDIA;nvidia;nvidia.com;"
    "VLC;(^|[^a-z])vlc([^a-z]|$);videolan.org;"
    "NordVPN;nordvpn;nordvpn.com;"
    "Proton;proton(vpn|mail|pass)?[-_.];proton.me protonvpn.com;"
)
declare -A SEEN_FILE
INV_EXEC=0

# check_file <path> <ctx: downloads|desktop|temp|explicit> [temp_root]
check_file() {
    local f="$1" ctx="$2" troot="${3:-}" name lname kind ex=0 fix rel hidden=0 part b disp brx doms flag host d okd bname
    [ -n "${SEEN_FILE[$f]:-}" ] && return 0
    SEEN_FILE[$f]=1
    [ -f "$f" ] && [ -r "$f" ] || return 0
    name="${f##*/}"; lname="${name,,}"
    sniff "$f"; kind="$KIND_F"
    case "$lname" in *.desktop) kind=desktop ;; *.appimage) kind=appimage ;; esac
    [ -x "$f" ] && ex=1
    fix="$REM --action quarantine --path $(sq "$f")"
    disp="${f/#$UHOME/\~}"

    if [[ $name == *$'\xe2\x80\xae'* ]]; then
        pcg_finding files high "File name uses a hidden right-to-left character: $disp" \
            "The RTLO character reverses the text after it, so 'invoice[RTLO]hs.pdf' displays as 'invoicefdp.sh'. Only used to trick people." "$fix" "$(file_facts "$f")"
        return 0
    fi
    if [[ $lname =~ $DOUBLE_EXT_RX ]]; then
        pcg_finding files high "Double file extension: '$name'" \
            "It looks like a document or picture but is actually a program or script ($(printf '%s' "${lname##*.}")). Classic email/download trick to make you run it." "$fix" "$(file_facts "$f")"
        return 0
    fi
    if [ "$ctx" = temp ]; then
        rel="${f#"$troot"/}"
        IFS=/ read -r -a _parts <<<"$rel"
        for part in "${_parts[@]}"; do [[ $part == .* ]] && hidden=1; done
        if [ "$kind" = elf ] || { [ "$kind" = script ] && [ $ex = 1 ]; }; then
            add_exec_inv "$f" "$kind"
            if [ $hidden = 1 ] || { [ "$kind" = elf ] && [ "$troot" = /dev/shm ]; }; then
                pcg_finding files high "$(if [ "$kind" = elf ]; then printf 'Program'; else printf 'Script'; fi) hidden in ${troot}: $disp" \
                    "$(if [ $hidden = 1 ]; then printf 'A hidden (dot) name in a temporary folder'; else printf 'A program file in /dev/shm (shared memory)'; fi) is a favourite spot of Linux malware droppers and miners; normal software never stores programs there." "$fix" "$(file_facts "$f")"
            else
                pcg_finding files medium "$(if [ "$kind" = elf ]; then printf 'Program file'; else printf 'Executable script'; fi) in temporary folder $troot: $name" \
                    "Installers and build tools sometimes leave files here, but programs in /tmp, /var/tmp and /dev/shm are also how most Linux malware arrives. Check where it came from." "$fix" "$(file_facts "$f")"
            fi
        fi
        return 0
    fi

    # downloads / desktop / explicit
    if [ "$kind" = desktop ]; then
        local exec_line="" line
        while IFS= read -r line || [ -n "$line" ]; do case "$line" in Exec=*) exec_line="${line#Exec=}"; break ;; esac; done <"$f"
        [ -n "$exec_line" ] || return 0
        assess_cmd "$exec_line" 1 0
        local s="$SEV"
        if [ "$s" = high ] || [[ $exec_line =~ $RX_DESKTOP_RISK ]]; then s=high
        elif [ "$ctx" = desktop ]; then s="$SEV"; [ "$s" = low ] && s=""
        else s=medium; fi
        if [ -n "$s" ]; then
            pcg_finding files "$s" "Launcher file '$name' in $(if [ "$ctx" = desktop ]; then printf 'Desktop'; else _d="${f%/*}"; printf '%s' "${_d/#$UHOME/\~}"; fi) runs: $(trunc "$exec_line" 80)" \
                "A .desktop file is a clickable shortcut that runs any command it wants while showing a harmless name and icon. Phishing campaigns against Linux users send exactly these." \
                "$fix" "$(pcg_obj path "$f" exec "$exec_line")"
        fi
        add_exec_inv "$f" desktop
        return 0
    fi
    case "$lname" in *.sh | *.run | *.bin | *.py | *.pl) [ -z "$kind" ] && kind=script ;; esac
    if [ -z "$kind" ] && [ $ex = 1 ] && [ "$ctx" = explicit ]; then kind=executable; fi
    [ -n "$kind" ] || return 0
    add_exec_inv "$f" "$kind"
    if [ -u "$f" ] || [ -g "$f" ]; then
        loc_class "$f"
        if [ "$LOC" != system ]; then
            pcg_finding files high "SUID/SGID program outside system folders: $disp" \
                "This file runs with its owner's (often root's) rights for anyone who starts it. Outside /usr it is a classic way to keep root access." "$fix" "$(file_facts "$f")"
        fi
    fi
    # fake installers: brand names in executable downloads
    for b in "${BRANDS[@]}"; do
        IFS=';' read -r bname brx doms flag <<<"$b"
        [[ $lname =~ $brx ]] || continue
        get_origin "$f"
        host=""; okd=0
        if [ -n "$ORIGIN" ]; then
            host="$(url_host "$ORIGIN")"
            read -r -a _doms <<<"$doms"
            for d in "${_doms[@]}"; do if [ "$host" = "$d" ] || [[ $host == *".$d" ]]; then okd=1; fi; done
        fi
        if [ $okd = 1 ]; then break; fi
        local sev why ff
        if [ -n "$host" ] && [[ ! $host =~ $RX_CODEHOST ]]; then
            sev=high; why="It uses the $bname name but was downloaded from '$host', not from $bname's own site ($doms). Fake installers for popular apps are a top way malware spreads."
        elif [ "$flag" = noapp ]; then
            sev=medium; why="$bname does not publish an official Linux desktop app, so a Linux program with this name is either an unofficial wrapper or a fake."
        elif [ "$kind" = script ]; then
            sev=medium; why="Linux programs carry no signature, so the only checks are where it came from and its hash. A script named after $bname is a common fake-installer trick; the real app comes as .deb/.rpm, Flatpak, Snap or from $doms."
        else
            sev=low; why="Linux programs carry no signature, so check it came from $bname's official site ($doms) and compare the SHA-256 with the one published there (or run reputation.sh)."
        fi
        ff="$(file_facts "$f")"
        ff="${ff%\}},$(pcg_json_str downloaded_from):$(pcg_json_str "$ORIGIN")}"
        pcg_finding files "$sev" "'$name' claims to be $bname$( [ -n "$host" ] && printf ' (downloaded from %s)' "$host")" "$why" \
            "Check its origin and hash; if unsure, don't run it and quarantine: $fix" "$ff"
        break
    done
    if [ "$ctx" != explicit ]; then
        rel="${f#"$UHOME"/}"
        IFS=/ read -r -a _parts <<<"$rel"
        for part in "${_parts[@]}"; do [[ $part == .* ]] && hidden=1; done
        if [ $hidden = 1 ] && { [ "$kind" = elf ] || [ $ex = 1 ]; }; then
            pcg_finding files medium "Hidden program in ${ctx^}: $disp" \
                "A program with a hidden (dot) name or folder in $ctx is unusual; downloads you made yourself are not hidden." "$fix" "$(file_facts "$f")"
        fi
    fi
}

add_exec_inv() {
    [ "$INV_EXEC" -ge 100 ] && return 0
    INV_EXEC=$((INV_EXEC + 1))
    get_origin "$1"
    local facts
    facts="$(file_facts "$1")"
    pcg_inv_add recent_executables "${facts%\}},$(pcg_json_str name):$(pcg_json_str "${1##*/}"),$(pcg_json_str type):$(pcg_json_str "$2"),$(pcg_json_str downloaded_from):$(pcg_json_str "$ORIGIN")}"
}

scan_root() { # <dir> <ctx> <maxdepth> <recent 1|0> [temp_root]
    local d="$1" f
    [ -d "$d" ] || return 0
    local -a age=()
    [ "$4" = 1 ] && age=(-mtime -"$DAYS")
    while IFS= read -r -d '' f; do
        case "$f" in "$PCG_WORK"/*) continue ;; esac
        check_file "$f" "$2" "${5:-}"
    done < <(find "$d" -xdev -maxdepth "$3" \( -name node_modules -o -name .git -o -name 'systemd-private-*' -o -name 'snap-private-tmp' \) -prune -o -type f "${age[@]}" -print0 2>/dev/null)
}

check_files() {
    local dl dt d
    dl="$UHOME/Downloads"; dt="$UHOME/Desktop"
    if pcg_has xdg-user-dir && [ "$UHOME" = "$HOME" ]; then
        d="$(xdg-user-dir DOWNLOAD 2>/dev/null)"; [ -n "$d" ] && [ "$d" != "$HOME" ] && dl="$d"
        d="$(xdg-user-dir DESKTOP 2>/dev/null)"; [ -n "$d" ] && [ "$d" != "$HOME" ] && dt="$d"
    fi
    scan_root "$dl" downloads 2 1
    scan_root "$dt" desktop 1 1
    for d in /tmp /var/tmp /dev/shm; do scan_root "$d" temp 2 1 "$d"; done

    # SUID/SGID outside standard folders
    local root depth sev f
    for root in "/tmp|3" "/var/tmp|3" "/dev/shm|3" "$SR/home|4" "$SR/opt|4" "$UHOME|4"; do
        depth="${root##*|}"; root="${root%|*}"
        [ -d "$root" ] || continue
        [ "$root" = "$UHOME" ] && [[ $UHOME == "$SR/home/"* ]] && continue
        while IFS= read -r -d '' f; do
            [ -n "${SEEN_SUID[$f]:-}" ] && continue
            SEEN_SUID[$f]=1
            loc_class "$f"
            case "$LOC" in
                temp) sev=high ;;
                home | home-hidden) sev=high; [[ ${f##*/} == *sandbox* ]] && sev=medium ;;
                *) if pkg_owner "$f" >/dev/null; then continue; fi
                   sev=medium; [[ ${f##*/} == *sandbox* ]] && sev=low ;;
            esac
            pcg_finding files "$sev" "SUID/SGID program outside system folders: ${f/#$UHOME/\~}" \
                "This file runs with its owner's (often root's) rights for anyone who starts it. Outside /usr that is a classic way to keep or gain root access. Browser/Electron 'chrome-sandbox' helpers are the common harmless case." \
                "Quarantine it (needs sudo if root-owned): $REM --action quarantine --path $(sq "$f")" "$(file_facts "$f")"
        done < <(find "$root" -xdev -maxdepth "$depth" \( -name node_modules -o -name .cache -o -name .git \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print0 2>/dev/null)
    done

    # world-writable programs / folders in PATH
    local -A seenp
    local p ww=() wwd=()
    IFS=: read -r -a _pp <<<"$PATH"
    for p in "${_pp[@]}" /usr/local/bin /usr/local/sbin /usr/bin /usr/sbin /bin /sbin; do
        if [ -z "$p" ] || [ "$p" = . ]; then
            pcg_finding files low "Your PATH includes the current folder" \
                "With '.' (or an empty entry) in PATH, typing a command can run a same-named file from whatever folder you are in, e.g. a planted 'ls' in a download folder." \
                "Remove '.' / '::' from PATH in your shell startup file." "$(pcg_obj PATH "$PATH")"
            continue
        fi
        [[ $p == /* ]] && [ -d "$p" ] || continue
        [ -n "${seenp[$p]:-}" ] && continue
        seenp[$p]=1
        [ -n "$(find "$p" -maxdepth 0 -perm -0002 ! -perm -1000 2>/dev/null)" ] && wwd+=("$p")
        while IFS= read -r -d '' f; do ww+=("$f"); done < <(find "$p" -maxdepth 1 -type f -perm -0002 -print0 2>/dev/null)
    done
    if [ ${#wwd[@]} -gt 0 ]; then
        pcg_finding files medium "Folder in your PATH is writable by every user: ${wwd[0]}" \
            "Any user or program could drop a fake 'sudo' or 'ls' there and it would run instead of the real one." \
            "Fix permissions: sudo chmod o-w $(sq "${wwd[0]}")" "$(pcg_obj '#folders' "$(pcg_arr "${wwd[@]}")")"
    fi
    if [ ${#ww[@]} -gt 0 ]; then
        pcg_finding files medium "${#ww[@]} $(plural ${#ww[@]} program) in PATH folders can be changed by any user" \
            "World-writable programs can be replaced by anyone, so the next person who runs them (maybe root) runs attacker code." \
            "Fix permissions: sudo chmod o-w <file> for each file listed." "$(pcg_obj '#files' "$(pcg_arr "${ww[@]:0:30}")")"
    fi
}
declare -A SEEN_SUID

check_paths() {
    local p
    for p in "${PATHS[@]}"; do
        if [ -d "$p" ]; then scan_root "$p" explicit 10 0
        elif [ -f "$p" ]; then check_file "$p" explicit
        else pcg_skip "path not found: $p"; fi
    done
}

# ================================================================ browser
CHROMIUM_STORE_RX='clients2\.google\.com|edge\.microsoft\.com|extension-updates\.opera\.com|brave\.com|vivaldi\.com'
RISKY_PERMS=(debugger nativeMessaging proxy management webRequestBlocking cookies clipboardRead desktopCapture)
GOOD_SEARCH_RX='(^|\.)(google\.[a-z.]+|bing\.com|duckduckgo\.com|yahoo\.[a-z.]+|ecosia\.org|startpage\.com|brave\.com|qwant\.com|yandex\.[a-z.]+|ya\.ru|baidu\.com|naver\.com|kagi\.com|mojeek\.com|perplexity\.ai|you\.com|wikipedia\.org|swisscows\.com|presearch\.com|metager\.org|ask\.com|aol\.com|seznam\.cz|daum\.net|sogou\.com|so\.com|chatgpt\.com|startpage\.nl|searx[a-z.]*|mullvad\.net)$'

ext_name() { # <version dir> <raw name> -> resolved name (__MSG_x__ from _locales)
    local vd="$1" n="$2" key loc mf msgs
    if [[ $n =~ ^__MSG_([A-Za-z0-9_@.-]+)__$ ]]; then
        key="${BASH_REMATCH[1]}"
        mf="$(tr -d '\r\n' <"$vd/manifest.json" 2>/dev/null)"
        loc=en
        jget loc "$mf" default_locale; [ -n "$loc" ] || loc=en
        local lf
        for lf in "$vd/_locales/$loc/messages.json" "$vd/_locales/en/messages.json" "$vd/_locales/en_US/messages.json"; do
            [ -r "$lf" ] || continue
            msgs="$(tr -d '\r\n' <"$lf")"
            shopt -s nocasematch
            local mrx="\"$key\"[[:space:]]*:[[:space:]]*\{[^}]*\"message\"[[:space:]]*:[[:space:]]*\"([^\"]*)\""
            if [[ $msgs =~ $mrx ]]; then
                n="${BASH_REMATCH[1]}"; shopt -u nocasematch; break
            fi
            shopt -u nocasematch
        done
    fi
    printf '%s' "$n"
}

check_chromium() {
    local entry br root prof ed vd mf name ver upd allsites risky p fromstore sev e
    for entry in "Chrome|$CFG/google-chrome" "Chrome Beta|$CFG/google-chrome-beta" "Chrome Dev|$CFG/google-chrome-unstable" \
        "Chromium|$CFG/chromium" "Chromium (snap)|$UHOME/snap/chromium/common/chromium" "Chromium (flatpak)|$UHOME/.var/app/org.chromium.Chromium/config/chromium" \
        "Chrome (flatpak)|$UHOME/.var/app/com.google.Chrome/config/google-chrome" "Edge|$CFG/microsoft-edge" "Edge Beta|$CFG/microsoft-edge-beta" \
        "Edge Dev|$CFG/microsoft-edge-dev" "Edge (flatpak)|$UHOME/.var/app/com.microsoft.Edge/config/microsoft-edge" \
        "Brave|$CFG/BraveSoftware/Brave-Browser" "Brave (flatpak)|$UHOME/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser" \
        "Vivaldi|$CFG/vivaldi" "Opera|$CFG/opera"; do
        br="${entry%%|*}"; root="${entry#*|}"
        [ -d "$root" ] || continue
        for prof in "$root" "$root"/*/; do
            prof="${prof%/}"
            [ -d "$prof/Extensions" ] || [ -f "$prof/Preferences" ] || continue
            case "${prof##*/}" in "System Profile" | "Guest Profile") continue ;; esac
            for ed in "$prof"/Extensions/*/; do
                ed="${ed%/}"
                [ -d "$ed" ] || continue
                [ "${ed##*/}" = Temp ] && continue
                vd=""
                for p in "$ed"/*/; do [ -f "${p}manifest.json" ] && vd="${p%/}"; done
                [ -n "$vd" ] || continue
                mf="$(tr -d '\r\n' <"$vd/manifest.json" 2>/dev/null)"
                name=""; ver=""; upd=""
                jget name "$mf" name; jget ver "$mf" version; jget upd "$mf" update_url
                name="$(ext_name "$vd" "$name")"
                allsites=false
                [[ $mf =~ $RX_ALLURLS ]] && allsites=true
                risky=()
                for p in "${RISKY_PERMS[@]}"; do local prx="\"$p\"[[:space:]]*[],]"; [[ $mf =~ $prx ]] && risky+=("$p"); done
                fromstore=false
                [[ $upd =~ $CHROMIUM_STORE_RX ]] && fromstore=true
                e="$(pcg_obj browser "$br" profile "${prof##*/}" id "${ed##*/}" name "$name" version "$ver" '#from_store' "$fromstore" \
                    '#all_sites' "$allsites" '#risky_permissions' "$(pcg_arr "${risky[@]}")" update_url "$upd" folder "$vd")"
                pcg_inv_add browser_extensions "$e"
                if [ "$fromstore" = false ]; then
                    sev=medium
                    { [ "$allsites" = true ] || [ ${#risky[@]} -gt 0 ]; } && sev=high
                    pcg_finding browser "$sev" "$br extension '$name' was not installed from the official store" \
                        "Sideloaded extensions skip store review. Adware and session/crypto stealers install themselves this way.$( [ "$sev" = high ] && printf ' This one can read all websites or has powerful permissions.')" \
                        "Remove it in $br > Extensions (id ${ed##*/}). To keep a copy: $REM --action quarantine --path $(sq "$ed")" "$e"
                elif [ "$allsites" = true ] && printf '%s\n' "${risky[@]}" | grep -qE '^(debugger|nativeMessaging|proxy|management)$'; then
                    pcg_finding browser low "$br extension '$name' can read all sites and has powerful permissions" \
                        "Permissions: ${risky[*]}. Fine for well-known tools (password managers, ad blockers); worth checking for anything you don't recognise." \
                        "Remove it in $br > Extensions if unknown." "$e"
                fi
            done
            [ -f "$prof/Preferences" ] && check_chromium_prefs "$br" "$prof"
        done
    done
}

check_chromium_prefs() {
    local br="$1" prof="$2" pf="$2/Preferences" hp su sd u host bad=()
    hp="$(grep -o '"homepage":"[^"]*"' "$pf" 2>/dev/null | head -n 1 | sed 's/^"homepage":"//; s/"$//')"
    su="$(grep -o '"startup_urls":\[[^]]*\]' "$pf" 2>/dev/null | head -n 1 | sed 's/^"startup_urls":\[//; s/\]$//' | tr ',' '\n' | tr -d '"')"
    sd="$(grep -o '"default_search_provider_data":{"template_url_data":{[^}]*}' "$pf" 2>/dev/null | grep -o '"url":"[^"]*"' | head -n 1 | sed 's/^"url":"//; s/"$//')"
    [ -n "$hp$su$sd" ] || return 0
    pcg_inv_add browser_start_pages "$(pcg_obj browser "$br" profile "${prof##*/}" homepage "$hp" startup_urls "$su" search_url "$sd")"
    if [ -n "$sd" ]; then
        host="$(url_host "$sd")"
        if [ -n "$host" ] && [[ $host != *"{"* ]] && [[ ! $host =~ $GOOD_SEARCH_RX ]] && ! is_private_ip "$host"; then
            pcg_finding browser medium "$br search engine was changed to an unusual site: $host" \
                "Search hijackers (adware) replace your search engine to show their ads and track what you search. Fine if you chose it." \
                "In $br > Settings > Search engine, pick a known engine and delete '$host'. Then check the extensions list for what changed it." \
                "$(pcg_obj browser "$br" profile "${prof##*/}" search_url "$sd")"
        fi
    fi
    local -a urls=("$hp")
    while IFS= read -r u; do urls+=("$u"); done <<<"$su"
    for u in "${urls[@]}"; do
        [ -n "$u" ] || continue
        host="$(url_host "$u")"
        [ -n "$host" ] || continue
        [[ $host =~ $GOOD_SEARCH_RX ]] && continue
        [[ $host =~ $RX_SEARCHY ]] && bad+=("$u")
    done
    if [ ${#bad[@]} -gt 0 ]; then
        pcg_finding browser medium "$br opens a search-style start page you may not have chosen: $(url_host "${bad[0]}")" \
            "Browser hijackers set a 'search' start page full of ads. Fine if you picked it yourself." \
            "In $br > Settings > On startup and Appearance > Home button, set your own pages; then review extensions." \
            "$(pcg_obj browser "$br" profile "${prof##*/}" '#urls' "$(pcg_arr "${bad[@]}")")"
    fi
}

check_firefox() {
    local root pdir ej line typ loc sig act name ver src id e sev
    for root in "$UHOME/.mozilla/firefox" "$UHOME/snap/firefox/common/.mozilla/firefox" "$UHOME/.var/app/org.mozilla.firefox/.mozilla/firefox" "$UHOME/.librewolf"; do
        [ -d "$root" ] || continue
        for ej in "$root"/*/extensions.json; do
            [ -r "$ej" ] || continue
            pdir="${ej%/extensions.json}"
            while IFS= read -r line; do
                [[ $line =~ $RX_FFID ]] || continue
                id="${BASH_REMATCH[1]}"
                typ=""; loc=""; sig=""; act=""; name=""; ver=""; src=""
                jget typ "$line" type
                [ "$typ" = extension ] || continue
                jget loc "$line" location
                case "$loc" in app-builtin* | app-system-defaults | app-system-addons | app-temporary) continue ;; esac
                [[ $line =~ $RX_FFSIG ]] && sig="${BASH_REMATCH[1]}"
                [[ $line =~ $RX_FFACT ]] && act="${BASH_REMATCH[1]}"
                jget name "$line" name; jget ver "$line" version; jget src "$line" sourceURI
                e="$(pcg_obj browser Firefox profile "${pdir##*/}" id "$id" name "${name:-$id}" version "$ver" location "$loc" \
                    '#signed_state' "${sig:-null}" '#active' "${act:-null}" '#from_store' "$([[ $src == *addons.mozilla.org* ]] && echo true || echo false)")"
                pcg_inv_add browser_extensions "$e"
                if [ -n "$sig" ] && [ "$sig" -lt 2 ]; then
                    sev=high; [ "$loc" != app-profile ] && sev=medium
                    pcg_finding browser "$sev" "Firefox extension '${name:-$id}' is not signed by Mozilla" \
                        "Normal Firefox refuses unsigned extensions; one being present means signature checks were bypassed or turned off (developer builds), or it was placed there by software with system access." \
                        "Remove it in Firefox > Add-ons and themes (id $id)." "$e"
                fi
            done < <(sed 's/{"id":"[^"]*","syncGUID"/\n&/g' "$ej" 2>/dev/null)
            check_firefox_prefs "$pdir"
        done
    done
}

check_firefox_prefs() {
    local pd="$1" f line hits=() ptype=""
    for f in "$pd/prefs.js" "$pd/user.js"; do
        [ -r "$f" ] || continue
        while IFS= read -r line; do
            case "$line" in
                *'"network.proxy.type"'*) [[ $line =~ ,[[:space:]]*([0-9]+) ]] && ptype="${BASH_REMATCH[1]}" ;;
                *'"network.proxy.http"'* | *'"network.proxy.autoconfig_url"'* | *'"network.proxy.socks"'*) hits+=("${f##*/}: $line") ;;
                *'"browser.startup.homepage"'*)
                    if [[ $line =~ $RX_QURL ]]; then
                        local h; h="$(url_host "${BASH_REMATCH[1]}")"
                        if [[ ! $h =~ $GOOD_SEARCH_RX ]] && [[ $h =~ $RX_SEARCHY ]]; then
                            pcg_finding browser medium "Firefox start page is a search-style site you may not have chosen: $h" \
                                "Browser hijackers set a 'search' home page full of ads. Fine if you picked it." \
                                "Firefox > Settings > Home: set your own page$( [ "${f##*/}" = user.js ] && printf '; also remove the line from %s (it re-applies the setting at every start)' "$(sq "$f")")." \
                                "$(pcg_obj file "$f" line "$line")"
                        fi
                    fi ;;
            esac
        done <"$f"
    done
    if [ "$ptype" = 1 ] || [ "$ptype" = 2 ]; then
        pcg_finding browser medium "Firefox sends its traffic through a proxy" \
            "Malware sets a proxy to read or change your web traffic. Fine if your work/school or a privacy tool set it." \
            "Firefox > Settings > Network Settings: choose 'No proxy' or 'Use system proxy' unless you know this one." \
            "$(pcg_obj profile "${pd##*/}" '#proxy_type' "$ptype" '#settings' "$(pcg_arr "${hits[@]}")")"
    fi
}

check_browser_policies() {
    local f t keys=() high=0 b
    local -a files=()
    for b in "$SR"/etc/opt/chrome/policies/managed/*.json "$SR"/etc/chromium/policies/managed/*.json "$SR"/etc/chromium-browser/policies/managed/*.json \
        "$SR"/etc/opt/edge/policies/managed/*.json "$SR"/etc/brave/policies/managed/*.json "$SR"/etc/opt/brave/policies/managed/*.json \
        "$SR"/etc/firefox/policies/policies.json "$SR"/usr/lib/firefox/distribution/policies.json "$SR"/usr/lib64/firefox/distribution/policies.json \
        "$SR"/usr/lib/firefox-esr/distribution/policies.json "$SR"/opt/firefox/distribution/policies.json; do
        [ -f "$b" ] && files+=("$b")
    done
    for f in "${files[@]}"; do
        [ -r "$f" ] || { pcg_skip "browser policy file ${f#"$SR"} (not readable)"; continue; }
        t="$(tr -d '\r\n' <"$f")"
        keys=(); high=0
        [[ $t =~ $RX_POL_FORCE ]] && { keys+=(ExtensionInstallForcelist); high=1; }
        [[ $t =~ $RX_POL_FORCE2 ]] && { keys+=("ExtensionSettings (forced install)"); high=1; }
        [[ $t =~ $RX_POL_FFINST ]] && { keys+=("Extensions.Install"); high=1; }
        [[ $t =~ $RX_POL_PROXY ]] && { keys+=("${BASH_REMATCH[1]}"); high=1; }
        [[ $t =~ $RX_POL_HOME ]] && keys+=("${BASH_REMATCH[1]}")
        [[ $t =~ $RX_POL_SEARCH ]] && keys+=("${BASH_REMATCH[1]}")
        pcg_inv_add browser_policies "$(pcg_obj file "$f" '#forced' "$(pcg_arr "${keys[@]}")")"
        [ ${#keys[@]} -gt 0 ] || continue
        local sev=medium
        [ $high = 1 ] && sev=high
        pcg_finding browser "$sev" "Browser settings are forced by a system policy: ${keys[*]}" \
            "Policy files in ${f#"$SR"} force extensions, proxy, home page or search for every user and cannot be changed in the browser. Normal on work-managed machines; on a home computer, adware and malware use it so you cannot remove them." \
            "If this machine is not managed by work/school, review the file and move it away (needs sudo): $REM --action quarantine --path $(sq "$f")" \
            "$(pcg_obj file "$f" '#forced' "$(pcg_arr "${keys[@]}")")"
    done
}

check_load_extension() {
    local f pid cmd d sev line
    while IFS= read -r f; do
        pid="${f#/proc/}"; pid="${pid%/cmdline}"
        cmd="$(tr '\0' ' ' 2>/dev/null <"$f")"
        [[ $cmd =~ --load-extension=([^[:space:]]+) ]] || continue
        d="${BASH_REMATCH[1]}"
        loc_class "${d%%,*}"
        sev=medium; case "$LOC" in temp | hidden-system | home-hidden) sev=high ;; esac
        pcg_finding browser "$sev" "A browser is running with an extra extension loaded from $(trunc "$d" 80)" \
            "--load-extension adds an extension that never appears in the store and is not reviewed. Automation tools (Playwright, Puppeteer) and extension developers use it; adware and stealers relaunch your browser with it." \
            "If you are not developing extensions: $REM --action stop-process --pid $pid, then quarantine the folder: $REM --action quarantine --path $(sq "${d%%,*}")" \
            "$(pcg_obj '#pid' "$pid" command_line "$(trunc "$cmd" 500)" folder "$d")"
    done < <(grep -l -a -- '--load-extension' /proc/[0-9]*/cmdline 2>/dev/null)
    for f in "$UHOME"/.local/share/applications/*.desktop "$UHOME"/Desktop/*.desktop; do
        [ -f "$f" ] || continue
        line="$(grep -m1 -E '^Exec=.*--load-extension' "$f" 2>/dev/null)" || continue
        pcg_finding browser high "Browser shortcut '${f##*/}' loads a hidden extension" \
            "This menu/desktop shortcut starts the browser with --load-extension, adding an unreviewed extension every time you open it. A known adware/stealer trick." \
            "$REM --action quarantine --path $(sq "$f")" "$(pcg_obj file "$f" line "$line")"
    done
}

check_browser() {
    check_chromium
    check_firefox
    check_browser_policies
    check_load_extension
}

# ================================================================ hardening
check_hardening() {
    local fw="unknown" fwname="" v
    # firewall
    if [ -r "$SR/etc/ufw/ufw.conf" ]; then
        if grep -qiE '^[[:space:]]*ENABLED[[:space:]]*=[[:space:]]*yes' "$SR/etc/ufw/ufw.conf"; then fw=on; fwname=ufw; else fw=off; fwname="ufw (installed, turned off)"; fi
    fi
    if [ "$fw" != on ] && [ -z "$SR" ] && pcg_has systemctl; then
        if systemctl is-active --quiet firewalld 2>/dev/null; then fw=on; fwname=firewalld
        elif systemctl is-active --quiet nftables 2>/dev/null && grep -qs 'hook input' /etc/nftables.conf; then fw=on; fwname=nftables
        elif [ "$fw" = unknown ] && { pcg_has firewall-cmd || [ -f /etc/nftables.conf ]; }; then fw=off; fi
    fi
    if [ "$fw" != on ] && [ -z "$SR" ] && pcg_is_root; then
        if pcg_has nft && nft list ruleset 2>/dev/null | grep -q 'hook input'; then fw=on; fwname="nftables rules"
        elif pcg_has iptables && iptables -S INPUT 2>/dev/null | grep -qvE '^-P INPUT ACCEPT$'; then fw=on; fwname="iptables rules"
        elif [ "$fw" = unknown ]; then fw=off; fi
    fi
    count_exposed
    if [ "$fw" = off ]; then
        local sev=low
        [ "$EXPOSED_LISTENERS" -gt 0 ] && sev=medium
        pcg_finding hardening "$sev" "No firewall seems to be active${fwname:+ ($fwname)}" \
            "Without a firewall, any service listening on the network ($EXPOSED_LISTENERS open TCP port(s) now) can be reached by other devices on the same Wi-Fi/LAN.$(pcg_is_root || printf ' Raw nftables/iptables rules (e.g. from Docker) could not be read without root.')" \
            "Ubuntu/Debian: sudo ufw enable (allow ssh first if you use it: sudo ufw allow ssh). Fedora/RHEL: sudo systemctl enable --now firewalld." \
            "$(pcg_obj firewall "${fwname:-none found}" '#exposed_tcp_listeners' "$EXPOSED_LISTENERS")"
    elif [ "$fw" = unknown ] && ! pcg_is_root; then
        pcg_skip "firewall state (no ufw/firewalld found; raw nftables/iptables rules need root)"
    fi

    # automatic updates
    local au="unknown" distro_id=""
    distro_id="$(osr_get ID) $(osr_get ID_LIKE)"
    if [ -d "$SR/etc/apt" ]; then
        if grep -rhsE '^[[:space:]]*APT::Periodic::Unattended-Upgrade[[:space:]]+"(1|true)"' "$SR/etc/apt/apt.conf.d/" >/dev/null && [ -x "$SR/usr/bin/unattended-upgrade" ]; then au=on; else au=off; fi
    elif [[ $distro_id =~ (fedora|rhel|centos|rocky|alma) ]]; then
        au=off
        compgen -G "$SR/etc/systemd/system/timers.target.wants/dnf*-automatic*.timer" >/dev/null && au=on
        if [ "$au" = off ] && [ -z "$SR" ] && pcg_has gsettings; then
            [ "$(timeout 5 gsettings get org.gnome.software download-updates 2>/dev/null)" = true ] && au="on (GNOME Software)"
        fi
    elif [[ $distro_id =~ (suse) ]]; then
        au=off
        compgen -G "$SR/etc/systemd/system/timers.target.wants/*zypper*" >/dev/null && au=on
    elif [[ $distro_id =~ (arch) ]]; then
        au="manual (Arch: update with pacman -Syu)"
    fi
    if [ "$au" = off ]; then
        pcg_finding hardening low "Automatic security updates are not turned on" \
            "Security fixes only help once installed. Without automatic updates, holes stay open until you remember to update." \
            "Debian/Ubuntu: sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades. Fedora: sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer." \
            "$(pcg_obj auto_updates "$au")"
    fi

    # pending security updates (apt only: cached lists, no network)
    local pend="" sec=""
    if [ -z "$SR" ] && pcg_has apt; then
        local lst
        lst="$(timeout 30 apt list --upgradable 2>/dev/null | grep '/')"
        pend="$(printf '%s' "$lst" | grep -c .)"
        sec="$(printf '%s\n' "$lst" | grep -c -- '-security')"
        if [ "$sec" -gt 0 ]; then
            pcg_finding hardening medium "$sec security $(plural "$sec" update) waiting to be installed" \
                "These packages have published fixes for known security holes that are not installed yet (based on the last package-list refresh)." \
                "sudo apt update && sudo apt upgrade" "$(pcg_obj '#pending' "$pend" '#security' "$sec")"
        fi
    fi

    # SSH server
    local sshd_on=0 cfg="$SR/etc/ssh/sshd_config"
    collect_sockets
    if awk -F '\t' '$2 == "LISTEN" && $3 ~ /:22$/ && $3 !~ /^(127\.|\[::1\])/ { f = 1 } END { exit !f }' "$SOCK_FILE" 2>/dev/null; then sshd_on=1
    elif pcg_has pgrep && pgrep -x sshd >/dev/null 2>&1; then sshd_on=1; fi
    local prl="" pwa=""
    if [ -f "$cfg" ]; then
        if [ -r "$cfg" ]; then
            SSHD_STOP=0
            : >"$PCG_WORK/sshd"
            sshd_lines "$cfg" >>"$PCG_WORK/sshd"
            prl="$(awk '$1 == "permitrootlogin" { print $2; exit }' "$PCG_WORK/sshd")"
            pwa="$(awk '$1 == "passwordauthentication" { print $2; exit }' "$PCG_WORK/sshd")"
            if [ $sshd_on = 1 ]; then
                if [ "${prl,,}" = yes ]; then
                    pcg_finding hardening medium "SSH server allows logging in directly as root" \
                        "Password-guessing bots try 'root' first. Log in as a normal user and use sudo instead." \
                        "Set 'PermitRootLogin no' (or prohibit-password) in /etc/ssh/sshd_config, then: sudo systemctl reload ssh (or sshd)." "$(pcg_obj file "$cfg" PermitRootLogin "$prl")"
                fi
                if [ -z "$pwa" ] || [ "${pwa,,}" = yes ]; then
                    pcg_finding hardening medium "SSH server accepts passwords$([ -z "$pwa" ] && printf ' (the default)')" \
                        "An SSH server reachable from the network gets constant password-guessing attacks. SSH keys cannot be guessed." \
                        "After setting up an SSH key: set 'PasswordAuthentication no' in /etc/ssh/sshd_config, then sudo systemctl reload ssh. If you don't need SSH at all: sudo systemctl disable --now ssh" \
                        "$(pcg_obj file "$cfg" PasswordAuthentication "${pwa:-default (yes)}")"
                fi
            fi
        else
            [ $sshd_on = 1 ] && pcg_skip "SSH server settings in /etc/ssh/sshd_config (needs root)"
        fi
    fi

    # Secure Boot
    local sb="unknown"
    if [ -z "$SR" ]; then
        if pcg_has mokutil; then
            v="$(timeout 5 mokutil --sb-state 2>/dev/null)"
            case "$v" in *enabled*) sb=on ;; *disabled*) sb=off ;; esac
        fi
        if [ "$sb" = unknown ]; then
            if [ ! -d /sys/firmware/efi ]; then sb="not available (legacy BIOS boot)"
            else
                local efv
                for efv in /sys/firmware/efi/efivars/SecureBoot-*; do
                    [ -r "$efv" ] || continue
                    v="$(od -An -t u1 -j 4 -N 1 "$efv" 2>/dev/null | tr -d ' ')"
                    case "$v" in 1) sb=on ;; 0) sb=off ;; esac
                done
            fi
        fi
        if [ "$sb" = off ]; then
            pcg_finding hardening low "Secure Boot is off" \
                "Secure Boot stops tampered boot loaders and kernel rootkits from loading before Linux starts. Some setups (custom kernels, unsigned drivers) need it off." \
                "Turn it on in your firmware (BIOS/UEFI) settings if your drivers support it." "$(pcg_obj secure_boot off)"
        fi
    fi

    # disk encryption
    local enc="unknown" laptop=0
    if pcg_has lsblk && [ -z "$SR" ]; then
        if lsblk -rno TYPE 2>/dev/null | grep -qx crypt; then enc=yes; else enc=no; fi
    fi
    compgen -G "/sys/class/power_supply/BAT*" >/dev/null && laptop=1
    if [ "$enc" = no ] && [ $laptop = 1 ]; then
        pcg_finding hardening low "This laptop's disk is not encrypted" \
            "If the laptop is lost or stolen, anyone can read your files by plugging the disk into another computer." \
            "Encryption is set during installation (LUKS / 'Encrypt the new installation'). Back up, then consider reinstalling with it on." "$(pcg_obj disk_encryption no)"
    fi

    # AppArmor / SELinux
    local mac="none"
    if [ -r /sys/fs/selinux/enforce ]; then
        read -r v </sys/fs/selinux/enforce
        if [ "$v" = 1 ]; then mac="SELinux enforcing"; else mac="SELinux permissive"; fi
    elif [ -r /sys/module/apparmor/parameters/enabled ] && [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then
        mac="AppArmor"
    fi
    if [ "$mac" = none ] || [ "$mac" = "SELinux permissive" ]; then
        pcg_finding hardening low "$(if [ "$mac" = none ]; then printf 'No AppArmor or SELinux protection is active'; else printf 'SELinux is only in permissive (log-only) mode'; fi)" \
            "AppArmor/SELinux limit what a hacked program can touch. Many distributions turn one on by default; some (e.g. Arch) leave it to you." \
            "Fedora/RHEL: sudo setenforce 1 and set SELINUX=enforcing in /etc/selinux/config. Ubuntu/Debian: sudo systemctl enable --now apparmor." "$(pcg_obj mac "$mac")"
    fi

    # kernel settings (always from the live /proc)
    local aslr="" ptrace="" sysrq="" psym="" phard=""
    [ -r /proc/sys/kernel/randomize_va_space ] && read -r aslr </proc/sys/kernel/randomize_va_space
    [ -r /proc/sys/kernel/yama/ptrace_scope ] && read -r ptrace </proc/sys/kernel/yama/ptrace_scope
    [ -r /proc/sys/kernel/sysrq ] && read -r sysrq </proc/sys/kernel/sysrq
    [ -r /proc/sys/fs/protected_symlinks ] && read -r psym </proc/sys/fs/protected_symlinks
    [ -r /proc/sys/fs/protected_hardlinks ] && read -r phard </proc/sys/fs/protected_hardlinks
    if [ -n "$aslr" ] && [ "$aslr" != 2 ]; then
        pcg_finding hardening medium "Memory address randomization (ASLR) is weakened (randomize_va_space=$aslr)" \
            "ASLR makes memory bugs much harder to exploit. Linux defaults to 2; a lower value is unusual and is sometimes set by exploits or debugging guides." \
            "sudo sysctl -w kernel.randomize_va_space=2 and remove the override from /etc/sysctl.conf or /etc/sysctl.d/." "$(pcg_obj '#randomize_va_space' "$aslr")"
    fi
    if [ "$sysrq" = 1 ]; then
        pcg_finding hardening low "All magic SysRq keyboard functions are enabled (kernel.sysrq=1)" \
            "Anyone at the keyboard can then kill processes, remount disks or reboot without logging in. Distributions enable only safe ones by default." \
            "sudo sysctl -w kernel.sysrq=176 (Ubuntu default) and remove the override from /etc/sysctl.d/." "$(pcg_obj '#sysrq' "$sysrq")"
    fi
    if [ "$psym" = 0 ] || [ "$phard" = 0 ]; then
        pcg_finding hardening low "Protection against symlink/hardlink tricks is off" \
            "fs.protected_symlinks/hardlinks stop a classic way to trick root programs into overwriting files via /tmp. They are on by default." \
            "sudo sysctl -w fs.protected_symlinks=1 fs.protected_hardlinks=1" "$(pcg_obj '#protected_symlinks' "${psym:-null}" '#protected_hardlinks' "${phard:-null}")"
    fi

    # sensitive files writable (or shadow readable) by everyone
    local p m bad=()
    for p in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/crontab /etc/cron.d /etc/ld.so.preload \
        /etc/ld.so.conf /etc/ld.so.conf.d /etc/profile /etc/profile.d /etc/bash.bashrc /etc/environment /etc/hosts /etc/systemd/system \
        /etc/ssh/sshd_config /etc/pam.d /usr/bin /usr/sbin /bin /sbin /usr/lib/systemd/system; do
        [ -e "$SR$p" ] || continue
        m="$(stat -L -c '%a' "$SR$p" 2>/dev/null)"
        [[ $m =~ ^[0-7]+$ ]] || continue
        if (( (8#$m & 2) != 0 )) && ! { [ -d "$SR$p" ] && (( (8#$m & 01000) != 0 )); }; then bad+=("$p (mode $m, writable by everyone)")
        elif { [ "$p" = /etc/shadow ] || [ "$p" = /etc/gshadow ]; } && (( (8#$m & 4) != 0 )); then bad+=("$p (mode $m, readable by everyone)"); fi
    done
    if [ ${#bad[@]} -gt 0 ]; then
        pcg_finding hardening high "Critical system file permissions are open: ${bad[0]}" \
            "Any user or program could change accounts, passwords, startup commands or system programs. That is either a serious mistake or a sign someone prepared the system for easy re-entry." \
            "Restore permissions (e.g. sudo chmod 644 /etc/passwd; sudo chmod 640 /etc/shadow; sudo chmod 755 <dir>) and find out who changed them." \
            "$(pcg_obj '#paths' "$(pcg_arr "${bad[@]}")")"
    fi

    pcg_inv_set security "$(pcg_obj firewall "${fwname:-$fw}" firewall_state "$fw" auto_updates "$au" '#pending_updates' "${pend:-null}" \
        '#pending_security_updates' "${sec:-null}" ssh_server "$([ $sshd_on = 1 ] && echo running || echo 'not running')" \
        ssh_permit_root_login "$prl" ssh_password_auth "$pwa" secure_boot "$sb" disk_encryption "$enc" mac "$mac" \
        aslr "$aslr" ptrace_scope "$ptrace" sysrq "$sysrq" root_scan "$(pcg_is_root && echo yes || echo no)")"
}

# Effective sshd_config lines "keyword value" in file order (first one wins), following Include, stopping at Match.
sshd_lines() {
    local f="$1" line kw rest g inc
    [ -r "$f" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        [ "$SSHD_STOP" = 1 ] && return 0
        line="${line%%#*}"
        read -r kw rest <<<"$line"
        [ -n "$kw" ] || continue
        case "${kw,,}" in
            include)
                read -r -a _incs <<<"$rest"
                for g in "${_incs[@]}"; do
                    [[ $g == /* ]] || g="/etc/ssh/$g"
                    # Include takes glob patterns (root-owned config): expand them, nothing else.
                    # shellcheck disable=SC2206
                    local -a _globbed=($SR$g)
                    for inc in "${_globbed[@]}"; do [ -f "$inc" ] && sshd_lines "$inc"; done
                done ;;
            match) SSHD_STOP=1; return 0 ;;
            *) printf '%s %s\n' "${kw,,}" "${rest%%[[:space:]]*}" ;;
        esac
    done <"$f"
}

# os-release value without sourcing the file (it is data, not a script)
osr_get() {
    local f
    for f in "$SR/etc/os-release" /etc/os-release /usr/lib/os-release; do
        [ -r "$f" ] || continue
        sed -n "s/^$1=//p" "$f" | head -n 1 | sed "s/^[\"']//; s/[\"']\$//"
        return 0
    done
}

# ================================================================ main
pcg_scan_init
OS_DESC="$(osr_get PRETTY_NAME)"
[ -n "$OS_DESC" ] || OS_DESC="$(osr_get NAME)"
OS_DESC="${OS_DESC:-Linux} (kernel $(uname -r))"

has_check processes && check_processes
has_check persistence && check_persistence
has_check accounts && check_accounts
has_check network && check_network
has_check files && check_files
has_check browser && check_browser
has_check hardening && check_hardening
[ ${#PATHS[@]} -gt 0 ] && check_paths
[ -z "$PKG_TOOL" ] && { has_check network || has_check persistence || has_check processes; } &&
    pcg_skip "package ownership checks (no dpkg/rpm/pacman database found), so 'installed by a package' could not be used to rule things out"

pcg_scan_finish linux "$OS_DESC" "$CHECKS" "$DAYS" "$OUT" "$HTML"
