#!/usr/bin/env bash
# Optional deeper scans on Linux with free / open-source tools. Scans only read; nothing found is deleted
# (use remediate.sh for fixes). Installs and downloads need --confirmed.
#
#   --tool install --package yara|clamav|rkhunter|chkrootkit|lynis   install with the distro package manager
#   --tool yara --path P [--rules FILE]   YARA + YARA-Forge "core" rules (downloaded on first use)
#   --tool clamav --path P                ClamAV signatures (system database if fresh, else own copy, ~300 MB)
#   --tool rkhunter | chkrootkit          rootkit checkers (need root)
#   --tool lynis                          security audit (works without root, more complete with it)
#   --tool outdated                       packages with pending updates (apt/dnf/yum/pacman/zypper + flatpak/snap)
#
#   deep-scan.sh --tool install --package yara --confirmed
#   deep-scan.sh --tool yara --path ~/Downloads --confirmed

if [ -z "${BASH_VERSINFO[0]:-}" ] || [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
    echo '{"action":"","status":"error","message":"deep-scan.sh needs bash 4 or newer.","data":null}'
    exit 1
fi
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SELF="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"
# shellcheck source=../common/lib.sh
. "$SCRIPT_DIR/../common/lib.sh"

TOOL="" PKG="" P="" RULES="" CONFIRMED=0
out() { pcg_result "$TOOL" "$1" "$2" "${3:-}"; }
fail() { out error "$1" "${2:-}"; exit 1; }
while [ $# -gt 0 ]; do
    case "$1" in
        --confirmed) CONFIRMED=1; shift; continue ;;
        -h | --help) sed -n '2,13p' "$SELF" | sed 's/^# \{0,1\}//'; exit 0 ;;
    esac
    [ $# -ge 2 ] || fail "$1 needs a value"
    case "$1" in
        --tool) TOOL="$2" ;;
        --package) PKG="$2" ;;
        --path) P="$2" ;;
        --rules) RULES="$2" ;;
        *) fail "Unknown option: $1" ;;
    esac
    shift 2
done

sq() { local q="'\\''"; local s="${1//\'/$q}"; printf "'%s'" "$s"; }
dry() { out dry-run "Would: $1. Nothing was changed. Ask the user; re-run with --confirmed only after they say yes." "${2:-}"; exit 0; }
need_path() { [ -n "$P" ] && [ -e "$P" ] || fail "--path <file or folder> is required and must exist"; }
ST="$(pcg_state_dir)" || fail "Cannot create the state folder."
WORK="$(mktemp -d "${TMPDIR:-/tmp}/pcg-deep.XXXXXX")" || fail "mktemp failed"
trap 'rm -rf "$WORK"' EXIT
# Last N lines of a text as a JSON array
tail_json() { printf '%s\n' "$1" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | awk 'NF' | tail -n "${2:-15}" | while IFS= read -r l; do pcg_json_str "$l"; echo; done | pcg_arr_lines; }
lines_json() { while IFS= read -r l; do [ -n "$l" ] && { pcg_json_str "$l"; echo; }; done | pcg_arr_lines; }
older_than_days() { [ -n "$(find "$1" -maxdepth 0 -mtime +"$2" 2>/dev/null)" ]; }

# ---------------------------------------------------------------- package manager
PM=""
if pcg_has apt-get; then PM=apt
elif pcg_has dnf; then PM=dnf
elif pcg_has yum; then PM=yum
elif pcg_has pacman; then PM=pacman
elif pcg_has zypper; then PM=zypper
fi
pkg_names() { # tool -> distro package names
    case "$1:$PM" in
        clamav:apt) echo "clamav" ;;
        clamav:dnf | clamav:yum) echo "clamav clamav-update" ;;
        chkrootkit:pacman) echo "" ;;
        *) echo "$1" ;;
    esac
}
install_cmd() {
    local names="$1"
    case "$PM" in
        apt) echo "sudo apt-get update && sudo apt-get install -y $names" ;;
        dnf) echo "sudo dnf install -y $names" ;;
        yum) echo "sudo yum install -y $names" ;;
        pacman) echo "sudo pacman -S --needed --noconfirm $names" ;;
        zypper) echo "sudo zypper --non-interactive install $names" ;;
    esac
}
tool_bin() { case "$1" in clamav) echo clamscan ;; *) echo "$1" ;; esac; }
find_tool() { # also look in sbin dirs, which are often not in a normal user's PATH
    local b="$1" d
    if pcg_has "$b"; then command -v "$b"; return 0; fi
    for d in /usr/sbin /sbin /usr/local/sbin /usr/local/bin; do [ -x "$d/$b" ] && { echo "$d/$b"; return 0; }; done
    return 1
}
# need_tool <tool>: sets EXE, or prints a "missing" result and exits.
need_tool() {
    EXE="$(find_tool "$(tool_bin "$1")")" && return 0
    local n c
    n="$(pkg_names "$1")"
    c="$(install_cmd "$n")"
    out missing "$1 is not installed.$( [ -n "$c" ] && printf ' Offer: deep-scan.sh --tool install --package %s (or the user runs: %s)' "$1" "$c")" "$(pcg_obj install_command "$c")"
    exit 2
}

act_install() {
    case "$PKG" in yara | clamav | rkhunter | chkrootkit | lynis) ;; *) fail "--package must be yara, clamav, rkhunter, chkrootkit or lynis" ;; esac
    if find_tool "$(tool_bin "$PKG")" >/dev/null; then out ok "$PKG is already installed: $(find_tool "$(tool_bin "$PKG")")."; return; fi
    [ -n "$PM" ] || fail "No supported package manager found (apt, dnf, yum, pacman, zypper). Install $PKG from your distribution's software center."
    local names cmd note=""
    names="$(pkg_names "$PKG")"
    [ -n "$names" ] || fail "$PKG is not in the official $PM repositories (on Arch it is in the AUR). Suggest rkhunter or lynis instead."
    cmd="$(install_cmd "$names")"
    if [ "$PKG" = yara ] && { [ "$PM" = dnf ] || [ "$PM" = yum ]; } && ! grep -qi fedora /etc/os-release 2>/dev/null; then
        note=" On RHEL/Rocky/Alma, yara comes from EPEL: sudo dnf install -y epel-release first."
    fi
    if ! pcg_is_root; then
        # The agent cannot type the sudo password: the user runs it in their own terminal.
        out missing "Installing $PKG needs the administrator password. Ask the user to run this in their own terminal: $cmd$note Then re-run the scan." "$(pcg_obj install_command "$cmd" package_manager "$PM")"
        exit 2
    fi
    local rootcmd="${cmd//sudo /}"
    [ "$CONFIRMED" = 1 ] || dry "install $names with $PM from the distribution's official repositories (runs: $rootcmd).$note" "$(pcg_obj install_command "$rootcmd")"
    local o rc
    o="$(bash -c "$rootcmd" 2>&1)"; rc=$?
    pcg_log "$(pcg_obj action deep-scan-install package "$PKG" command "$rootcmd" '#exit_code' "$rc" time "$(date '+%Y-%m-%dT%H:%M:%S')")"
    if find_tool "$(tool_bin "$PKG")" >/dev/null; then out "done" "Installed $PKG: $(find_tool "$(tool_bin "$PKG")")."
    else out error "$PM finished (exit $rc) but $PKG was not found." "$(tail_json "$o" 10)"; exit 1; fi
}

# ---------------------------------------------------------------- yara
unzip_to() { # zip dir
    if pcg_has unzip; then unzip -o -q "$1" -d "$2"
    elif pcg_has bsdtar; then bsdtar -xf "$1" -C "$2"
    elif pcg_has python3; then python3 -I -m zipfile -e "$1" "$2"
    else return 3; fi
}
download() { # url file
    if pcg_has curl; then curl -fsSL --retry 2 -o "$2" "$1"
    elif pcg_has wget; then wget -q -O "$2" "$1"
    else return 3; fi
}
act_yara() {
    need_path
    local exe dir="$ST/yara" rf=""
    need_tool yara; exe="$EXE"
    if [ -n "$RULES" ]; then
        [ -f "$RULES" ] || fail "Rules file not found: $RULES"
        rf="$RULES"
    else
        rf="$(find "$dir" -name '*.yar' -type f 2>/dev/null | head -n 1)"
        if [ -z "$rf" ] || older_than_days "$rf" 14; then
            [ "$CONFIRMED" = 1 ] || dry "download the YARA-Forge core rule set (~2 MB zip from github.com/YARAHQ/yara-forge, each rule under its own upstream license) into $dir and scan $P"
            mkdir -p "$dir" || fail "Cannot create $dir"
            local zip="$WORK/core.zip" ex="$WORK/rules"
            mkdir -p "$ex"
            download 'https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip' "$zip" ||
                fail "Download failed (need curl or wget and internet access)."
            unzip_to "$zip" "$ex" || fail "Could not unpack the rules: install unzip (or bsdtar / python3)."
            local got
            got="$(find "$ex" -name '*.yar' -type f | head -n 1)"
            [ -n "$got" ] || fail "The downloaded archive contained no .yar file."
            cp -f "$got" "$dir/yara-rules-core.yar" || fail "Cannot write $dir"
            rf="$dir/yara-rules-core.yar"
            touch "$rf"
        fi
    fi
    local o="$WORK/out" e="$WORK/err" rc list="$WORK/list" note="" total=0 kept=0
    if [ -d "$P" ]; then
        # YARA does not unpack archives: compressed data gives random hits and huge files are slow. AppImages are
        # squashfs images (compressed) too. Skip them and say so.
        local prune=(\( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /var/lib/docker \) -prune -o)
        find "$P" -xdev "${prune[@]}" -type f -print 2>/dev/null >"$WORK/all"
        total="$(wc -l <"$WORK/all" | tr -d ' ')"
        find "$P" -xdev "${prune[@]}" -type f -size -262145k -print 2>/dev/null |
            grep -viE '\.(zip|7z|rar|gz|tgz|bz2|xz|zst|lz4|lzma|cab|jar|apk|whl|deb|rpm|appimage|snap|squashfs|iso|img)$' >"$list"
        kept="$(wc -l <"$list" | tr -d ' ')"
        [ "$total" -gt "$kept" ] && note=" Skipped $((total - kept)) compressed archive(s)/AppImage(s)/files over 256 MB; use --tool clamav for archives."
        if "$exe" --help 2>&1 | grep -q -- '--scan-list'; then
            "$exe" -w -p 4 --scan-list "$rf" "$list" >"$o" 2>"$e"; rc=$?
        else
            "$exe" -w -r "$rf" "$P" >"$o" 2>"$e"; rc=$?
            note=" (old yara without --scan-list: archives were not skipped)"
        fi
    else
        kept=1
        "$exe" -w "$rf" "$P" >"$o" 2>"$e"; rc=$?
    fi
    local hits errs nh ne
    hits="$(while read -r rule file; do [ -n "$file" ] && { pcg_obj rule "$rule" file "$file"; echo; }; done <"$o" | head -n 500 | pcg_arr_lines)"
    nh="$(awk 'NF >= 2' "$o" | wc -l | tr -d ' ')"
    ne="$(awk 'NF' "$e" | wc -l | tr -d ' ')"
    errs="$(head -n 10 "$e" | lines_json)"
    local msg
    msg="$nh YARA match(es) in $P using $(basename "$rf") ($kept file(s) scanned).$note"
    [ "$ne" -gt 0 ] && msg="$msg $ne file(s) could not be read (permissions: scan with sudo for system folders)."
    # A silent failure must never look like "0 matches".
    if { [ "$rc" -ne 0 ] && [ "$nh" -eq 0 ]; } || { [ "$kept" -gt 0 ] && [ "$ne" -ge "$kept" ]; }; then
        out error "yara exited $rc without results: $(head -n 3 "$e" | tr '\n' ' ')" "$(pcg_obj '#read_errors' "$errs")"
        exit 1
    fi
    out "done" "$msg" "$(pcg_obj '#matches' "$hits" '#read_errors' "$errs" rules "$rf")"
}

# ---------------------------------------------------------------- clamav
act_clamav() {
    need_path
    local exe fresh db="" conf cdir="$ST/clamav" sysdb=/var/lib/clamav
    need_tool clamav; exe="$EXE"
    # Use the system database if freshclam keeps it current (daily.c?d younger than 2 days).
    local d
    for d in "$sysdb"/daily.cld "$sysdb"/daily.cvd; do
        if [ -r "$d" ] && ! older_than_days "$d" 2; then db="$sysdb"; break; fi
    done
    if [ -z "$db" ]; then
        db="$cdir/db"; conf="$cdir/freshclam.conf"
        local have=""
        for d in "$db"/daily.cld "$db"/daily.cvd; do [ -r "$d" ] && ! older_than_days "$d" 2 && have=1; done
        if [ -z "$have" ]; then
            fresh="$(find_tool freshclam)" || fail "freshclam is missing (Fedora/RHEL: package clamav-update)."
            [ "$CONFIRMED" = 1 ] || dry "download/refresh ClamAV virus signatures (~300 MB the first time) from database.clamav.net into $db, then scan $P"
            mkdir -p "$db" || fail "Cannot create $db"
            printf 'DatabaseDirectory %s\nDatabaseMirror database.clamav.net\nForeground yes\n' "$db" >"$conf"
            local u rc
            u="$("$fresh" --config-file="$conf" --datadir="$db" 2>&1)"; rc=$?
            [ "$rc" -eq 0 ] || fail "freshclam failed (exit $rc): $(printf '%s' "$u" | tail -n 3 | tr '\n' ' ')"
        fi
    fi
    local o rc
    o="$("$exe" --database="$db" -r -i --cross-fs=no "$P" 2>&1)"; rc=$?
    local hits sum
    hits="$(printf '%s\n' "$o" | sed -n 's/^\(.*\): \(.*\) FOUND$/\1\t\2/p' | while IFS="$(printf '\t')" read -r f s; do pcg_obj file "$f" signature "$s"; echo; done | pcg_arr_lines)"
    sum="$(printf '%s\n' "$o" | grep -E '^(Scanned files|Infected files|Total errors|Time):' | lines_json)"
    case "$rc" in
        0 | 1) out "done" "$(printf '%s\n' "$o" | grep -c ' FOUND$') ClamAV detection(s) in $P." "$(pcg_obj '#detections' "$hits" '#summary' "$sum" database "$db")" ;;
        *) out error "clamscan exited $rc: $(printf '%s' "$o" | grep -iE 'error|warning' | head -n 3 | tr '\n' ' ')" "$(pcg_obj '#detections' "$hits" '#summary' "$sum")"; exit 1 ;;
    esac
}

# ---------------------------------------------------------------- rootkit checkers / audit
root_only() { # tool command
    pcg_is_root && return 0
    out error "$1 needs root to look at system files. Ask the user to run this in their own terminal and share the result: sudo bash $(sq "$SELF") --tool $1" "$(pcg_obj command "sudo bash $SELF --tool $1" manual "$2")"
    exit 1
}
act_rkhunter() {
    local exe o rc w
    need_tool rkhunter; exe="$EXE"
    root_only rkhunter "sudo rkhunter --check --sk --rwo --nocolors"
    o="$("$exe" --check --sk --rwo --nocolors --noappend-log 2>&1)"; rc=$?
    w="$(printf '%s\n' "$o" | grep -E '^(Warning|  )' | head -n 60 | lines_json)"
    out "done" "rkhunter finished (exit $rc) with $(printf '%s\n' "$o" | grep -c '^Warning') warning(s). rkhunter has many false alarms (changed system scripts after updates, hidden files like /etc/.updated, /dev/.lxc); judge each one with indicators-linux.md." \
        "$(pcg_obj '#warnings' "$w")"
}
act_chkrootkit() {
    local exe o rc
    need_tool chkrootkit; exe="$EXE"
    root_only chkrootkit "sudo chkrootkit -q"
    o="$("$exe" -q 2>&1)"; rc=$?
    out "done" "chkrootkit finished (exit $rc) with $(printf '%s\n' "$o" | awk 'NF' | wc -l | tr -d ' ') line(s) of output. Known false alarms: 'PACKET SNIFFER' for dhclient/NetworkManager, hidden files under /usr/lib/.build-id or /usr/lib/jvm, 'Linux.Xor.DDoS' on unrelated /tmp files; verify each." \
        "$(pcg_obj '#findings' "$(printf '%s\n' "$o" | awk 'NF' | head -n 60 | lines_json)")"
}
act_lynis() {
    local exe o rc idx
    need_tool lynis; exe="$EXE"
    o="$("$exe" audit system --quick --no-colors 2>&1)"; rc=$?
    o="$(printf '%s\n' "$o" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g')"
    idx="$(printf '%s\n' "$o" | sed -n 's/.*Hardening index : \([0-9]*\).*/\1/p' | head -n 1)"
    local warns sugg nsug
    warns="$(printf '%s\n' "$o" | sed -n 's/^  ! //p' | head -n 40 | lines_json)"
    sugg="$(printf '%s\n' "$o" | sed -n 's/^  \* //p' | head -n 25 | lines_json)"
    nsug="$(printf '%s\n' "$o" | grep -c '^  \* ')"
    out "done" "Lynis audit finished (exit $rc). Hardening index: ${idx:-?}/100; $nsug suggestion(s).$(pcg_is_root || printf ' Run as root (sudo bash deep-scan.sh --tool lynis) for the complete audit.')" \
        "$(pcg_obj '#hardening_index' "${idx:-null}" '#warnings' "$warns" '#suggestions' "$sugg")"
}

# ---------------------------------------------------------------- outdated packages
act_outdated() {
    local o="" rc=0 sec="" mgr="" upg="" extra=()
    case "$PM" in
        apt) mgr=apt; o="$(apt list --upgradable 2>/dev/null | grep '/')"
            sec="$(printf '%s\n' "$o" | grep -c -- '-security')"
            upg="sudo apt update && sudo apt upgrade" ;;
        dnf | yum) mgr="$PM"; o="$(timeout 120 "$PM" -q check-update 2>/dev/null)"; rc=$?
            [ "$rc" = 1 ] && fail "$PM check-update failed (network or repository problem)."
            o="$(printf '%s\n' "$o" | awk 'NF == 3 && $1 ~ /\./')"
            upg="sudo $PM upgrade" ;;
        pacman) mgr=pacman
            if pcg_has checkupdates; then o="$(timeout 120 checkupdates 2>/dev/null)"
            else o="$(pacman -Qu 2>/dev/null)"; extra+=("pacman -Qu uses the local package database; install pacman-contrib for checkupdates"); fi
            upg="sudo pacman -Syu" ;;
        zypper) mgr=zypper; o="$(timeout 120 zypper --non-interactive --quiet list-updates 2>/dev/null | awk -F'|' 'NF >= 5 && $1 ~ /v/ { gsub(/^ +| +$/, "", $3); print $3 }')"
            upg="sudo zypper update" ;;
    esac
    local n=0
    [ -n "$o" ] && n="$(printf '%s\n' "$o" | awk 'NF' | wc -l | tr -d ' ')"
    local fl="" sn="" nfl=0 nsn=0
    if pcg_has flatpak; then fl="$(timeout 60 flatpak remote-ls --updates --columns=application 2>/dev/null)"; nfl="$(printf '%s' "$fl" | awk 'NF' | wc -l | tr -d ' ')"; fi
    if pcg_has snap; then sn="$(timeout 60 snap refresh --list 2>/dev/null | awk 'NR > 1 { print $1 }')"; nsn="$(printf '%s' "$sn" | awk 'NF' | wc -l | tr -d ' ')"; fi
    [ -n "$mgr$fl$sn" ] || [ -n "$PM" ] || fail "No supported package manager found."
    local msg="$n package update(s) pending${mgr:+ ($mgr)}"
    [ -n "$sec" ] && msg="$msg, $sec of them security updates"
    [ "$nfl" -gt 0 ] && msg="$msg; $nfl Flatpak app(s)"
    [ "$nsn" -gt 0 ] && msg="$msg; $nsn Snap(s)"
    msg="$msg. Old versions carry known security holes. Update: ${upg:-your software center}$( [ "$nfl" -gt 0 ] && printf '; flatpak update')$( [ "$nsn" -gt 0 ] && printf '; sudo snap refresh')."
    [ "$mgr" = apt ] && msg="$msg (apt uses the last downloaded package lists; run sudo apt update for fresh results.)"
    out "done" "$msg" "$(pcg_obj '#packages' "$(printf '%s\n' "$o" | awk 'NF' | head -n 200 | lines_json)" '#security_updates' "${sec:-null}" \
        '#flatpak' "$(printf '%s\n' "$fl" | lines_json)" '#snap' "$(printf '%s\n' "$sn" | lines_json)" '#notes' "$(pcg_arr "${extra[@]}")")"
}

case "$TOOL" in
    install) act_install ;;
    yara) act_yara ;;
    clamav) act_clamav ;;
    rkhunter) act_rkhunter ;;
    chkrootkit) act_chkrootkit ;;
    lynis) act_lynis ;;
    outdated) act_outdated ;;
    "") fail "--tool is required: install|yara|clamav|rkhunter|chkrootkit|lynis|outdated" ;;
    *) fail "Unknown tool '$TOOL'. Valid: install|yara|clamav|rkhunter|chkrootkit|lynis|outdated" ;;
esac
