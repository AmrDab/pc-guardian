#!/usr/bin/env bash
# pc-guardian fixes for Linux. Every action is a DRY RUN unless --confirmed is passed, and every
# confirmed action is logged and (except stop-process) can be reversed with --action undo --id <id>.
# Pass --confirmed only after the user said yes to that specific action.
# State: ${XDG_STATE_HOME:-~/.local/state}/pc-guardian (root: /var/lib/pc-guardian):
#   quarantine/<id>/, backups/<id>.rec (+ <id>.orig copies), actions.log
#
#   remediate.sh --action quarantine --path ~/Downloads/invoice.pdf.sh            # shows what would happen
#   remediate.sh --action quarantine --path ~/Downloads/invoice.pdf.sh --confirmed
#   remediate.sh --action disable-unit --unit updater.service --user-unit [--confirmed]
#   remediate.sh --action remove-cron-line --line '<exact line>' [--file /etc/cron.d/x] [--confirmed]
#   remediate.sh --action remove-profile-line --file ~/.bashrc --line '<exact line>' [--confirmed]
#   remediate.sh --action disable-autostart --file ~/.config/autostart/x.desktop [--confirmed]
#   remediate.sh --action stop-process --pid 1234 [--confirmed]          # not reversible
#   remediate.sh --action list
#   remediate.sh --action undo --id 20261128-101500-ab12 [--confirmed]
#
# Test hooks: PCG_SYSROOT prefixes system paths (/etc/systemd/system), PCG_NO_SYSTEMCTL=1 forces the
# systemctl-free way of disabling units (removing their .wants links).

if [ -z "${BASH_VERSINFO[0]:-}" ] || [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
    echo '{"action":"","status":"error","message":"remediate.sh needs bash 4 or newer.","data":null}'
    exit 1
fi
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SELF="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"
# shellcheck source=../common/lib.sh
. "$SCRIPT_DIR/../common/lib.sh"

ORIG_ARGS=("$@")
ACTION="" P="" UNIT="" USER_UNIT=0 LINE="" LINE_SET=0 FILE="" PID_="" ID="" CONFIRMED=0
out() { pcg_result "$ACTION" "$1" "$2" "${3:-}"; }
fail() { out error "$1" "${2:-}"; exit 1; }
while [ $# -gt 0 ]; do
    case "$1" in
        --confirmed) CONFIRMED=1; shift; continue ;;
        --user-unit) USER_UNIT=1; shift; continue ;;
        -h | --help) sed -n '2,19p' "$SELF" | sed 's/^# \{0,1\}//'; exit 0 ;;
    esac
    [ $# -ge 2 ] || fail "$1 needs a value"
    case "$1" in
        --action) ACTION="$2" ;;
        --path) P="$2" ;;
        --unit) UNIT="$2" ;;
        --line) LINE="$2"; LINE_SET=1 ;;
        --file) FILE="$2" ;;
        --pid) PID_="$2" ;;
        --id) ID="$2" ;;
        *) fail "Unknown option: $1" ;;
    esac
    shift 2
done

sq() { local q="'\\''"; local s="${1//\'/$q}"; printf "'%s'" "$s"; }
TAB="$(printf '\t')"
NL='
'
now() { date '+%Y-%m-%dT%H:%M:%S'; }
ST="$(pcg_state_dir)" || fail "Cannot create the state folder."
BK="$ST/backups"

# The exact command the user should paste into their own terminal when root is needed.
sudo_cmd() {
    local a s seen=0
    s="sudo bash $(sq "$SELF")"
    for a in "${ORIG_ARGS[@]}"; do
        [ "$a" = --confirmed ] && seen=1
        s="$s $(sq "$a")"
    done
    [ $seen = 1 ] || s="$s --confirmed"
    printf '%s' "$s"
}
need_root() {
    fail "Needs root. You cannot type the user's password, so ask them to run this in their own terminal: $(sudo_cmd)  (undo of that change also needs sudo; its record is kept in /var/lib/pc-guardian)."
}
dry() {
    local note=""
    [ -n "${3:-}" ] && note=" $3"
    out dry-run "Would: $1. Nothing was changed.$note Ask the user; re-run with --confirmed only after they say yes." "${2:-}"
    exit 0
}
abspath() { # absolute path without following a final symlink
    local d b
    d="$(dirname -- "$1")"; b="$(basename -- "$1")"
    d="$(cd -- "$d" 2>/dev/null && pwd -P)" || return 1
    if [ "$d" = / ]; then printf '/%s' "$b"; else printf '%s/%s' "$d" "$b"; fi
}
pkg_of() {
    local o=""
    if pcg_has dpkg && [ -d /var/lib/dpkg/info ]; then o="$(dpkg -S "$1" 2>/dev/null | awk -F': ' '!/^diversion/ { print $1; exit }')"
    # rpm prints "file X is not owned by any package" on stdout (exit 1): trust output only on success.
    elif pcg_has rpm && rpm -q rpm >/dev/null 2>&1; then o="$(rpm -qf --qf '%{NAME}\n' "$1" 2>/dev/null)" || o=""
    elif pcg_has pacman; then o="$(pacman -Qqo "$1" 2>/dev/null)" || o=""
    fi
    [ -n "$o" ] && printf '%s\n' "${o%%$'\n'*}"
    return 0
}
sha_of() { pcg_sha256 "$1"; }
running_pids() { # pids whose program file is <path>
    local d e pids=()
    for d in /proc/[0-9]*; do
        e="$(readlink "$d/exe" 2>/dev/null)" || continue
        [ "${e% (deleted)}" = "$1" ] && pids+=("${d#/proc/}")
    done
    printf '%s' "${pids[*]}"
}
valid_id() { [[ $1 =~ ^[0-9]{8}-[0-9]{6}-[0-9a-f]{4}$ ]]; }

# ---------------------------------------------------------------- actions
act_list() {
    local f items=()
    for f in "$BK"/*.rec; do [ -f "$f" ] && items+=("$(pcg_backup_json "$f")"); done
    local where=""
    pcg_is_root || where=" Changes made with sudo are listed by: sudo bash $(sq "$SELF") --action list"
    out ok "${#items[@]} reversible action(s) recorded in $ST. Undo with --action undo --id <id> --confirmed.$where" \
        "$(printf '%s\n' "${items[@]}" | pcg_arr_lines)"
}

act_quarantine() {
    [ -n "$P" ] || fail "--path is required"
    [ -e "$P" ] || [ -L "$P" ] || fail "Path not found: $P"
    local abs kind="file" h="" size="" owner="" pids
    abs="$(abspath "$P")" || fail "Cannot resolve $P"
    case "$abs" in
        / | /bin | /boot | /dev | /etc | /home | /lib | /lib32 | /lib64 | /libx32 | /opt | /proc | /root | /run | /sbin | /srv | /sys | /tmp |             /usr | /usr/bin | /usr/sbin | /usr/lib | /usr/lib64 | /usr/libexec | /usr/local | /usr/local/bin | /usr/share | /var | /var/lib |             /var/tmp | /etc/systemd | /etc/systemd/system | "$HOME" | "$ST" | "$ST"/*)
            fail "Refusing to quarantine $abs: it is a system folder, your home folder or pc-guardian's own state." ;;
    esac
    [ -L "$abs" ] && kind="link"
    [ -d "$abs" ] && [ ! -L "$abs" ] && kind=folder
    if [ "$kind" = file ]; then
        h="$(sha_of "$abs")"; size="$(pcg_size "$abs")"
        owner="$(pkg_of "$abs")"
        [ -n "$owner" ] && fail "$abs belongs to the installed package '$owner'. Quarantining it could break the system. If you think it was tampered with, verify the package (debsums -s $owner / rpm -V $owner) and reinstall it (sudo apt install --reinstall $owner / sudo dnf reinstall $owner)."
    fi
    pids="$(running_pids "$abs")"
    local data
    data="$(pcg_obj path "$abs" type "$kind" sha256 "$h" '#size' "${size:-null}" running_pids "$pids")"
    local note=""
    [ -n "$pids" ] && note="It is running now as PID(s) $pids: moving the file does not stop it; stop those first (--action stop-process)."
    local writable=1
    [ -w "$(dirname "$abs")" ] || writable=0
    if [ "$CONFIRMED" = 0 ]; then
        [ $writable = 0 ] && note="$note Needs root: the user must run the confirmed command with sudo in their own terminal."
        dry "move '$abs' into $ST/quarantine (renamed with .quarantine, permissions removed; restorable with undo)" "$data" "$note"
    fi
    [ $writable = 1 ] || need_root
    local id
    if [ "$kind" = link ]; then
        # Symlinks: move the link only (chmod would change the file it points to).
        id="$(pcg_new_id)"
        mkdir -p "$ST/quarantine/$id" || fail "Cannot create quarantine folder"
        local stored
        stored="$ST/quarantine/$id/$(basename "$abs").quarantine"
        local tgt
        tgt="$(readlink "$abs")"
        mv -- "$abs" "$stored" || fail "Could not move $abs"
        pcg_backup_write "$id" type quarantine-link original "$abs" stored "$stored" link_target "$tgt"
        pcg_log "$(pcg_obj action quarantine id "$id" path "$abs" link_target "$tgt" time "$(now)")"
    else
        id="$(pcg_quarantine "$abs" 2>/dev/null)" || fail "Could not move $abs into quarantine (in use, or permission denied)."
    fi
    out "done" "Quarantined $abs. Undo: --action undo --id $id --confirmed${note:+. $note}" \
        "$(pcg_obj id "$id" original "$abs" stored "$(pcg_backup_get "$id" stored)" sha256 "$h")"
}

# systemctl usable for this scope?
systemctl_ok() {
    [ "${PCG_NO_SYSTEMCTL:-0}" = 1 ] && return 1
    pcg_has systemctl || return 1
    if [ "$USER_UNIT" = 1 ]; then systemctl --user show-environment >/dev/null 2>&1
    else systemctl show-environment >/dev/null 2>&1; fi
}
unit_dirs() {
    if [ "$USER_UNIT" = 1 ]; then
        printf '%s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user" "$HOME/.local/share/systemd/user" "$PCG_SYSROOT/etc/systemd/user" "$PCG_SYSROOT/usr/lib/systemd/user"
    else
        printf '%s\n' "$PCG_SYSROOT/etc/systemd/system" "$PCG_SYSROOT/usr/local/lib/systemd/system" "$PCG_SYSROOT/usr/lib/systemd/system" "$PCG_SYSROOT/lib/systemd/system"
    fi
}
link_root() { if [ "$USER_UNIT" = 1 ]; then printf '%s' "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"; else printf '%s' "$PCG_SYSROOT/etc/systemd/system"; fi; }

act_disable_unit() {
    [ -n "$UNIT" ] || fail "--unit is required (e.g. updater.service)"
    [[ $UNIT =~ ^[A-Za-z0-9:_.@\\-]+$ ]] || fail "Invalid unit name: $UNIT"
    [[ $UNIT == *.* ]] || UNIT="$UNIT.service"
    local scope=system sflag=()
    [ "$USER_UNIT" = 1 ] && { scope=user; sflag=(--user); }
    local id
    if systemctl_ok; then
        local en act
        en="$(systemctl "${sflag[@]}" is-enabled "$UNIT" 2>/dev/null | head -n 1)"
        act="$(systemctl "${sflag[@]}" is-active "$UNIT" 2>/dev/null | head -n 1)"
        if { [ -z "$en" ] || [ "$en" = not-found ]; } && [ "$act" != active ]; then fail "No $scope unit named $UNIT is known to systemd."; fi
        local data note=""
        data="$(pcg_obj unit "$UNIT" scope "$scope" enabled "$en" active "$act")"
        case "$en" in static | indirect | generated | transient | alias) note="It is '$en', so 'disable' cannot keep it from starting again (it is pulled in by another unit, timer or socket): it will be stopped now; to keep it off, also quarantine its unit file or the timer that starts it." ;; esac
        if [ "$CONFIRMED" = 0 ]; then
            [ "$scope" = system ] && ! pcg_is_root && note="$note Needs root: the user must run the confirmed command with sudo in their own terminal."
            dry "run 'systemctl ${sflag[*]} disable --now $UNIT' (now: enabled=$en, active=$act); undo enables/starts it again as it was" "$data" "$note"
        fi
        [ "$scope" = system ] && ! pcg_is_root && need_root
        id="$(pcg_new_id)"
        local o
        if ! o="$(systemctl "${sflag[@]}" disable --now "$UNIT" 2>&1)"; then
            # some units cannot be disabled (static); still stop them
            systemctl "${sflag[@]}" stop "$UNIT" >/dev/null 2>&1 || fail "systemctl failed: $o"
        fi
        pcg_backup_write "$id" type unit mode systemctl scope "$scope" unit "$UNIT" was_enabled "$en" was_active "$act"
        pcg_log "$(pcg_obj action disable-unit id "$id" unit "$UNIT" scope "$scope" was_enabled "$en" was_active "$act" time "$(now)")"
        out "done" "Disabled and stopped $UNIT ($scope). Undo: --action undo --id $id --confirmed${note:+. $note}" "$(pcg_obj id "$id" unit "$UNIT")"
        return
    fi
    # Without systemctl (containers, no user session bus): remove the enable links, as 'systemctl disable' does.
    local lr d l links=() found=""
    lr="$(link_root)"
    while IFS= read -r d; do [ -e "$d/$UNIT" ] && { found="$d/$UNIT"; break; }; done < <(unit_dirs)
    if [ -d "$lr" ]; then
        while IFS= read -r -d '' l; do links+=("$l"); done < <(find "$lr" -mindepth 2 -maxdepth 2 -type l -name "$UNIT" \( -path '*.wants/*' -o -path '*.requires/*' -o -path '*.upholds/*' \) -print0 2>/dev/null)
    fi
    if [ ${#links[@]} -eq 0 ]; then
        [ -n "$found" ] || fail "No $scope unit named $UNIT was found."
        out ok "$UNIT ($scope) is not enabled (no .wants links), so there is nothing to disable. If it still runs (via a timer, socket or another unit), quarantine its unit file: --action quarantine --path $(sq "$found")" "$(pcg_obj unit "$UNIT" file "$found")"
        return
    fi
    local data rec="" w=1
    for l in "${links[@]}"; do
        rec+="$l${TAB}$(readlink "$l")${NL}"
        [ -w "$(dirname "$l")" ] || w=0
    done
    data="$(pcg_obj unit "$UNIT" scope "$scope" file "$found" '#links' "$(pcg_arr "${links[@]}")")"
    if [ "$CONFIRMED" = 0 ]; then
        local note="systemctl is not available here, so the unit cannot be stopped now; stop its process with --action stop-process."
        [ $w = 0 ] && note="$note Needs root: the user must run the confirmed command with sudo in their own terminal."
        dry "remove ${#links[@]} enable link(s) of $UNIT so it no longer starts automatically (undo recreates them)" "$data" "$note"
    fi
    [ $w = 1 ] || need_root
    id="$(pcg_new_id)"
    pcg_backup_write "$id" type unit mode links scope "$scope" unit "$UNIT" links "$rec"
    for l in "${links[@]}"; do rm -f -- "$l" || fail "Could not remove $l"; done
    pcg_log "$(pcg_obj action disable-unit id "$id" unit "$UNIT" scope "$scope" mode links time "$(now)")"
    out "done" "Removed ${#links[@]} enable link(s) of $UNIT ($scope); it will not start at the next boot/login. It was not stopped now (no systemctl). Undo: --action undo --id $id --confirmed" "$(pcg_obj id "$id" unit "$UNIT")"
}

# Remove an exact line from a file (file mode) or from the user's crontab (crontab mode).
act_remove_line() {
    local mode="$1"
    [ "$LINE_SET" = 1 ] && [ -n "$LINE" ] || fail "--line '<exact line>' is required"
    case "$LINE" in *$'\n'*) fail "--line must be a single line" ;; esac
    local wd cur count id orig new after
    # Both working files live in a private directory: a name derived from a
    # mktemp file in shared /tmp can be created first by another user.
    wd="$(mktemp -d "${TMPDIR:-/tmp}/pcg-rm.XXXXXX")" || fail "mktemp failed"
    cur="$wd/cur"; new="$wd/new"
    # Expand now: $wd is local and is gone by the time the EXIT trap runs.
    # shellcheck disable=SC2064
    trap "rm -rf -- $(printf '%q' "$wd")" EXIT
    if [ "$mode" = crontab ]; then
        pcg_has crontab || { out missing "crontab is not installed (cron package)."; exit 2; }
        crontab -l >"$cur" 2>/dev/null || fail "There is no crontab for $(id -un)."
        count="$(grep -cFx -- "$LINE" "$cur")"
        [ "$count" -gt 0 ] || fail "That exact line is not in the crontab of $(id -un). Copy the 'line' value from the scan evidence exactly."
        if [ "$CONFIRMED" = 0 ]; then
            dry "remove $count line(s) exactly matching it from the crontab of $(id -un) (a full copy is kept for undo)" "$(pcg_obj crontab_user "$(id -un)" line "$LINE" '#matches' "$count")"
        fi
        id="$(pcg_new_id)"; orig="$BK/$id.orig"
        cp -- "$cur" "$orig" || fail "Could not back up the crontab"
        grep -vFx -- "$LINE" "$cur" >"$new"
        crontab "$new" 2>/dev/null || fail "crontab refused the new table; nothing changed."
        crontab -l >"$cur" 2>/dev/null
        after="$(sha_of "$cur")"
        pcg_backup_write "$id" type crontab-line user "$(id -un)" orig "$orig" line "$LINE" after_sha "$after" '#count' "$count"
        pcg_log "$(pcg_obj action remove-cron-line id "$id" user "$(id -un)" line "$LINE" time "$(now)")"
        out "done" "Removed $count line(s) from the crontab of $(id -un). Undo: --action undo --id $id --confirmed" "$(pcg_obj id "$id")"
        return
    fi
    [ -n "$FILE" ] || fail "--file is required"
    [ -f "$FILE" ] || fail "File not found: $FILE"
    local abs
    abs="$(abspath "$FILE")" || fail "Cannot resolve $FILE"
    [ -L "$abs" ] && fail "$abs is a symbolic link; run this on the file it points to."
    count="$(grep -cFx -- "$LINE" "$abs")"
    [ "$count" -gt 0 ] || fail "That exact line is not in $abs. Copy the 'line' value from the scan evidence exactly."
    if [ "$CONFIRMED" = 0 ]; then
        local note=""
        [ -w "$abs" ] || note="Needs root: the user must run the confirmed command with sudo in their own terminal."
        dry "remove $count line(s) exactly matching it from $abs (a full copy is kept for undo; the file keeps its owner and permissions)" "$(pcg_obj file "$abs" line "$LINE" '#matches' "$count")" "$note"
    fi
    [ -w "$abs" ] || need_root
    id="$(pcg_new_id)"; orig="$BK/$id.orig"
    cp -p -- "$abs" "$orig" || fail "Could not back up $abs"
    grep -vFx -- "$LINE" "$abs" >"$new"
    # A symlink swapped in here would send a root write somewhere else.
    [ -L "$abs" ] && fail "$abs is now a symbolic link; not writing through it."
    cat -- "$new" >"$abs" || fail "Could not write $abs"
    after="$(sha_of "$abs")"
    pcg_backup_write "$id" type file-line file "$abs" orig "$orig" line "$LINE" after_sha "$after" '#count' "$count"
    pcg_log "$(pcg_obj action "$ACTION" id "$id" file "$abs" line "$LINE" time "$(now)")"
    out "done" "Removed $count line(s) from $abs. Undo: --action undo --id $id --confirmed" "$(pcg_obj id "$id" file "$abs")"
}

act_disable_autostart() {
    [ -n "$FILE" ] || fail "--file <path to .desktop> is required"
    [ -f "$FILE" ] || fail "File not found: $FILE"
    case "$FILE" in *.desktop) ;; *) fail "$FILE is not a .desktop file" ;; esac
    local abs cfg
    abs="$(abspath "$FILE")" || fail "Cannot resolve $FILE"
    cfg="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
    if [[ $abs == "$HOME"/* ]]; then
        P="$abs"
        act_quarantine
        return
    fi
    # System-wide entry: a same-named file with Hidden=true in the user's autostart folder switches it off for this user.
    local ov id h
    ov="$cfg/$(basename "$abs")"
    if [ -e "$ov" ]; then
        if grep -qx 'Hidden=true' "$ov"; then out ok "$abs is already switched off for you by $ov." "$(pcg_obj override "$ov")"; return; fi
        fail "You already have your own copy at $ov. Add a line 'Hidden=true' to it (or quarantine it and run this again)."
    fi
    if [ "$CONFIRMED" = 0 ]; then
        dry "create $ov containing Hidden=true, so the system autostart '$(basename "$abs")' no longer starts when you log in (the system file stays untouched; undo deletes the override)" "$(pcg_obj file "$abs" override "$ov")"
    fi
    mkdir -p "$cfg" || fail "Cannot create $cfg"
    printf '[Desktop Entry]\nType=Application\nName=%s (disabled by pc-guardian)\nHidden=true\n' "$(basename "$abs" .desktop)" >"$ov" || fail "Cannot write $ov"
    h="$(sha_of "$ov")"
    id="$(pcg_new_id)"
    pcg_backup_write "$id" type autostart-override file "$ov" source "$abs" sha256 "$h"
    pcg_log "$(pcg_obj action disable-autostart id "$id" source "$abs" override "$ov" time "$(now)")"
    out "done" "Switched off autostart '$(basename "$abs")' for your account with $ov. Undo: --action undo --id $id --confirmed" "$(pcg_obj id "$id" override "$ov")"
}

act_stop_process() {
    [[ $PID_ =~ ^[0-9]+$ ]] || fail "--pid <number> is required"
    [ "$PID_" -gt 1 ] || fail "Refusing to stop PID $PID_."
    { [ "$PID_" = "$$" ] || [ "$PID_" = "$PPID" ]; } && fail "Refusing to stop pc-guardian itself."
    [ -d "/proc/$PID_" ] || fail "No process with PID $PID_."
    local comm="" exe cmd
    read -r comm <"/proc/$PID_/comm" 2>/dev/null
    exe="$(readlink "/proc/$PID_/exe" 2>/dev/null)"
    cmd="$(tr '\0' ' ' 2>/dev/null <"/proc/$PID_/cmdline")"
    local data
    data="$(pcg_obj '#pid' "$PID_" name "$comm" path "$exe" command_line "${cmd:0:500}")"
    if [ "$CONFIRMED" = 0 ]; then
        local note=""
        kill -0 "$PID_" 2>/dev/null || note="It belongs to another user: needs root (the user runs the confirmed command with sudo in their own terminal)."
        dry "force-stop '$comm' (PID $PID_${exe:+, $exe}). This cannot be undone; unsaved work in it is lost" "$data" "$note"
    fi
    kill -0 "$PID_" 2>/dev/null || { pcg_is_root && fail "Could not signal PID $PID_."; need_root; }
    kill -TERM "$PID_" 2>/dev/null
    local sig=TERM
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        kill -0 "$PID_" 2>/dev/null || break
        sleep 0.2
    done
    if kill -0 "$PID_" 2>/dev/null && [ "$(awk '{ print $3 }' "/proc/$PID_/stat" 2>/dev/null)" != Z ]; then
        sig=KILL
        kill -KILL "$PID_" 2>/dev/null
        sleep 0.3
    fi
    pcg_log "$(pcg_obj action stop-process '#pid' "$PID_" name "$comm" path "$exe" command_line "${cmd:0:500}" signal "$sig" time "$(now)")"
    if kill -0 "$PID_" 2>/dev/null && [ "$(awk '{ print $3 }' "/proc/$PID_/stat" 2>/dev/null)" != Z ]; then
        fail "PID $PID_ is still running after SIGKILL (stuck in the kernel?)." "$data"
    fi
    out "done" "Stopped $comm (PID $PID_, signal $sig). Not reversible. If it starts again, look for its autostart in the scan findings." "$data"
}

act_undo() {
    [ -n "$ID" ] || fail "--id is required (see --action list)"
    valid_id "$ID" || fail "Invalid id: $ID"
    local rec="$BK/$ID.rec"
    if [ ! -f "$rec" ]; then
        [ -f "$BK/$ID.undone" ] && fail "Action $ID was already undone."
        fail "No backup with id $ID in $ST. Use --action list$(pcg_is_root || printf ' (changes made with sudo are undone with sudo)')."
    fi
    local type
    type="$(pcg_backup_get "$ID" type)"
    [ "$CONFIRMED" = 0 ] && dry "reverse $type action $ID" "$(pcg_backup_json "$rec")"
    local msg orig stored file cur after link tgt scope unit sflag=()
    case "$type" in
        quarantine)
            orig="$(pcg_backup_get "$ID" original)"
            [ -w "$(dirname "$orig")" ] || [ ! -e "$(dirname "$orig")" ] || need_root
            msg="$(pcg_unquarantine "$ID" 2>&1)" || fail "${msg:-Could not restore $orig}"
            msg="Restored $orig." ;;
        quarantine-link)
            orig="$(pcg_backup_get "$ID" original)"; stored="$(pcg_backup_get "$ID" stored)"
            [ -e "$orig" ] || [ -L "$orig" ] && fail "Something already exists at $orig; not overwriting."
            mkdir -p "$(dirname "$orig")" && mv -- "$stored" "$orig" || fail "Could not restore $orig"
            rmdir "$(dirname "$stored")" 2>/dev/null
            msg="Restored link $orig." ;;
        unit)
            scope="$(pcg_backup_get "$ID" scope)"; unit="$(pcg_backup_get "$ID" unit)"
            [ "$scope" = user ] && { USER_UNIT=1; sflag=(--user); }
            if [ "$(pcg_backup_get "$ID" mode)" = links ]; then
                while IFS="$TAB" read -r link tgt; do
                    [ -n "$link" ] || continue
                    [ -e "$link" ] || [ -L "$link" ] && continue
                    mkdir -p "$(dirname "$link")" && ln -s -- "$tgt" "$link" || fail "Could not recreate $link (needs root?)"
                done <<<"$(pcg_backup_get "$ID" links)"
                pcg_has systemctl && [ "${PCG_NO_SYSTEMCTL:-0}" != 1 ] && systemctl "${sflag[@]}" daemon-reload >/dev/null 2>&1
                msg="Re-enabled $unit ($scope): its enable links are back; it starts at the next boot/login."
            else
                [ "$scope" = system ] && ! pcg_is_root && need_root
                systemctl_ok || fail "systemctl is not reachable for $scope units right now."
                case "$(pcg_backup_get "$ID" was_enabled)" in enabled | enabled-runtime) systemctl "${sflag[@]}" enable "$unit" >/dev/null 2>&1 || fail "systemctl enable $unit failed" ;; esac
                [ "$(pcg_backup_get "$ID" was_active)" = active ] && { systemctl "${sflag[@]}" start "$unit" >/dev/null 2>&1 || fail "systemctl start $unit failed"; }
                msg="Restored $unit ($scope) to enabled=$(pcg_backup_get "$ID" was_enabled), active=$(pcg_backup_get "$ID" was_active)."
            fi ;;
        crontab-line)
            [ "$(pcg_backup_get "$ID" user)" = "$(id -un)" ] || fail "This crontab belongs to $(pcg_backup_get "$ID" user); run undo as that user."
            orig="$(pcg_backup_get "$ID" orig)"; after="$(pcg_backup_get "$ID" after_sha)"
            cur="$(mktemp "${TMPDIR:-/tmp}/pcg-undo.XXXXXX")"
            crontab -l >"$cur" 2>/dev/null
            if [ "$(sha_of "$cur")" != "$after" ]; then rm -f "$cur"; fail "Your crontab changed after pc-guardian edited it; not overwriting. The original is saved in $orig (restore it with: crontab $(sq "$orig"))."; fi
            rm -f "$cur"
            crontab "$orig" || fail "crontab refused the saved table ($orig)."
            msg="Restored the crontab of $(id -un)." ;;
        file-line)
            file="$(pcg_backup_get "$ID" file)"; orig="$(pcg_backup_get "$ID" orig)"; after="$(pcg_backup_get "$ID" after_sha)"
            [ -f "$orig" ] || fail "The saved copy $orig is missing."
            [ -w "$file" ] || [ ! -e "$file" ] || need_root
            [ -L "$file" ] && fail "$file is now a symbolic link; not writing through it. The original is saved in $orig."
            if [ -e "$file" ] && [ "$(sha_of "$file")" != "$after" ]; then fail "$file changed after pc-guardian edited it; not overwriting. The original is saved in $orig."; fi
            cat -- "$orig" >"$file" || fail "Could not write $file"
            msg="Restored $file." ;;
        autostart-override)
            file="$(pcg_backup_get "$ID" file)"
            if [ -e "$file" ]; then
                [ "$(sha_of "$file")" = "$(pcg_backup_get "$ID" sha256)" ] || fail "$file was changed after pc-guardian created it; remove it yourself if you want the autostart back."
                rm -f -- "$file" || fail "Could not remove $file"
            fi
            msg="Removed $file; the system autostart '$(basename "$(pcg_backup_get "$ID" source)")' runs again at your next login." ;;
        *) fail "Unknown backup type '$type'." ;;
    esac
    pcg_backup_done "$ID"
    pcg_log "$(pcg_obj action undo id "$ID" type "$type" time "$(now)")"
    out "done" "$msg" "$(pcg_obj id "$ID" type "$type")"
}

case "$ACTION" in
    list) act_list ;;
    quarantine) act_quarantine ;;
    disable-unit) act_disable_unit ;;
    remove-cron-line) if [ -n "$FILE" ]; then act_remove_line file; else act_remove_line crontab; fi ;;
    remove-profile-line) act_remove_line file ;;
    disable-autostart) act_disable_autostart ;;
    stop-process) act_stop_process ;;
    undo) act_undo ;;
    "") fail "--action is required: quarantine|disable-unit|remove-cron-line|remove-profile-line|disable-autostart|stop-process|undo|list" ;;
    *) fail "Unknown action '$ACTION'. Valid: quarantine|disable-unit|remove-cron-line|remove-profile-line|disable-autostart|stop-process|undo|list" ;;
esac
