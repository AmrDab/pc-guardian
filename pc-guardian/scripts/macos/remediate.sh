#!/bin/bash
# pc-guardian fixes for macOS. Every action is a DRY RUN unless --confirmed is passed, and every
# confirmed action is logged and (except stop-process) can be reversed with --action undo --id <id>.
# Pass --confirmed only after the user has said yes to that specific action.
# State: ~/Library/Application Support/pc-guardian (quarantine/, backups/, actions.log);
# root runs use /Library/Application Support/pc-guardian.
#
#   bash remediate.sh --action quarantine --path ~/Downloads/invoice.pdf.command              # shows what would happen
#   bash remediate.sh --action quarantine --path ~/Downloads/invoice.pdf.command --confirmed  # does it
#   bash remediate.sh --action disable-launch-item --path ~/Library/LaunchAgents/com.x.plist [--confirmed]
#   bash remediate.sh --action remove-cron-line --line '<exact crontab line>' [--confirmed]
#   bash remediate.sh --action remove-profile-line --file ~/.zshrc --line '<exact line>' [--confirmed]
#   bash remediate.sh --action stop-process --pid 1234 [--confirmed]
#   bash remediate.sh --action list
#   bash remediate.sh --action undo --id 20261128-101500-ab12 [--confirmed]

export LC_ALL=C
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../common/lib.sh
. "$SCRIPT_DIR/../common/lib.sh"

ACTION=""; P=""; LABEL=""; LINE=""; LINE_SET=0; FILE=""; PID_ARG=""; ID=""; CONFIRMED=0
ORIG_ARGS=("$@")
while [ $# -gt 0 ]; do
    case "$1" in
        --action) ACTION="${2:-}"; shift 2 ;;
        --path) P="${2:-}"; shift 2 ;;
        --label) LABEL="${2:-}"; shift 2 ;;
        --line) LINE="${2:-}"; LINE_SET=1; shift 2 ;;
        --file) FILE="${2:-}"; shift 2 ;;
        --pid) PID_ARG="${2:-}"; shift 2 ;;
        --id) ID="${2:-}"; shift 2 ;;
        --confirmed) CONFIRMED=1; shift ;;
        *) pcg_result "${ACTION:-unknown}" error "Unknown option: $1"; exit 2 ;;
    esac
done

fail() { pcg_result "$ACTION" error "$1" "${2:-}"; exit 1; }
SUDO_CMD="sudo bash '$SCRIPT_DIR/remediate.sh'"
for a in "${ORIG_ARGS[@]}"; do SUDO_CMD="$SUDO_CMD '$(printf '%s' "$a" | sed "s/'/'\\\\''/g")'"; done
need_root() { fail "$1 Needs administrator rights: ask the user to run the same command with sudo in their own Terminal: $SUDO_CMD"; }
dry_run() { # dry_run <plan> [data_json]
    if [ $CONFIRMED -eq 0 ]; then
        pcg_result "$ACTION" dry-run "Would: $1. Nothing was changed. Ask the user; re-run with --confirmed only after they say yes." "${2:-}"
        exit 0
    fi
}
now() { date '+%Y-%m-%dT%H:%M:%S'; }
abs_path() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$PWD" "$1" ;; esac; }
STATE="$(pcg_state_dir)" || fail "Cannot create the pc-guardian state folder."

# Never move these: macOS system locations (SIP-protected anyway) or the state folder itself.
protected_path() {
    case "$1" in
        / | /System | /System/* | /usr | /usr/bin/* | /usr/sbin/* | /usr/lib/* | /usr/libexec/* | /bin | /bin/* | /sbin | /sbin/* | \
            /Library | /Applications | /Users | "$HOME" | "$STATE" | "$STATE"/*) return 0 ;;
    esac
    return 1
}

launch_domain() { # gui/<uid> for agents, system for daemons
    case "$1" in */LaunchDaemons/*) printf 'system' ;; *) printf 'gui/%s' "$(id -u)" ;; esac
}
find_plist_by_label() {
    local d f l
    for d in "$HOME/Library/LaunchAgents" "$PCG_SYSROOT/Library/LaunchAgents" "$PCG_SYSROOT/Library/LaunchDaemons"; do
        [ -f "$d/$1.plist" ] && { printf '%s' "$d/$1.plist"; return 0; }
    done
    for d in "$HOME/Library/LaunchAgents" "$PCG_SYSROOT/Library/LaunchAgents" "$PCG_SYSROOT/Library/LaunchDaemons"; do
        for f in "$d"/*.plist "$d"/.*.plist; do
            [ -f "$f" ] || continue
            l="$(plutil -extract Label raw -o - "$f" 2>/dev/null)"
            [ "$l" = "$1" ] && { printf '%s' "$f"; return 0; }
        done
    done
    return 1
}
is_shell_profile() {
    case "$(basename "$1")" in
        .zshrc | .zprofile | .zshenv | .zlogin | .zlogout | .bashrc | .bash_profile | .bash_login | .profile | zshrc | zprofile | zshenv | zlogin | profile | bashrc) return 0 ;;
    esac
    return 1
}
valid_id() { printf '%s' "$1" | grep -Eq '^[0-9]{8}-[0-9]{6}-[0-9a-f]{4}$'; }

case "$ACTION" in
    list)
        items="$(for f in "$STATE/backups"/*.rec; do [ -f "$f" ] || continue; pcg_backup_json "$f"; echo; done | pcg_arr_lines)"
        n="$(printf '%s' "$items" | grep -o '"id":' | wc -l | tr -d ' ')"
        pcg_result list ok "$n reversible action(s) recorded. Undo with --action undo --id <id>." "$items"
        ;;

    quarantine)
        [ -n "$P" ] || fail "--path is required."
        P="$(abs_path "$P")"; P="${P%/}"
        [ -e "$P" ] || [ -L "$P" ] || fail "Path not found: $P"
        protected_path "$P" && fail "Refusing to quarantine a protected system location: $P"
        hash=""; [ -f "$P" ] && hash="$(pcg_sha256 "$P")"
        dry_run "move '$P' into $STATE/quarantine/<id>/ (renamed with .quarantine, permissions removed so it cannot run; restorable with --action undo)" \
            "$(pcg_obj path "$P" sha256 "$hash")"
        [ -w "$(dirname "$P")" ] || need_root "Cannot move '$P': its folder is not writable by this user."
        id="$(pcg_quarantine "$P")" || fail "Could not move '$P' (in use or protected by macOS; if macOS showed a permission prompt, the user can allow it and retry)."
        pcg_result quarantine "done" "Quarantined. Undo: --action undo --id $id" \
            "$(pcg_obj id "$id" original "$P" stored "$(pcg_backup_get "$id" stored)" sha256 "$hash")"
        ;;

    disable-launch-item)
        if [ -z "$P" ] && [ -n "$LABEL" ]; then P="$(find_plist_by_label "$LABEL")" || fail "No launch item with label '$LABEL' found."; fi
        [ -n "$P" ] || fail "--path <plist> or --label is required."
        P="$(abs_path "$P")"
        [ -f "$P" ] || fail "Launch item file not found: $P"
        case "$P" in */LaunchAgents/*.plist | */LaunchDaemons/*.plist) ;; *) fail "Not a LaunchAgents/LaunchDaemons .plist: $P" ;; esac
        case "$P" in /System/*) fail "Refusing to touch macOS's own launch items in /System." ;; esac
        label="$LABEL"
        [ -n "$label" ] || label="$(plutil -extract Label raw -o - "$P" 2>/dev/null)"
        [ -n "$label" ] || label="$(basename "$P" .plist)"
        domain="$(launch_domain "$P")"
        loaded=no
        if pcg_has launchctl && launchctl print "$domain/$label" >/dev/null 2>&1; then loaded=yes; fi
        dry_run "stop launch item '$label' (launchctl bootout $domain/$label; currently loaded: $loaded) and move $P into quarantine so it does not start again. Undo moves it back$([ $loaded = yes ] && echo ' and loads it again')" \
            "$(pcg_obj plist "$P" label "$label" domain "$domain" loaded "$loaded")"
        if [ "$domain" = system ] && ! pcg_is_root; then need_root "LaunchDaemons run as root."; fi
        [ -w "$(dirname "$P")" ] || need_root "Cannot move '$P': its folder is not writable by this user."
        # Try bootout even if `launchctl print` did not see it; a never-loaded item just fails here, which is fine.
        boot=skipped
        if pcg_has launchctl; then
            if launchctl bootout "$domain/$label" >/dev/null 2>&1; then boot=ok; loaded=yes
            elif [ $loaded = yes ]; then boot=failed
            else boot="not loaded"; fi
        fi
        id="$(pcg_quarantine "$P")" || fail "launchctl bootout: $boot, but moving the plist failed. Nothing else changed."
        st="$(pcg_backup_get "$id" stored)"; mode="$(pcg_backup_get "$id" mode)"; hash="$(pcg_backup_get "$id" sha256)"
        pcg_backup_write "$id" type launch-item original "$P" stored "$st" sha256 "$hash" mode "$mode" label "$label" domain "$domain" was_loaded "$loaded"
        pcg_log "$(pcg_obj action disable-launch-item id "$id" plist "$P" label "$label" domain "$domain" bootout "$boot" time "$(now)")"
        msg="Launch item '$label' disabled (plist quarantined"
        msg="$msg; bootout: $boot"
        pcg_result disable-launch-item "done" "$msg). Undo: --action undo --id $id" "$(pcg_obj id "$id" plist "$P" label "$label" domain "$domain" bootout "$boot")"
        ;;

    remove-cron-line)
        [ $LINE_SET -eq 1 ] && [ -n "$LINE" ] || fail "--line '<exact crontab line>' is required."
        pcg_has crontab || fail "crontab is not available."
        cur="$(crontab -l 2>/dev/null)"
        printf '%s\n' "$cur" | grep -Fxq -e "$LINE" || fail "That exact line is not in the crontab of $(id -un). Use crontab -l to see it."
        cnt="$(printf '%s\n' "$cur" | grep -Fxc -e "$LINE")"
        dry_run "remove $cnt line(s) exactly matching '$LINE' from the crontab of $(id -un) (the full crontab is backed up; undo restores it)" "$(pcg_obj line "$LINE" '#matches' "$cnt")"
        id="$(pcg_new_id)"
        orig="$STATE/backups/$id.crontab"; new="$STATE/backups/$id.crontab.new"
        printf '%s\n' "$cur" >"$orig"
        printf '%s\n' "$cur" | grep -Fxv -e "$LINE" >"$new"
        crontab "$new" 2>"$STATE/backups/$id.err" || {
            e="$(cat "$STATE/backups/$id.err")"; rm -f "$orig" "$new" "$STATE/backups/$id.err"
            fail "crontab refused the change ($e). On macOS this usually means the Terminal app needs Full Disk Access (System Settings > Privacy & Security), or the user runs the command in their own Terminal."
        }
        rm -f "$STATE/backups/$id.err"
        pcg_backup_write "$id" type cron line "$LINE" original_copy "$orig" new_copy "$new" user "$(id -un)"
        pcg_log "$(pcg_obj action remove-cron-line id "$id" line "$LINE" time "$(now)")"
        pcg_result remove-cron-line "done" "Removed the line from the crontab. Undo: --action undo --id $id" "$(pcg_obj id "$id" line "$LINE")"
        ;;

    remove-profile-line)
        [ -n "$FILE" ] || fail "--file <shell startup file> is required."
        [ $LINE_SET -eq 1 ] && [ -n "$LINE" ] || fail "--line '<exact line>' is required."
        FILE="$(abs_path "$FILE")"
        [ -f "$FILE" ] || fail "File not found: $FILE"
        is_shell_profile "$FILE" || fail "Only shell startup files (.zshrc, .zprofile, .bash_profile, .bashrc, .profile, /etc/zshrc, ...) can be edited with this action."
        grep -Fxq -e "$LINE" "$FILE" || fail "That exact line is not in $FILE."
        cnt="$(grep -Fxc -e "$LINE" "$FILE")"
        dry_run "remove $cnt line(s) exactly matching '$LINE' from $FILE (a full copy is backed up; undo restores it)" "$(pcg_obj file "$FILE" line "$LINE" '#matches' "$cnt")"
        [ -w "$FILE" ] || need_root "$FILE is not writable by this user."
        id="$(pcg_new_id)"
        orig="$STATE/backups/$id.orig"; new="$STATE/backups/$id.new"
        cp -p "$FILE" "$orig" || fail "Could not back up $FILE."
        grep -Fxv -e "$LINE" "$FILE" >"$new"
        # Write through the existing file (keeps its permissions, owner and any symlink, e.g. dotfile repos). No sed -i.
        cat "$new" >"$FILE" || fail "Could not write $FILE; the original is unchanged in $orig."
        pcg_backup_write "$id" type profile-line file "$FILE" line "$LINE" original_copy "$orig" new_copy "$new"
        pcg_log "$(pcg_obj action remove-profile-line id "$id" file "$FILE" line "$LINE" time "$(now)")"
        pcg_result remove-profile-line "done" "Removed the line from $FILE. Open a new Terminal window for it to take effect. Undo: --action undo --id $id" \
            "$(pcg_obj id "$id" file "$FILE" line "$LINE")"
        ;;

    stop-process)
        case "$PID_ARG" in '' | *[!0-9]*) fail "--pid <number> is required." ;; esac
        [ "$PID_ARG" -gt 1 ] || fail "Refusing to stop PID $PID_ARG."
        if [ "$PID_ARG" = "$$" ] || [ "$PID_ARG" = "$PPID" ]; then fail "Refusing to stop this script or its parent."; fi
        comm="$(ps -p "$PID_ARG" -o comm= 2>/dev/null)"
        [ -n "$comm" ] || fail "No process with PID $PID_ARG."
        args="$(ps -p "$PID_ARG" -ww -o args= 2>/dev/null)"
        dry_run "force-stop '$comm' (PID $PID_ARG): TERM, then KILL after 3 seconds. Not reversible; unsaved work in it is lost" "$(pcg_obj '#pid' "$PID_ARG" path "$comm" command_line "$args")"
        if ! kill -TERM "$PID_ARG" 2>/dev/null; then
            kill -0 "$PID_ARG" 2>/dev/null && need_root "Not allowed to stop PID $PID_ARG (it belongs to root or another user)."
            fail "Could not stop PID $PID_ARG (it may have exited already)."
        fi
        i=0
        while kill -0 "$PID_ARG" 2>/dev/null && [ $i -lt 30 ]; do sleep 0.1 2>/dev/null || sleep 1; i=$((i + 1)); done
        how=TERM
        if kill -0 "$PID_ARG" 2>/dev/null; then kill -KILL "$PID_ARG" 2>/dev/null; how=KILL; fi
        pcg_log "$(pcg_obj action stop-process '#pid' "$PID_ARG" path "$comm" command_line "$args" signal "$how" time "$(now)")"
        pcg_result stop-process "done" "Stopped $comm (PID $PID_ARG, $how). Its autostart (if any) can start it again: disable that too." "$(pcg_obj path "$comm" signal "$how")"
        ;;

    undo)
        valid_id "$ID" || fail "--id must look like YYYYMMDD-HHMMSS-xxxx. Use --action list."
        rec="$STATE/backups/$ID.rec"
        [ -f "$rec" ] || fail "No backup with id '$ID' (already undone, or made as another user / root). Use --action list."
        type="$(pcg_backup_get "$ID" type)"
        recjson="$(pcg_backup_json "$rec")"
        case "$type" in
            quarantine) plan="move $(pcg_backup_get "$ID" stored) back to $(pcg_backup_get "$ID" original)" ;;
            launch-item) plan="move the launch item back to $(pcg_backup_get "$ID" original)$([ "$(pcg_backup_get "$ID" was_loaded)" = yes ] && echo ' and load it with launchctl bootstrap')" ;;
            cron) plan="restore the crontab line '$(pcg_backup_get "$ID" line)'" ;;
            profile-line) plan="restore the line '$(pcg_backup_get "$ID" line)' in $(pcg_backup_get "$ID" file)" ;;
            *) fail "Unknown backup type '$type'." ;;
        esac
        dry_run "reverse $type action $ID: $plan" "$recjson"
        msg="Reversed $type action $ID."
        case "$type" in
            quarantine | launch-item)
                orig="$(pcg_backup_get "$ID" original)"; st="$(pcg_backup_get "$ID" stored)"
                [ -e "$orig" ] && fail "Something already exists at $orig; not overwriting."
                [ -e "$st" ] || fail "The quarantined copy is missing: $st"
                [ -w "$(dirname "$orig")" ] || [ ! -d "$(dirname "$orig")" ] || need_root "Cannot write to $(dirname "$orig")."
                pcg_unquarantine "$ID"
                [ -e "$orig" ] || fail "Could not move $st back to $orig."
                if [ "$type" = launch-item ] && [ "$(pcg_backup_get "$ID" was_loaded)" = yes ]; then
                    dom="$(pcg_backup_get "$ID" domain)"
                    if launchctl bootstrap "$dom" "$orig" >/dev/null 2>&1; then msg="$msg Launch item loaded again."
                    else msg="$msg The plist is back; it will load at next login/restart (launchctl bootstrap $dom failed now)."; fi
                fi ;;
            cron)
                orig="$(pcg_backup_get "$ID" original_copy)"; new="$(pcg_backup_get "$ID" new_copy)"; line="$(pcg_backup_get "$ID" line)"
                cur="$(crontab -l 2>/dev/null)"
                if [ "$cur" = "$(cat "$new")" ]; then
                    crontab "$orig" 2>/dev/null || fail "crontab refused the restore (Terminal may need Full Disk Access). The original is in $orig."
                else
                    # The crontab changed since; do not lose those edits: add the line back at the end.
                    { printf '%s\n' "$cur"; printf '%s\n' "$line"; } | grep -v '^$' >"$new.merge"
                    crontab "$new.merge" 2>/dev/null || fail "crontab refused the restore. The original is in $orig."
                    msg="$msg The crontab had changed since, so the line was added back at the end."
                fi ;;
            profile-line)
                f="$(pcg_backup_get "$ID" file)"; orig="$(pcg_backup_get "$ID" original_copy)"; new="$(pcg_backup_get "$ID" new_copy)"; line="$(pcg_backup_get "$ID" line)"
                [ -f "$orig" ] || fail "Backup copy missing: $orig"
                [ -w "$f" ] || [ ! -e "$f" ] || need_root "$f is not writable by this user."
                if [ -f "$f" ] && cmp -s "$f" "$new"; then
                    cat "$orig" >"$f" || fail "Could not write $f."
                else
                    printf '%s\n' "$line" >>"$f" || fail "Could not write $f."
                    msg="$msg $f had changed since, so the line was added back at the end."
                fi ;;
        esac
        pcg_backup_done "$ID"
        pcg_log "$(pcg_obj action undo id "$ID" type "$type" time "$(now)")"
        pcg_result undo "done" "$msg" "$recjson"
        ;;

    "") pcg_result unknown error "--action is required: quarantine|disable-launch-item|remove-cron-line|remove-profile-line|stop-process|undo|list"; exit 2 ;;
    *) pcg_result "$ACTION" error "Unknown action '$ACTION'. Valid: quarantine|disable-launch-item|remove-cron-line|remove-profile-line|stop-process|undo|list"; exit 2 ;;
esac
