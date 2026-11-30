#!/bin/bash
# Optional deeper scans on macOS with free / open-source tools. Installs and downloads need --confirmed.
#   --tool install --package yara|clamav   brew install (only if Homebrew is already installed)
#   --tool yara --path P [--rules F]       YARA + YARA-Forge "core" rules (downloaded on first use) against P
#   --tool clamav --path P                 ClamAV signatures (downloaded on first use, ~300 MB) against P
#   --tool outdated                        pending macOS updates (softwareupdate -l) + brew outdated
# Scans only read. Nothing found is deleted; use remediate.sh for fixes.
#
#   bash deep-scan.sh --tool install --package yara --confirmed
#   bash deep-scan.sh --tool yara --path ~/Downloads --confirmed

export LC_ALL=C
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../common/lib.sh
. "$SCRIPT_DIR/../common/lib.sh"

TOOL=""; PKG=""; P=""; RULES=""; CONFIRMED=0
while [ $# -gt 0 ]; do
    case "$1" in
        --tool) TOOL="${2:-}"; shift 2 ;;
        --package) PKG="${2:-}"; shift 2 ;;
        --path) P="${2:-}"; shift 2 ;;
        --rules) RULES="${2:-}"; shift 2 ;;
        --confirmed) CONFIRMED=1; shift ;;
        *) pcg_result "${TOOL:-unknown}" error "Unknown option: $1"; exit 2 ;;
    esac
done
fail() { pcg_result "$TOOL" error "$1" "${2:-}"; exit 1; }
dry_run() {
    if [ $CONFIRMED -eq 0 ]; then
        pcg_result "$TOOL" dry-run "Would: $1. Nothing was changed. Ask the user; re-run with --confirmed after they say yes." "${2:-}"
        exit 0
    fi
}
STATE="$(pcg_state_dir)" || fail "Cannot create the pc-guardian state folder."

# Homebrew may not be on PATH for non-login shells.
PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
find_tool() { command -v "$1" 2>/dev/null; }
need_tool() { # need_tool <binary> <package>: sets TOOL_BIN or exits with status "missing"
    local t
    t="$(find_tool "$1")"
    if [ -z "$t" ]; then
        pcg_result "$TOOL" missing "$2 is not installed. Offer: deep-scan.sh --tool install --package $2 --confirmed (needs Homebrew)."
        exit 2
    fi
    TOOL_BIN="$t"
}
need_path() {
    [ -n "$P" ] && [ -e "$P" ] || fail "--path <file or folder> is required and must exist."
    case "$P" in /*) ;; *) P="$PWD/$P" ;; esac
}
# Errors / messages of a tool as a JSON array (max 10 lines).
lines_json() { grep . "$1" 2>/dev/null | head -n 10 | while IFS= read -r l; do pcg_json_str "$l"; echo; done | pcg_arr_lines; }

case "$TOOL" in
    install)
        case "$PKG" in
            yara) bin=yara; lic="BSD-3-Clause" ;;
            clamav) bin=clamscan; lic="GPL-2.0" ;;
            *) fail "--package yara|clamav is required." ;;
        esac
        if t="$(find_tool "$bin")" && [ -n "$t" ]; then pcg_result install ok "$PKG is already installed: $t"; exit 0; fi
        if ! pcg_has brew; then
            pcg_result install missing "Homebrew is not installed, so $PKG cannot be installed automatically. The user can install Homebrew themselves from https://brew.sh (official one-line installer, run in their own Terminal), then: brew install $PKG"
            exit 2
        fi
        pcg_is_root && fail "Homebrew refuses to run as root. Run this without sudo."
        dry_run "run 'brew install $PKG' (official Homebrew formula, license $lic; downloads from Homebrew's servers)"
        out="$(mktemp "${TMPDIR:-/tmp}/pcg-brew.XXXXXX")"
        brew install "$PKG" >"$out" 2>&1
        rc=$?
        t="$(find_tool "$bin")"
        if [ -n "$t" ]; then pcg_result install "done" "Installed $PKG: $t" "$(lines_json "$out")"
        else pcg_result install error "brew install $PKG exited $rc and $bin was not found." "$(tail -n 8 "$out" | while IFS= read -r l; do pcg_json_str "$l"; echo; done | pcg_arr_lines)"; fi
        rm -f "$out"
        ;;

    yara)
        need_path
        need_tool yara yara; exe="$TOOL_BIN"
        dir="$STATE/yara"
        if [ -n "$RULES" ]; then
            [ -f "$RULES" ] || fail "Rules file not found: $RULES"
            rule="$RULES"
        else
            rule="$(find "$dir" -name '*.yar' -type f 2>/dev/null | head -n 1)"
            if [ -z "$rule" ] || [ -n "$(find "$rule" -mtime +14 2>/dev/null)" ]; then
                dry_run "download the YARA-Forge core rule set (~2 MB zip from github.com/YARAHQ/yara-forge, each rule under its own upstream license) into $dir, then scan $P"
                pcg_has curl || fail "curl is not available."
                mkdir -p "$dir"
                zip="$dir/core.zip"
                curl -fsSL --max-time 120 -o "$zip" "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip" || fail "Download of the YARA-Forge rules failed."
                if pcg_has unzip; then unzip -q -o "$zip" -d "$dir" || fail "Could not unpack $zip."
                else ditto -x -k "$zip" "$dir" || fail "Could not unpack $zip."; fi
                rm -f "$zip"
                rule="$(find "$dir" -name '*.yar' -type f 2>/dev/null | head -n 1)"
                [ -n "$rule" ] || fail "The rule download did not contain a .yar file."
                touch "$rule"
            fi
        fi
        out="$(mktemp "${TMPDIR:-/tmp}/pcg-yara.XXXXXX")"; err="$(mktemp "${TMPDIR:-/tmp}/pcg-yara.XXXXXX")"
        note=""
        total=0; listed=0
        if [ -d "$P" ]; then
            # YARA does not unpack archives: byte-pattern rules hit random compressed data (false alarms) and big
            # archives are very slow. .dmg/.pkg/.xip are compressed containers too. Online-only cloud files would be
            # downloaded. Skip all of these and say so.
            lst="$(mktemp "${TMPDIR:-/tmp}/pcg-yara.XXXXXX")"
            find "$P" \( -path "$HOME/Library/Mobile Documents" -o -path "$HOME/Library/CloudStorage" \) -prune -o -type f -print 2>/dev/null >"$lst.all"
            total="$(grep -c . "$lst.all")"
            grep -Eiv '\.(zip|7z|rar|gz|tgz|bz2|xz|zst|cab|jar|apk|whl|nupkg|dmg|pkg|mpkg|xip|sparseimage|sparsebundle|iso)$' "$lst.all" |
                while IFS= read -r f; do
                    s="$(pcg_size "$f")"
                    [ "${s:-0}" -le 268435456 ] 2>/dev/null && printf '%s\n' "$f"
                done >"$lst"
            listed="$(grep -c . "$lst")"
            if [ "$total" -gt "$listed" ]; then note=" Skipped $((total - listed)) compressed archive(s)/disk images/installer packages or files over 256 MB; scan those with --tool clamav, which unpacks them."; fi
            "$exe" -w -p 4 --scan-list "$rule" "$lst" >"$out" 2>"$err"
            rc=$?
            rm -f "$lst" "$lst.all"
        else
            listed=1
            "$exe" -w "$rule" "$P" >"$out" 2>"$err"
            rc=$?
        fi
        hits="$(awk -v US="$(printf '\037')" 'NF >= 2 { r = $1; sub(/^[^ ]+ /, ""); print r US $0 }' "$out" |
            while IFS="$(printf '\037')" read -r r f; do pcg_obj rule "$r" file "$f"; echo; done | pcg_arr_lines)"
        nh="$(grep -c . "$out")"
        ne="$(grep -c . "$err")"
        msg="$nh YARA match(es) in $P using $(basename "$rule").$note"
        [ "$ne" -gt 0 ] && msg="$msg $ne file(s) could not be read (permission denied or protected by macOS)."
        status="done"
        # A silent failure must not look like "0 matches".
        if { [ "$rc" -ne 0 ] && [ "$nh" -eq 0 ]; } || { [ "$listed" -gt 0 ] && [ "$ne" -ge "$listed" ]; }; then
            status=error; msg="yara exited $rc: $(head -n 3 "$err" | tr '\n' ' ')"
        fi
        pcg_result yara "$status" "$msg" "$(pcg_obj '#matches' "$hits" '#read_errors' "$(lines_json "$err")" '#files_scanned' "$listed" '#files_found' "$total")"
        rm -f "$out" "$err"
        ;;

    clamav)
        need_path
        need_tool clamscan clamav; exe="$TOOL_BIN"
        fresh="$(find_tool freshclam)"
        [ -n "$fresh" ] || fail "freshclam (ClamAV's updater) was not found next to clamscan."
        cdir="$STATE/clamav"; db="$cdir/db"; conf="$cdir/freshclam.conf"
        mkdir -p "$db"
        if [ ! -f "$conf" ]; then printf 'DatabaseDirectory %s\nDatabaseMirror database.clamav.net\n' "$db" >"$conf"; fi
        have="$(find "$db" \( -name '*.cvd' -o -name '*.cld' \) -mtime -2 2>/dev/null | head -n 1)"
        if [ -z "$have" ]; then
            dry_run "download/refresh ClamAV virus signatures (~300 MB the first time) from database.clamav.net into $db, then scan $P"
            uo="$(mktemp "${TMPDIR:-/tmp}/pcg-clam.XXXXXX")"
            "$fresh" --config-file="$conf" --datadir="$db" >"$uo" 2>&1 || {
                m="$(tail -n 3 "$uo" | tr '\n' ' ')"; rm -f "$uo"; fail "freshclam failed: $m"; }
            rm -f "$uo"
        fi
        out="$(mktemp "${TMPDIR:-/tmp}/pcg-clam.XXXXXX")"; err="$(mktemp "${TMPDIR:-/tmp}/pcg-clam.XXXXXX")"
        "$exe" --database="$db" -r -i "$P" >"$out" 2>"$err"
        rc=$? # 0 clean, 1 found, 2 error
        hits="$(sed -n 's/^\(.*\): \(.*\) FOUND$/\1\t\2/p' "$out" | while IFS="$(printf '\t')" read -r f s; do pcg_obj file "$f" signature "$s"; echo; done | pcg_arr_lines)"
        nh="$(grep -c ' FOUND$' "$out")"
        summ="$(grep -E '^(Scanned files|Infected files|Total errors|Time):' "$out" | while IFS= read -r l; do pcg_json_str "$l"; echo; done | pcg_arr_lines)"
        status="done"; msg="$nh ClamAV detection(s) in $P."
        if [ "$rc" -eq 2 ] && [ "$nh" -eq 0 ]; then status=error; msg="clamscan reported errors: $(head -n 3 "$err" | tr '\n' ' ')"; fi
        pcg_result clamav "$status" "$msg" "$(pcg_obj '#detections' "$hits" '#summary' "$summ" '#errors' "$(lines_json "$err")")"
        rm -f "$out" "$err"
        ;;

    outdated)
        su="$(mktemp "${TMPDIR:-/tmp}/pcg-su.XXXXXX")"
        if pcg_has softwareupdate; then
            softwareupdate -l >"$su" 2>&1 &
            sp=$!
            (sleep 180; kill -9 "$sp" 2>/dev/null) >/dev/null 2>&1 &
            wd=$!
            wait "$sp" 2>/dev/null
            kill "$wd" 2>/dev/null
        fi
        sed -n 's/^[[:space:]]*\* Label: //p' "$su" >"$su.labels"
        n="$(grep -c . "$su.labels")"
        mac="$(while IFS= read -r l; do pcg_json_str "$l"; echo; done <"$su.labels" | pcg_arr_lines)"
        rm -f "$su.labels"
        details="$(grep -E 'Title:' "$su" | sed 's/^[[:space:]]*//' | while IFS= read -r l; do pcg_json_str "$l"; echo; done | pcg_arr_lines)"
        brewj="null"
        if pcg_has brew && ! pcg_is_root; then
            brewj="$(HOMEBREW_NO_AUTO_UPDATE=1 brew outdated --verbose 2>/dev/null | while IFS= read -r l; do pcg_json_str "$l"; echo; done | pcg_arr_lines)"
        fi
        msg="$n macOS/Apple update(s) pending."
        grep -q 'No new software available' "$su" && msg="macOS is up to date."
        [ "$brewj" != null ] && msg="$msg Homebrew packages with updates are listed in data.brew (update with: brew upgrade)."
        msg="$msg Install Apple updates in System Settings > General > Software Update."
        pcg_result outdated ok "$msg" "$(pcg_obj '#macos' "$mac" '#macos_details' "$details" '#brew' "$brewj")"
        rm -f "$su"
        ;;

    "") pcg_result unknown error "--tool install|yara|clamav|outdated is required."; exit 2 ;;
    *) pcg_result "$TOOL" error "Unknown tool '$TOOL'. Valid: install|yara|clamav|outdated"; exit 2 ;;
esac
