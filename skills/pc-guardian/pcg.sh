#!/usr/bin/env bash
# pc-guardian launcher: the same commands on macOS, Linux and Windows (Git Bash / MSYS / Cygwin).
#   bash pcg.sh help
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
    cat <<'EOF'
pc-guardian: free security check-up. Same commands on Windows, macOS and Linux.

  pcg scan [--checks a,b] [--path p] [--recent-days 30] [--out f.json] [--html f.html]
  pcg check <file-or-folder>...          check only these paths (is this download/app legit?)
  pcg fix <action> [--options] [--confirmed]
  pcg undo <id> [--confirmed]
  pcg list                               fixes made so far (ids for undo)
  pcg deep <tool> [--path p] [--package name] [--confirmed]
  pcg reputation <file>... [--sha256 h] [--confirmed]

Fixes, installs and lookups are dry runs until --confirmed.
Root-only checks: the user runs "sudo bash <this file> scan ..." in their own terminal.
EOF
}

case "$(uname -s)" in
    Darwin) OS=macos ;;
    Linux) OS=linux ;;
    MINGW* | MSYS* | CYGWIN*)
        ps1="$HERE/scripts/windows/pcg.ps1"
        command -v cygpath >/dev/null 2>&1 && ps1="$(cygpath -w "$ps1")"
        # A PowerShell 7 module path leaking into Windows PowerShell 5.1 hides built-in cmdlets.
        exec env -u PSModulePath powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$ps1" "$@"
        ;;
    *) echo "pc-guardian: unsupported system '$(uname -s)' (Windows, macOS and Linux are supported)." >&2; exit 2 ;;
esac

S="$HERE/scripts/$OS"
cmd="${1:-help}"
[ $# -gt 0 ] && shift

# Splits the arguments: the first bare word (not an --option or its value) -> WORD, the rest -> REST.
split_first() {
    local a
    WORD=""; REST=()
    while [ $# -gt 0 ]; do
        a="$1"; shift
        case "$a" in
            --confirmed | --user-unit) REST+=("$a") ;;
            --*) REST+=("$a"); [ $# -gt 0 ] && { REST+=("$1"); shift; } ;;
            *) if [ -z "$WORD" ]; then WORD="$a"; else REST+=("$a"); fi ;;
        esac
    done
}
# Every bare word -> "--path word"; options pass through unchanged.
paths_to_options() {
    local a
    REST=()
    while [ $# -gt 0 ]; do
        a="$1"; shift
        case "$a" in
            --confirmed) REST+=("$a") ;;
            --*) REST+=("$a"); [ $# -gt 0 ] && { REST+=("$1"); shift; } ;;
            *) REST+=(--path "$a") ;;
        esac
    done
}
run() { exec bash "$@" ${REST[@]+"${REST[@]}"}; }

case "$cmd" in
    scan)
        for a in "$@"; do
            [ "$a" = --elevate ] && { echo "pc-guardian: --elevate is Windows-only. On $OS the user runs: sudo bash \"$HERE/pcg.sh\" scan ..." >&2; exit 2; }
        done
        exec bash "$S/scan.sh" "$@" ;;
    check)
        paths_to_options "$@"
        case " ${REST[*]-} " in *" --path "*) ;; *) echo "pcg check needs a file or folder." >&2; exit 2 ;; esac
        run "$S/scan.sh" ;;
    fix)
        split_first "$@"
        [ -n "$WORD" ] || { echo 'pcg fix needs an action, e.g. pcg fix quarantine --path <file>' >&2; exit 2; }
        run "$S/remediate.sh" --action "$WORD" ;;
    undo)
        split_first "$@"
        [ -n "$WORD" ] || { echo 'pcg undo needs an id from "pcg list".' >&2; exit 2; }
        run "$S/remediate.sh" --action undo --id "$WORD" ;;
    list) exec bash "$S/remediate.sh" --action list "$@" ;;
    deep)
        split_first "$@"
        [ -n "$WORD" ] || { echo 'pcg deep needs a tool, e.g. pcg deep yara --path <folder> (see SKILL.md).' >&2; exit 2; }
        run "$S/deep-scan.sh" --tool "$WORD" ;;
    reputation)
        paths_to_options "$@"
        if [ -f "$S/reputation.sh" ]; then run "$S/reputation.sh"; else run "$HERE/scripts/common/reputation.sh"; fi ;;
    help | -h | --help) usage ;;
    *) echo "Unknown command '$cmd'." >&2; usage >&2; exit 2 ;;
esac
