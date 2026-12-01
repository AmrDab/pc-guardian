#!/usr/bin/env bash
# Tests the cross-OS launcher (skills/pc-guardian/pcg.sh) on macOS, Linux and Windows (Git Bash).
# Fix-state goes to a temp folder; the only fixture is a harmless text file with a fake double extension.
#   bash tests/launcher.sh

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PCG="$ROOT/skills/pc-guardian/pcg.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
# State dir: %LOCALAPPDATA% (Windows), ~/Library/Application Support (macOS), $XDG_STATE_HOME (Linux).
case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) OS=windows; LOCALAPPDATA="$(cygpath -w "$TMP/state")"; export LOCALAPPDATA; BAIT="invoice.pdf.exe" ;;
    Darwin) OS=macos; export HOME="$TMP/home"; BAIT="invoice.pdf.sh" ;;
    *) OS=linux; export XDG_STATE_HOME="$TMP/state"; BAIT="invoice.pdf.sh" ;;
esac
mkdir -p "$TMP/home" "$TMP/state" "$TMP/fx"
printf 'not a real program\n' >"$TMP/fx/$BAIT"
printf 'hello\n' >"$TMP/fx/note.txt"

fails=0
passes=0
check() { # check <name> <command...>
    local n="$1"
    shift
    if "$@"; then echo "PASS: $n"; passes=$((passes + 1)); else echo "FAIL: $n"; fails=$((fails + 1)); fi
}
not() { ! "$@"; }
has() { grep -Eq -- "$2" "$1"; }                     # has <file> <regex>
status_is() { grep -Eq "\"status\": *\"$2\"" "$1"; } # PowerShell pads "status":  "x"

echo "== launcher on $OS"

bash "$PCG" help >"$TMP/help.txt"
check "help exits 0" [ $? -eq 0 ]
check "help lists the commands" has "$TMP/help.txt" 'pcg check <file-or-folder>'

bash "$PCG" bogus >/dev/null 2>&1
check "unknown command exits 2" [ $? -eq 2 ]
bash "$PCG" deep >/dev/null 2>&1
check "deep without a tool exits 2 (no prompt)" [ $? -eq 2 ]
bash "$PCG" undo >/dev/null 2>&1
check "undo without an id exits 2 (no prompt)" [ $? -eq 2 ]
bash "$PCG" fix >/dev/null 2>&1
check "fix without an action exits 2" [ $? -eq 2 ]

bash "$PCG" check "$TMP/fx" --out "$TMP/check.json" >/dev/null 2>"$TMP/check.err"
check "check exits 0" [ $? -eq 0 ]
check "check flags the fake double extension" has "$TMP/check.json" "Double file extension: ('|\\\\u0027)$BAIT" # PowerShell writes ' as '

bash "$PCG" fix quarantine --path "$TMP/fx/note.txt" >"$TMP/fix.json"
check "fix is a dry run without --confirmed" status_is "$TMP/fix.json" dry-run
check "dry run left the file in place" [ -f "$TMP/fx/note.txt" ]

# A machine-derived value with quotes must stay one literal value, never become an extra --confirmed.
for bad in "$TMP/fx/note.txt\" --confirmed \"" "$TMP/fx/note.txt\" -Confirmed"; do
    bash "$PCG" fix quarantine --path "$bad" >"$TMP/inj.json" 2>/dev/null
    check "a quoted confirm flag inside a value is not obeyed: [$bad]" not status_is "$TMP/inj.json" "done"
done
check "the injection attempts left the file in place" [ -f "$TMP/fx/note.txt" ]

bash "$PCG" fix quarantine --path "$TMP/fx/note.txt" --confirmed >"$TMP/fixc.json"
check "fix --confirmed quarantines" status_is "$TMP/fixc.json" "done"
check "quarantined file is gone" [ ! -e "$TMP/fx/note.txt" ]
id="$(sed -n 's/.*"id": *"\([^"]*\)".*/\1/p' "$TMP/fixc.json" | head -n 1)"
check "fix result has an undo id" [ -n "$id" ]

bash "$PCG" list >"$TMP/list.json"
check "list shows the fix" has "$TMP/list.json" "$id"

bash "$PCG" undo "$id" --confirmed >"$TMP/undo.json"
check "undo restores the file" [ -f "$TMP/fx/note.txt" ]

bash "$PCG" reputation "$TMP/fx/note.txt" >"$TMP/rep.json"
if [ "$OS" = windows ] || command -v curl >/dev/null 2>&1; then
    check "reputation is a dry run without --confirmed" status_is "$TMP/rep.json" dry-run
else
    check "reputation without curl says it is missing, with an install hint" has "$TMP/rep.json" '"status":"missing".*curl is required.*Install it'
fi

if [ "$OS" != windows ]; then
    bash "$PCG" scan --elevate >/dev/null 2>&1
    check "--elevate is refused off Windows (sudo hint instead)" [ $? -eq 2 ]
fi

echo
echo "== $passes passed, $fails failed"
[ "$fails" -eq 0 ]
