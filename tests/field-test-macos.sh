#!/bin/bash
# Real-Mac field test for pc-guardian (macOS support is beta). Needs nothing beyond a stock Mac:
# no git, node or python (it reads JSON with macOS's built-in JavaScript, osascript).
# Read-only, except a harmless test file it quarantines and restores in a temp folder.
# Everything goes to ~/Desktop/pc-guardian-mac-test/; summary.txt is the file to send back.
#   /bin/bash tests/field-test-macos.sh             # as you (normal)
#   /bin/bash tests/field-test-macos.sh --with-sudo # also a root scan (asks for your password in this terminal)
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PCG="$ROOT/skills/pc-guardian/pcg.sh"
OUT="${PCG_FIELD_OUT:-$HOME/Desktop/pc-guardian-mac-test}"
WITH_SUDO=0
[ "${1:-}" = --with-sudo ] && WITH_SUDO=1
mkdir -p "$OUT"
S="$OUT/summary.txt"
: >"$S"
say() { printf '%s\n' "$*" | tee -a "$S"; }
section() { say ""; say "== $*"; }
# status/message of a one-object result
field() { sed -n "s/.*\"$2\": *\"\\([^\"]*\\)\".*/\\1/p" "$1" | head -n 1; }

# report_summary <report.json>: counts, skipped and every finding title, via JavaScript for Automation.
JS="$OUT/.summarize.js"
cat >"$JS" <<'EOF'
function run(argv) {
    ObjC.import('Foundation');
    var s = $.NSString.stringWithContentsOfFileEncodingError(argv[0], $.NSUTF8StringEncoding, null);
    if (!s || s.isNil()) return '  (no report: ' + argv[0] + ')';
    var r = JSON.parse(ObjC.unwrap(s)), o = [];
    o.push('  summary: ' + JSON.stringify(r.summary) + '  took: ' + r.meta.duration_sec + 's  admin: ' + r.meta.admin + '  checks: ' + r.meta.checks.join(','));
    o.push('  skipped (' + r.skipped.length + '):');
    r.skipped.forEach(function (x) { o.push('    - ' + x); });
    o.push('  findings (' + r.findings.length + '):');
    r.findings.forEach(function (f) { o.push('    ' + f.severity + ' [' + f.category + '] ' + f.title); });
    return o.join('\n');
}
EOF
report_summary() { osascript -l JavaScript "$JS" "$1" 2>&1 | tee -a "$S"; }

say "pc-guardian real-Mac field test, $(date '+%Y-%m-%d %H:%M')"
say "Contains app names and file paths from this Mac. Read it before sharing."

section "environment"
say "macOS $(sw_vers -productVersion) (build $(sw_vers -buildVersion)) on $(uname -m)"
say "/bin/bash $(/bin/bash -c 'echo $BASH_VERSION'); bash on PATH: $(command -v bash) $(bash -c 'echo $BASH_VERSION'); login shell: $SHELL"
say "terminal app: ${TERM_PROGRAM:-unknown} ${TERM_PROGRAM_VERSION:-}"
if [ -r "$HOME/Library/Application Support/com.apple.TCC/TCC.db" ]; then fda=yes; else fda=no; fi
say "terminal has Full Disk Access: $fda"
if id -Gn | tr ' ' '\n' | grep -qx admin; then say "account: admin"; else say "account: standard (not admin)"; fi
for t in brew node yara clamscan; do say "$t: $(command -v "$t" || echo 'not installed')"; done
say "pc-guardian folder: $ROOT"

section "launcher test (same commands as Windows/Linux)"
/bin/bash "$ROOT/tests/launcher.sh" >"$OUT/launcher.log" 2>&1
grep -E '^FAIL' "$OUT/launcher.log" | tee -a "$S"
say "$(tail -n 1 "$OUT/launcher.log")"

section "developer test suite (tests/unix/macos.sh)"
if command -v node >/dev/null 2>&1; then
    /bin/bash "$ROOT/tests/unix/macos.sh" >"$OUT/macos-tests.log" 2>&1
    grep -E '^(FAIL|WARN)' "$OUT/macos-tests.log" | tee -a "$S"
    say "$(tail -n 1 "$OUT/macos-tests.log")"
else
    say "skipped: needs node (only this developer suite does; the skill itself does not)"
fi

section "full scan as you"
echo ">>> If macOS shows a permission pop-up now (Downloads, Desktop, Documents, ...), note what it said and what you clicked."
start=$(date +%s)
bash "$PCG" scan --out "$OUT/report.json" --html "$OUT/report.html" >"$OUT/scan.log" 2>&1
rc=$?
say "exit code: $rc, wall time: $(($(date +%s) - start))s"
report_summary "$OUT/report.json"

section "skill commands"
T="$(mktemp -d)"
printf 'not a real program\n' >"$T/invoice.pdf.command"
bash "$PCG" check "$T" --out "$T/c.json" >/dev/null 2>&1
if grep -q 'invoice.pdf.command' "$T/c.json" 2>/dev/null; then say "check <folder>: flags a fake 'invoice.pdf.command'"; else say "check <folder>: DID NOT flag the fake 'invoice.pdf.command'"; fi
bash "$PCG" reputation "$T/invoice.pdf.command" >"$T/r.json" 2>&1
say "reputation (dry run): $(field "$T/r.json" status): $(field "$T/r.json" message)"
bash "$PCG" deep install --package yara >"$T/i.json" 2>&1
say "deep install yara (dry run): $(field "$T/i.json" status): $(field "$T/i.json" message)"
start=$(date +%s)
bash "$PCG" deep outdated >"$T/o.json" 2>&1
say "deep outdated: $(field "$T/o.json" status) in $(($(date +%s) - start))s: $(field "$T/o.json" message)"
rm -rf "$T"

if [ "$WITH_SUDO" = 1 ]; then
    section "full scan as root (sudo)"
    echo ">>> sudo will ask for your Mac password in this terminal."
    start=$(date +%s)
    sudo /bin/bash "$PCG" scan --out "$OUT/report-root.json" >"$OUT/scan-root.log" 2>&1
    say "exit code: $?, wall time: $(($(date +%s) - start))s"
    sudo chown "$(id -u)" "$OUT/report-root.json" 2>/dev/null
    report_summary "$OUT/report-root.json"
fi

section "done"
say "Folder: $OUT"
say "Send back: summary.txt (plus anything that looked wrong). Open report.html to see what a user sees."
rm -f "$JS"
