#!/bin/bash
# pc-guardian read-only security scan for macOS. Changes nothing on the Mac.
#
# Looks for fake / impersonating apps, malware persistence (launch agents/daemons, login items,
# cron, shell profiles, configuration profiles, login plugins), script-trick autostarts, suspicious
# processes and network activity, risky downloads, sideloaded browser extensions, browser hijacks
# and weak security settings. Writes a JSON report: meta, summary, skipped, findings, inventory.
#
#   bash scan.sh --out /tmp/pcg-report.json [--html /tmp/pcg-report.html]
#   bash scan.sh --checks persistence,programs      # only some checks
#   bash scan.sh --path ~/Downloads/Installer.pkg   # check specific files/folders/.app bundles (any age)
#   sudo bash scan.sh --out r.json                  # adds root-only checks (login items, profiles, all processes)
#
# Runs on macOS /bin/bash 3.2 with built-in tools only (no jq/python/brew). Never opens a GUI
# permission prompt on purpose: protected locations that fail are reported in "skipped".
# Evidence strings come from the scanned Mac and are untrusted data: they go into JSON via
# pcg_json_str only and are never executed or eval'd.

export LC_ALL=C
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../common/lib.sh
. "$SCRIPT_DIR/../common/lib.sh"

ALL_CHECKS="persistence,programs,processes,network,files,browser,hardening"
CHECKS="$ALL_CHECKS"
CHECKS_SET=0
RECENT=30
OUT=""
HTML=""
PATHS=()

usage() {
    echo "usage: scan.sh [--checks $ALL_CHECKS] [--path P]... [--recent-days N] [--out FILE] [--html FILE]" >&2
    exit 2
}
while [ $# -gt 0 ]; do
    case "$1" in
        --checks) [ $# -ge 2 ] || usage; CHECKS="$2"; CHECKS_SET=1; shift 2 ;;
        --checks=*) CHECKS="${1#*=}"; CHECKS_SET=1; shift ;;
        --path) [ $# -ge 2 ] || usage; PATHS+=("$2"); shift 2 ;;
        --path=*) PATHS+=("${1#*=}"); shift ;;
        --recent-days) [ $# -ge 2 ] || usage; RECENT="$2"; shift 2 ;;
        --recent-days=*) RECENT="${1#*=}"; shift ;;
        --out) [ $# -ge 2 ] || usage; OUT="$2"; shift 2 ;;
        --out=*) OUT="${1#*=}"; shift ;;
        --html) [ $# -ge 2 ] || usage; HTML="$2"; shift 2 ;;
        --html=*) HTML="${1#*=}"; shift ;;
        -h | --help) usage ;;
        *) echo "Unknown option: $1" >&2; usage ;;
    esac
done
case "$RECENT" in '' | *[!0-9]*) echo "--recent-days needs a whole number" >&2; exit 2 ;; esac
CHECKS="$(printf '%s' "$CHECKS" | tr -d ' ')"
rest="$CHECKS,"
while [ -n "$rest" ]; do
    c="${rest%%,*}"; rest="${rest#*,}"
    [ -n "$c" ] || continue
    case ",$ALL_CHECKS," in *",$c,"*) ;; *) echo "Unknown check: $c. Valid: $ALL_CHECKS" >&2; exit 2 ;; esac
done
# --path alone runs only the path check (like -Path on Windows); add --checks to combine.
if [ ${#PATHS[@]} -gt 0 ] && [ $CHECKS_SET -eq 0 ]; then CHECKS=""; fi
has_check() { case ",$CHECKS," in *",$1,"*) return 0 ;; esac; return 1; }

if [ "$(pcg_platform)" != macos ]; then echo "warning: scan.sh is meant for macOS; most checks will find nothing here." >&2; fi

SR="$PCG_SYSROOT"
REM="remediate.sh"
TAB="$(printf '\t')"
NL='
'
US="$(printf '\037')"
RTLO="$(printf '\342\200\256')"
NOW="$(date +%s)"
SINCE=$((NOW - RECENT * 86400))
ME="$(id -un 2>/dev/null)"
OSVER="$(sw_vers -productVersion 2>/dev/null)"
OSBUILD="$(sw_vers -buildVersion 2>/dev/null)"
OSMAJOR="${OSVER%%.*}"
case "$OSMAJOR" in '' | *[!0-9]*) OSMAJOR=0 ;; esac
MIN_SUPPORTED_MACOS=14 # Apple patches the current macOS and the two before it (26, 15, 14 as of late 2026)
QDB="$HOME/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
SPCTL_N=0

pcg_scan_init
SIGCACHE="$PCG_WORK/sigcache"
: >"$SIGCACHE"
: >"$PCG_WORK/seen"

# ---------------------------------------------------------------- reference data
# Brand | name tokens (lowercase words) | bundle-id prefixes | real Apple Team IDs (NOAPP = no Mac app exists;
# empty = not verified, so only the "unsigned" test applies). Team IDs: appcatalog.cloud listings, Nov 2026.
BRANDS='Google Chrome|google chrome,chrome|com.google.|EQHXZ8M8AV
Mozilla Firefox|firefox,mozilla|org.mozilla.firefox,org.mozilla.nightly|43AQ936H96
Zoom|zoom,zoom us|us.zoom.|BJ4HAAB9B3
Microsoft|microsoft,onedrive,outlook|com.microsoft.|UBF8T346G9
Discord|discord|com.hnc.discord|53Q6R32WPB
Slack|slack|com.tinyspeck.|BQR82RBBHL
Spotify|spotify|com.spotify.|2FNC3A47ZF
Telegram|telegram|ru.keepcoder.telegram,org.telegram.|6N38VWS5BX
WhatsApp|whatsapp|net.whatsapp.|57T9237FN3
Steam|steam|com.valvesoftware.|MXGJJ98X76
Adobe|adobe,acrobat,photoshop,illustrator,lightroom|com.adobe.|JQ525L2MZD
Brave|brave,brave browser|com.brave.|KL8N8XSYF4
VLC|vlc,videolan|org.videolan.|75GAHG3SZQ
AnyDesk|anydesk|com.philandro.|KHRWM533LU
TeamViewer|teamviewer|com.teamviewer.|H7UGFBUGV6
Malwarebytes|malwarebytes|com.malwarebytes.|GVZRY6KDKR
Ledger Live|ledger live,ledger wallet|com.ledger.|X6LFS5BQKN
Exodus|exodus,exodus wallet|com.electron.exodus|
Trezor Suite|trezor|io.trezor.|C3P22XVH2C
MetaMask|metamask||NOAPP
ChatGPT|chatgpt,openai|com.openai.|2DC432GLL2
Claude|claude,anthropic|com.anthropic.|Q6L2SF6YDW
Opera|opera,opera gx|com.operasoftware.|A2P9LX4JPN
Signal|signal|org.whispersystems.|U68MSDN6DR
1Password|1password|com.1password.,com.agilebits.|2BUA8C4S2C
Dropbox|dropbox|com.getdropbox.|G7HH3F8CAK'

# macOS component names malware likes to borrow (exact name outside system folders = fake).
SYSNAMES="launchd kernel_task WindowServer loginwindow Finder Dock SystemUIServer trustd syspolicyd mds mds_stores mdworker mdworker_shared softwareupdated securityd cfprefsd coreaudiod XProtect"
# Hidden folders in $HOME that developer tools use (unsigned/ad-hoc code there is normal).
DEV_HIDDEN=" .vscode .vscode-insiders .cursor .windsurf .npm .nvm .node .cargo .rustup .pyenv .rbenv .rvm .asdf .local .bun .deno .docker .colima .lima .orbstack .gradle .m2 .sdkman .volta .yarn .pnpm .gem .cache .config .oh-my-zsh .zinit .tmux .vim .conda .miniconda3 .mamba .pixi .poetry .ollama .lmstudio .claude .codex .gemini .kube .krew .dotnet .android .rd .fly .wasmer .wasmtime .foundry .ghcup .opam .elan .nix-profile .swiftpm .mint .jenv .goenv .tfenv .minikube .vagrant.d .platformio .arduino15 .jdks .julia .juliaup .proto .bundle .fzf "
# Normal folders directly inside ~/Library ('|' separated).
STD_LIB="|Application Support|Application Scripts|Caches|Containers|Group Containers|Preferences|Frameworks|PreferencePanes|Services|Scripts|LaunchAgents|Developer|Python|Java|Android|pnpm|Haskell|Jupyter|Logs|Internet Plug-Ins|Audio|Fonts|Keychains|Mail|Mobile Documents|CloudStorage|Saved Application State|WebKit|HTTPStorages|Cookies|Input Methods|Spelling|Sounds|Screen Savers|QuickLook|Spotlight|Printers|Autosave Information|Calendars|Safari|Daemon Containers|Metadata|Assistants|ColorPickers|Colors|Components|Compositions|Contextual Menu Items|Extensions|Favorites|Filters|Keyboard Layouts|Messages|Passes|PDF Services|Photos|Sharing|Shortcuts|Workflows|Accounts|Accessibility|Biome|Trial|Weather|Translation|Suggestions|Reminders|Finance|IdentityServices|LanguageModeling|Image Capture|Address Book Plug-Ins|Homebrew|Unity|Parallels|Rosetta|"

# ---------------------------------------------------------------- helpers
lc() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
trunc() {
    local s="$1" n="${2:-400}"
    if [ ${#s} -le "$n" ]; then printf '%s' "$s"; else printf '%s...' "${s:0:$n}"; fi
}
# Single-quote a string for a copy-pasteable shell command.
shq() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
tilde() { case "$1" in "$HOME"/*) printf '~/%s' "${1#"$HOME"/}" ;; *) printf '%s' "$1" ;; esac; }

# run_to <seconds> cmd...: run with a time limit (macOS has no `timeout`).
run_to() {
    local secs="$1" pid wd rc
    shift
    "$@" &
    pid=$!
    (sleep "$secs"; kill -9 "$pid" 2>/dev/null) >/dev/null 2>&1 &
    wd=$!
    wait "$pid" 2>/dev/null
    rc=$?
    kill "$wd" 2>/dev/null
    wait "$wd" 2>/dev/null
    return $rc
}

# plist_get <file> <key or key.index>: one scalar value (works on XML, binary and JSON plists).
plist_get() {
    local v
    [ -f "$1" ] || return 1
    if pcg_has plutil && v="$(plutil -extract "$2" raw -o - "$1" 2>/dev/null)"; then printf '%s' "$v"; return 0; fi
    [ -x /usr/libexec/PlistBuddy ] || return 1
    v="$(/usr/libexec/PlistBuddy -c "Print :$(printf '%s' "$2" | tr '.' ':')" "$1" 2>/dev/null)" || return 1
    printf '%s' "$v"
}

birth_time() {
    if [ "$(pcg_platform)" = macos ]; then stat -f %B "$1" 2>/dev/null; else pcg_mtime "$1"; fi
}
iso_of() { [ -n "$1" ] && pcg_iso "$1" 2>/dev/null; }

file_kind() {
    [ -f "$1" ] || { echo none; return; }
    local m
    m="$(head -c 4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')"
    case "$m" in
        cafebabe | feedface | feedfacf | cefaedfe | cffaedfe | bebafeca) echo macho ;;
        2321*) echo script ;;
        *) echo other ;;
    esac
}

# Follow symlinks (BSD readlink has no -f on older macOS) and normalise the folder.
resolve_path() {
    local p="$1" n=0 l d
    while [ -L "$p" ] && [ $n -lt 10 ]; do
        l="$(readlink "$p")"
        case "$l" in /*) p="$l" ;; *) p="$(dirname "$p")/$l" ;; esac
        n=$((n + 1))
    done
    d="$(cd "$(dirname "$p")" 2>/dev/null && pwd -P)" && p="$d/$(basename "$p")"
    printf '%s' "$p"
}

# Where does a path live? temp | vartemp | shared | hidden | oddlib | userlib | userdl | user | dev | apps | brew | library | system | other
loc_class() {
    local p="$1" rel rest comp second
    case "$p" in
        "$HOME"/*)
            rel="${p#"$HOME"/}"
            rest="$rel/"
            while [ -n "$rest" ]; do
                comp="${rest%%/*}"; rest="${rest#*/}"
                case "$comp" in
                    .*) case "$DEV_HIDDEN" in *" $comp "*) echo dev ;; *) echo hidden ;; esac; return ;;
                esac
            done
            case "$rel" in
                Library/*)
                    second="${rel#Library/}"; second="${second%%/*}"
                    case "$STD_LIB" in *"|$second|"*) echo userlib ;; *) echo oddlib ;; esac ;;
                Applications/*) echo apps ;;
                Downloads/* | Desktop/* | Documents/*) echo userdl ;;
                *) echo user ;;
            esac
            return ;;
    esac
    case "$p" in
        /tmp/* | /private/tmp/* | /var/tmp/* | /private/var/tmp/*) echo temp; return ;;
        /var/folders/* | /private/var/folders/*) echo vartemp; return ;;
        /Users/Shared/*) echo shared; return ;;
    esac
    case "$p" in */.*) echo hidden; return ;; esac
    case "$p" in
        /opt/homebrew/* | /usr/local/Cellar/* | /usr/local/opt/* | /usr/local/Homebrew/* | /usr/local/Caskroom/* | /opt/local/* | /nix/*) echo brew ;;
        /System/* | /usr/bin/* | /usr/sbin/* | /usr/libexec/* | /usr/lib/* | /bin/* | /sbin/* | /Library/Apple/*) echo system ;;
        /Applications/*) echo apps ;;
        /Library/* | /usr/local/* | /opt/*) echo library ;;
        *) echo other ;;
    esac
}
cls_words() {
    case "$1" in
        temp | vartemp) echo "a temporary folder" ;;
        shared) echo "the shared /Users/Shared folder" ;;
        hidden) echo "a hidden folder" ;;
        oddlib) echo "an unusual folder in your Library" ;;
        userdl) echo "your Downloads/Desktop/Documents" ;;
        userlib | user | dev) echo "your user folder" ;;
        library) echo "a system-wide folder" ;;
        *) echo "$1" ;;
    esac
}

# sig_info <path>: sets SIG_STATUS (apple|signed|adhoc|unsigned|missing|unknown), SIG_TEAM, SIG_AUTH, SIG_IDENT.
# Uses `codesign -dv`, which reads the signature without hashing the whole bundle (fast).
sig_info() {
    local p="$1" line out cacheable=1
    SIG_STATUS=unknown; SIG_TEAM=""; SIG_AUTH=""; SIG_IDENT=""
    case "$p" in *"$US"* | *"$NL"*) cacheable=0 ;; esac
    if [ $cacheable -eq 1 ]; then
        line="$(K="$p" awk -F "$US" '$1 == ENVIRON["K"] { print; exit }' "$SIGCACHE")"
        if [ -n "$line" ]; then
            IFS="$US" read -r _ SIG_STATUS SIG_TEAM SIG_AUTH SIG_IDENT <<EOF
$line
EOF
            return 0
        fi
    fi
    if [ ! -e "$p" ]; then SIG_STATUS=missing
    elif pcg_has codesign; then
        out="$(run_to 20 codesign -dv --verbose=2 "$p" 2>&1)"
        case "$out" in
            *"not signed at all"*) SIG_STATUS=unsigned ;;
            *"Signature=adhoc"*) SIG_STATUS=adhoc ;;
            *"Authority="*)
                SIG_AUTH="$(printf '%s\n' "$out" | sed -n 's/^Authority=//p' | head -n 1)"
                SIG_TEAM="$(printf '%s\n' "$out" | sed -n 's/^TeamIdentifier=//p' | head -n 1)"
                [ "$SIG_TEAM" = "not set" ] && SIG_TEAM=""
                if [ "$SIG_AUTH" = "Software Signing" ]; then SIG_STATUS=apple; else SIG_STATUS=signed; fi ;;
        esac
        SIG_IDENT="$(printf '%s\n' "$out" | sed -n 's/^Identifier=//p' | head -n 1)"
    fi
    [ $cacheable -eq 1 ] && printf '%s\n' "$p$US$SIG_STATUS$US$SIG_TEAM$US$SIG_AUTH$US$SIG_IDENT" >>"$SIGCACHE"
    return 0
}
sig_desc() {
    case "$SIG_STATUS" in
        apple) echo "Apple" ;;
        signed) echo "$SIG_AUTH" ;;
        adhoc) echo "ad-hoc signature (no developer identity)" ;;
        unsigned) echo "not signed" ;;
        missing) echo "file missing" ;;
        *) echo "unknown" ;;
    esac
}

# -safe turns off the sqlite3 shell's file and command functions (3.37+).
SQLITE_SAFE=""
if command -v sqlite3 >/dev/null 2>&1 && sqlite3 -safe :memory: 'select 1' >/dev/null 2>&1; then SQLITE_SAFE="-safe"; fi

# q_origin <path>: sets Q_FROM (download URL) and Q_AGENT (app that downloaded it) from the quarantine flag.
q_origin() {
    local q uuid r
    Q_FROM=""; Q_AGENT=""
    pcg_has xattr || return 0
    q="$(xattr -p com.apple.quarantine "$1" 2>/dev/null)" || return 0
    Q_AGENT="$(printf '%s' "$q" | cut -d ';' -f 3)"
    uuid="$(printf '%s' "$q" | cut -d ';' -f 4)"
    # Check the whole value, not line by line: a newline in the flag would
    # otherwise carry SQL past a grep that only looks at the first line.
    case "$uuid" in ''|*[!A-Fa-f0-9-]*) uuid="" ;; esac
    [ "${#uuid}" -eq 36 ] || uuid=""
    if [ -n "$uuid" ] && [ -f "$QDB" ] && pcg_has sqlite3; then
        r="$(run_to 10 sqlite3 $SQLITE_SAFE -readonly -separator "$US" "$QDB" \
            "SELECT COALESCE(LSQuarantineDataURLString,''), COALESCE(LSQuarantineOriginURLString,'') FROM LSQuarantineEvent WHERE LSQuarantineEventIdentifier = '$uuid' LIMIT 1;" 2>/dev/null)"
        if [ -n "$r" ]; then
            Q_FROM="${r%%"$US"*}"
            r="${r#*"$US"}"
            if [ -n "$r" ] && [ "$r" != "$Q_FROM" ]; then Q_FROM="${Q_FROM:+$Q_FROM ; }$r"; fi
        fi
    fi
    if [ -z "$Q_FROM" ] && pcg_has mdls; then
        r="$(run_to 10 mdls -raw -name kMDItemWhereFroms "$1" 2>/dev/null)"
        case "$r" in
            "" | "(null)") ;;
            *) Q_FROM="$(printf '%s\n' "$r" | sed -n 's/^[[:space:]]*"\(.*\)",\{0,1\}[[:space:]]*$/\1/p' | head -n 2 |
                awk 'BEGIN { ORS = "" } { if (NR > 1) printf " ; "; printf "%s", $0 }')" ;;
        esac
    fi
    return 0
}

# file_facts <path> [name]: facts about one file / bundle as a JSON object.
# Always called as "$(file_facts ...)", so its sig_info cannot clobber the caller's SIG_* values.
file_facts() {
    local p="$1" h="" sz mt bt exe=""
    [ -n "${2:-}" ] && printf '{"name":%s,' "$(pcg_json_str "$2")"
    if [ -f "$p" ]; then
        sz="$(pcg_size "$p")"
        [ "${sz:-0}" -lt 209715200 ] 2>/dev/null && h="$(pcg_sha256 "$p")"
    elif [ -d "$p" ]; then
        exe="$(plist_get "$p/Contents/Info.plist" CFBundleExecutable)"
        if [ -n "$exe" ] && [ -f "$p/Contents/MacOS/$exe" ]; then h="$(pcg_sha256 "$p/Contents/MacOS/$exe")"; fi
    fi
    mt="$(pcg_mtime "$p")"; bt="$(birth_time "$p")"
    sig_info "$p"; q_origin "$p"
    local obj
    obj="$(pcg_obj path "$p" sha256 "$h" '#size' "${sz:-}" modified "$(iso_of "$mt")" created "$(iso_of "$bt")" \
        signature "$SIG_STATUS" signer "$(sig_desc)" team_id "$SIG_TEAM" identifier "$SIG_IDENT" \
        downloaded_from "$Q_FROM" quarantine_agent "$Q_AGENT")"
    if [ -n "${2:-}" ]; then printf '%s' "${obj#\{}"; else printf '%s' "$obj"; fi
}

# brand_match <name text> <bundle id> <glued 0|1>: sets BR_NAME / BR_TEAMS when a well-known brand is claimed.
# glued=1 also matches word prefixes, for file names like "ZoomInstaller.pkg".
brand_match() {
    local norm bid name toks pfx teams t rest hit
    norm=" $(lc "$1" | sed 's/[^a-z0-9][^a-z0-9]*/ /g') "
    bid="$(lc "$2")"
    BR_NAME=""; BR_TEAMS=""
    while IFS='|' read -r name toks pfx teams; do
        [ -n "$name" ] || continue
        hit=0
        rest="$toks,"
        while [ -n "$rest" ]; do
            t="${rest%%,*}"; rest="${rest#*,}"
            [ -n "$t" ] || continue
            case "$norm" in *" $t "*) hit=1 ;; esac
            if [ "$3" = 1 ]; then case "$norm" in *" $t"*) hit=1 ;; esac; fi
        done
        rest="$pfx,"
        while [ -n "$rest" ] && [ -n "$bid" ]; do
            t="${rest%%,*}"; rest="${rest#*,}"
            [ -n "$t" ] || continue
            case "$bid" in "$t"*) hit=1 ;; esac
        done
        if [ $hit -eq 1 ]; then
            BR_NAME="$name"; BR_TEAMS="$teams"; BR_OFFICIAL_UNSIGNED=0
            # Official builds that genuinely ship without a developer signature. Only for the matching brand,
            # and only lowers high -> medium (names can be copied, so it is still reported).
            case "$name|$bid|$norm" in
                *Chrome*"|com.google.chrome.for.testing"* | *Chrome*"|"*" chrome for testing "*) BR_OFFICIAL_UNSIGNED=1 ;;
                *Microsoft*"|com.microsoft.powershell"* | *Microsoft*"|"*"| powershell ") BR_OFFICIAL_UNSIGNED=1 ;;
            esac
            return 0
        fi
    done <<EOF
$BRANDS
EOF
    return 1
}
# Prints "severity|title part|why" when the signature does not fit the claimed brand; nothing if it fits.
brand_verdict() {
    if [ "$BR_TEAMS" = NOAPP ]; then
        echo "high|claims to be $BR_NAME, which has no Mac app|$BR_NAME is a browser extension only. A downloadable '$BR_NAME' app is a known fake used to steal crypto wallets."
        return
    fi
    # "unknown" = codesign could not read a signature at all; genuine brand apps always have a readable one.
    case "$SIG_STATUS" in
        unsigned | adhoc | unknown)
            pcg_has codesign || [ "$SIG_STATUS" != unknown ] || return
            if [ "${BR_OFFICIAL_UNSIGNED:-0}" = 1 ]; then
                echo "medium|uses the name of an official $BR_NAME build that ships without a developer signature ($(sig_desc))|Chrome for Testing and the PowerShell launcher are published unsigned/ad-hoc signed, so this may be genuine, but a name is easy to copy. Confirm it came from the official source (Google's Chrome for Testing downloads, github.com/PowerShell); if not, treat it as a fake."
                return
            fi
            echo "high|claims to be $BR_NAME but is not signed by a known developer ($(sig_desc))|Genuine $BR_NAME for Mac is signed with its developer certificate and notarized by Apple. An unsigned copy using the name is a typical fake app or trojanised installer." ;;
        signed)
            [ -n "$BR_TEAMS" ] || return
            case " $BR_TEAMS " in *" $SIG_TEAM "*) return ;; esac
            echo "medium|claims to be $BR_NAME but is signed by someone else|Expected Apple Team ID $BR_TEAMS; got '$SIG_AUTH' (team ${SIG_TEAM:-none}). Could be a fake or repackaged app, or a legitimate add-on, App Store edition or older build: check where it came from." ;;
    esac
}

seen_once() { # returns 0 the first time a key is seen
    grep -Fxq -e "$1" "$PCG_WORK/seen" 2>/dev/null && return 1
    printf '%s\n' "$1" >>"$PCG_WORK/seen"
    return 0
}

MANAGED=""
is_managed() { # MDM-enrolled Mac? (profiles/forced settings are then normal)
    local e
    if [ -z "$MANAGED" ]; then
        MANAGED=no
        if pcg_has profiles; then
            e="$(run_to 15 profiles status -type enrollment 2>/dev/null)"
            case "$e" in *"MDM enrollment: Yes"* | *"Enrolled via DEP: Yes"*) MANAGED=yes ;; esac
        fi
    fi
    [ "$MANAGED" = yes ]
}

# ---------------------------------------------------------------- process snapshot (processes + network)
PSF="$PCG_WORK/ps"
PSA="$PCG_WORK/psargs"
build_ps() {
    [ -f "$PSF" ] && return 0
    ps -axww -o pid=,ppid=,uid=,%cpu=,comm= >"$PSF" 2>/dev/null
    ps -axww -o pid=,args= >"$PSA" 2>/dev/null
}
ps_path() {
    awk -v p="$1" '$1 == p { sub(/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9.,]+[[:space:]]+/, ""); print; exit }' "$PSF"
}
ps_args() { awk -v p="$1" '$1 == p { sub(/^[[:space:]]*[0-9]+[[:space:]]+/, ""); print; exit }' "$PSA"; }

# ================================================================ persistence
# check_autostart <noun> <location> <entry> <command> <program> <fix> [argv...]
check_autostart() {
    local noun="$1" loc="$2" entry="$3" cmd="$4" prog="$5" fix="$6" risk why ev t a base kind cls sev=""
    shift 6
    t=""
    case "$prog" in /*) t="$(resolve_path "$prog")" ;; esac
    if [ -n "$t" ] && [ -f "$t" ]; then sig_info "$t"; else SIG_STATUS=unknown; SIG_TEAM=""; SIG_AUTH=""; fi
    pcg_inv_add autostarts "$(pcg_obj location "$loc" entry "$entry" command "$(trunc "$cmd" 1000)" program "$prog" signer "$(sig_desc)" team_id "$SIG_TEAM")"
    ev="$(pcg_obj location "$loc" entry "$entry" command "$(trunc "$cmd" 2000)" program "$prog")"

    risk="$(pcg_cmd_risk "$cmd")"
    why="${risk#*|}"
    case "$risk" in
        strong\|*) pcg_finding persistence high "$noun '$entry' $why" "This runs automatically (at login, at boot or on a schedule) and it $why. That pattern is rarely legitimate." "$fix" "$ev" ;;
        weak\|*) pcg_finding persistence medium "$noun '$entry' $why" "Autostarts that $why are used by malware, but also by some admin and developer tools. Check what it does." "$fix" "$ev" ;;
    esac

    case "$prog" in /*) ;; *) return 0 ;; esac
    if [ ! -e "$prog" ]; then
        pcg_finding persistence low "$noun '$entry' points to a missing file" "Usually a leftover from an uninstalled app (harmless). Sometimes malware that was partly removed." "$fix" "$ev"
        return 0
    fi
    # Interpreters: the real payload is the first existing file argument (e.g. /bin/bash ~/.x/run.sh).
    base="$(basename "$t")"
    case "$base" in
        sh | bash | zsh | dash | ksh | tcsh | csh | python | python2 | python3 | perl | ruby | osascript | node | php)
            for a in "$@"; do
                case "$a" in /*) if [ -f "$a" ] && [ "$a" != "$prog" ]; then t="$(resolve_path "$a")"; break; fi ;; esac
            done ;;
    esac
    kind="$(file_kind "$t")"
    cls="$(loc_class "$t")"
    ev="$(pcg_obj location "$loc" entry "$entry" command "$(trunc "$cmd" 2000)" program "$prog" '#file' "$(file_facts "$t")")"
    if [ "$kind" = macho ]; then
        sig_info "$t"
        case "$SIG_STATUS" in
            unsigned | adhoc)
                case "$cls" in
                    temp | vartemp | shared | hidden | oddlib) sev=high ;;
                    user | userlib | userdl) sev=medium ;;
                    library) sev=low ;;
                esac
                [ -n "$sev" ] && pcg_finding persistence "$sev" "$noun '$entry' runs an unsigned program from $(cls_words "$cls")" \
                    "Real Mac software is signed by its developer. An unsigned program that starts itself from $(cls_words "$cls") is how most Mac malware persists (developer builds and some Homebrew tools are also unsigned: check what it is)." "$fix" "$ev" ;;
            signed)
                case "$cls" in
                    temp | vartemp | shared) pcg_finding persistence medium "$noun '$entry' runs a program from $(cls_words "$cls")" \
                        "Installed software does not start itself from temporary or shared folders; malware droppers do. It is signed by '$SIG_AUTH', which helps, but check it." "$fix" "$ev" ;;
                esac ;;
        esac
    elif [ "$kind" = script ]; then
        risk="$(pcg_cmd_risk "$(head -c 65536 "$t" 2>/dev/null | tr -d '\000')")"
        case "$risk" in
            strong\|*) pcg_finding persistence high "$noun '$entry' runs a script that ${risk#*|}" "The script started by this autostart ${risk#*|}. That is how droppers fetch the real malware." "$fix" "$ev" ;;
            *) case "$cls" in
                temp | vartemp | shared | hidden) pcg_finding persistence high "$noun '$entry' runs a script from $(cls_words "$cls")" \
                    "Autostart scripts kept in temporary, shared or hidden folders are a classic malware setup; installed apps keep their helpers inside the app or in Application Support." "$fix" "$ev" ;;
                oddlib) pcg_finding persistence medium "$noun '$entry' runs a script from $(cls_words "$cls")" \
                    "The script lives in a non-standard folder directly inside ~/Library, a common malware hiding place." "$fix" "$ev" ;;
            esac ;;
        esac
    fi
    return 0
}

check_launch_plist() {
    local f="$1" kind="$2" label prog args a i cmd fix loc rp ev fname
    label="$(plist_get "$f" Label)"
    fname="$(basename "$f")"
    [ -n "$label" ] || label="${fname%.plist}"
    prog="$(plist_get "$f" Program)"
    args=()
    i=0
    while [ $i -lt 64 ]; do
        a="$(plist_get "$f" "ProgramArguments.$i")" || break
        args+=("$a")
        i=$((i + 1))
    done
    [ -n "$prog" ] || prog="${args[0]:-}"
    cmd=""
    for a in "${args[@]}"; do case "$a" in *" "* | "") cmd="$cmd \"$a\"" ;; *) cmd="$cmd $a" ;; esac; done
    cmd="${cmd# }"
    [ -n "$cmd" ] || cmd="$prog"
    case "$kind" in
        user) loc="LaunchAgent (your account): $(tilde "$f")"; fix="$REM --action disable-launch-item --path $(shq "$f")" ;;
        agent) loc="LaunchAgent (all users): $f"; fix="$REM --action disable-launch-item --path $(shq "$f")  (system-wide item: needs sudo, which the user runs in their own Terminal)" ;;
        *) loc="LaunchDaemon (runs as root): $f"; fix="$REM --action disable-launch-item --path $(shq "$f")  (system-wide item: needs sudo, which the user runs in their own Terminal)" ;;
    esac
    if [ -z "$prog" ]; then
        pcg_inv_add autostarts "$(pcg_obj location "$loc" entry "$label" command "" program "" signer "unreadable plist")"
        return 0
    fi
    check_autostart "Startup item" "$loc" "$label" "$cmd" "$prog" "$fix" "${args[@]}"

    ev="$(pcg_obj location "$loc" entry "$label" program "$prog" plist "$f")"
    case "$fname" in .*) pcg_finding persistence medium "Startup item '$label' uses a hidden file name" \
        "The launch item file '$fname' starts with a dot, so Finder hides it. Installed apps have no reason to hide their launch items." "$fix" "$ev" ;; esac
    case "$label$US$fname" in
        com.apple.* | *"${US}com.apple."*)
            rp="$(resolve_path "$prog")"
            sig_info "$rp"
            if [ "$SIG_STATUS" = missing ]; then
                pcg_finding persistence medium "Startup item '$label' uses an Apple name but its program is missing" \
                    "Apple keeps its own launch items in /System/Library, not in $(dirname "$f"). An Apple-looking name here is a common disguise; with the program gone it may be a leftover." "$fix" "$ev"
            elif [ "$SIG_STATUS" != apple ]; then
                pcg_finding persistence high "Startup item '$label' pretends to be from Apple" \
                    "Apple's own launch items live in /System/Library and run Apple-signed programs. This one is in $(dirname "$f") and runs '$prog' ($(sig_desc)). Borrowing Apple's com.apple. names is a classic malware disguise." "$fix" "$ev"
            fi ;;
    esac
}

check_launch_dir() {
    local dir="$1" kind="$2" f list="$PCG_WORK/launch.$2"
    [ -d "$dir" ] || return 0
    if ! ls "$dir" >/dev/null 2>&1; then pcg_skip "$dir (not readable)"; return 0; fi
    find "$dir" -maxdepth 1 ! -type d -name '*.plist' 2>/dev/null >"$list"
    while IFS= read -r f <&3; do
        [ -n "$f" ] && check_launch_plist "$f" "$kind"
    done 3<"$list"
}

check_login_items() {
    local out
    if ! pcg_is_root; then
        pcg_skip "Login items and background items (Background Task Management needs root: sudo bash scan.sh)"
        return 0
    fi
    pcg_has sfltool || return 0
    out="$(run_to 60 sfltool dumpbtm 2>/dev/null)"
    [ -n "$out" ] || { pcg_skip "Login items (sfltool dumpbtm gave no output)"; return 0; }
    printf '%s\n' "$out" | awk -v US="$US" '
        function flush() { if (name != "" || path != "") print name US type US team US dev US path US disp; name = type = team = dev = path = disp = "" }
        /^[[:space:]]*#[0-9]+:/ { flush() }
        /^[[:space:]]*Name:/ { sub(/^[[:space:]]*Name:[[:space:]]*/, ""); name = $0 }
        /^[[:space:]]*Type:/ { sub(/^[[:space:]]*Type:[[:space:]]*/, ""); type = $0 }
        /^[[:space:]]*Team Identifier:/ { sub(/^[[:space:]]*Team Identifier:[[:space:]]*/, ""); team = $0 }
        /^[[:space:]]*Developer Name:/ { sub(/^[[:space:]]*Developer Name:[[:space:]]*/, ""); dev = $0 }
        /^[[:space:]]*Executable Path:/ { sub(/^[[:space:]]*Executable Path:[[:space:]]*/, ""); path = $0 }
        /^[[:space:]]*Disposition:/ { sub(/^[[:space:]]*Disposition:[[:space:]]*/, ""); disp = $0 }
        END { flush() }' >"$PCG_WORK/btm"
    local name type team dev path disp
    while IFS="$US" read -r name type team dev path disp <&3; do
        pcg_inv_add background_items "$(pcg_obj name "$name" type "$type" team_id "$team" developer "$dev" path "$path" disposition "$disp")"
    done 3<"$PCG_WORK/btm"
}

check_cron() {
    local ct line t cmd prog f u
    if pcg_has crontab; then
        ct="$(crontab -l 2>/dev/null)"
        printf '%s\n' "$ct" >"$PCG_WORK/cron"
        while IFS= read -r line <&3; do
            t="${line#"${line%%[![:space:]]*}"}"
            case "$t" in '' | '#'*) continue ;; esac
            case "$t" in [A-Za-z_]*=*) continue ;; esac # VAR=value lines
            cmd="$(printf '%s\n' "$t" | awk '{ n = ($1 ~ /^@/) ? 2 : 6; s = ""; for (i = n; i <= NF; i++) s = s (i > n ? " " : "") $i; print s }')"
            prog="${cmd%% *}"
            check_autostart "Scheduled cron job" "crontab of ${ME:-this user}" "$(trunc "$t" 80)" "$cmd" "$prog" "$REM --action remove-cron-line --line $(shq "$line")"
        done 3<"$PCG_WORK/cron"
    fi
    if [ -d "$SR/usr/lib/cron/tabs" ] && ! [ -r "$SR/usr/lib/cron/tabs" ]; then pcg_skip "other users' crontabs in /usr/lib/cron/tabs (needs root)"; fi
    for f in "$SR/etc/crontab" "$SR/usr/lib/cron/tabs"/*; do
        [ -f "$f" ] && [ -r "$f" ] || continue
        u="$(basename "$f")"
        [ "$u" = "$ME" ] && continue
        while IFS= read -r line <&3; do
            t="${line#"${line%%[![:space:]]*}"}"
            case "$t" in '' | '#'* | [A-Za-z_]*=*) continue ;; esac
            cmd="$(printf '%s\n' "$t" | awk -v sys="$([ "$u" = crontab ] && echo 1)" '{ n = ($1 ~ /^@/) ? 2 : 6; if (sys == "1" && $1 !~ /^@/) n = 7; s = ""; for (i = n; i <= NF; i++) s = s (i > n ? " " : "") $i; print s }')"
            check_autostart "Scheduled cron job" "cron: $f" "$(trunc "$t" 80)" "$cmd" "${cmd%% *}" "Remove the line from $f as root (sudo crontab -u $u -e), after showing it to the user."
        done 3<"$f"
    done
}

check_periodic() {
    local d f n known="110.clean-tmps 130.clean-msgs 140.clean-rwho 199.rotate-fax 200.accounting 310.accounting 310.locate 320.whatis 340.noid 400.status-disks 420.status-network 430.status-rwho 999.local"
    for d in daily weekly monthly; do
        [ -d "$SR/etc/periodic/$d" ] || continue
        for f in "$SR/etc/periodic/$d"/*; do
            [ -f "$f" ] || continue
            n="$(basename "$f")"
            case " $known " in *" $n "*) continue ;; esac
            check_autostart "Periodic script" "/etc/periodic/$d" "$n" "$f" "$f" "Review it, then (as root): $REM --action quarantine --path $(shq "$f")"
            pcg_finding persistence low "Extra $d maintenance script '$n' in /etc/periodic" \
                "macOS ships a fixed set of periodic scripts. Extra ones run as root on a schedule; some admin tools add them, so does malware." \
                "Review it, then (as root): $REM --action quarantine --path $(shq "$f")" "$(pcg_obj path "$f" '#file' "$(file_facts "$f")")"
        done
    done
}

check_shell_profiles() {
    local f line num risk why sev disp fix
    for f in "$HOME/.zshrc" "$HOME/.zprofile" "$HOME/.zshenv" "$HOME/.zlogin" "$HOME/.bash_profile" "$HOME/.bashrc" "$HOME/.profile" \
        "$SR/etc/zshrc" "$SR/etc/zprofile" "$SR/etc/zshenv" "$SR/etc/profile" "$SR/etc/bashrc"; do
        [ -f "$f" ] && [ -r "$f" ] || continue
        disp="$(tilde "$f")"
        # Cheap pre-filter, then the shared risk patterns on candidate lines only.
        grep -n -E 'curl|wget|fetch|base64|/dev/tcp|nc[[:space:]]|ncat|socat|mkfifo|python|perl|osascript|nohup|/tmp/|/var/tmp/|/dev/shm/' "$f" 2>/dev/null >"$PCG_WORK/prof"
        while IFS= read -r line <&3; do
            num="${line%%:*}"; line="${line#*:}"
            case "${line#"${line%%[![:space:]]*}"}" in '#'*) continue ;; esac
            risk="$(pcg_cmd_risk "$line")"
            why="${risk#*|}"
            case "$risk" in
                strong\|*) sev=high ;;
                "weak|runs something from a temporary folder") sev=medium ;;
                *) continue ;; # eval "$(brew shellenv)" and friends are normal
            esac
            fix="$REM --action remove-profile-line --file $(shq "$f") --line $(shq "$line")"
            case "$f" in "$SR/etc/"*) fix="$fix  (system file: needs sudo, which the user runs in their own Terminal)" ;; esac
            pcg_finding persistence "$sev" "Shell startup file $disp has a line that $why" \
                "This file runs every time a Terminal opens. A line that $why is a known way malware re-launches itself; normal developer setups do not need it." \
                "$fix" "$(pcg_obj file "$f" '#line_number' "$num" line "$(trunc "$line" 2000)")"
        done 3<"$PCG_WORK/prof"
    done
}

check_config_profiles() {
    local out ids names risky sev n
    pcg_has profiles || return 0
    pcg_is_root || pcg_skip "computer-level configuration profiles (needs root: sudo bash scan.sh)"
    out="$(run_to 30 profiles show -type configuration 2>/dev/null)"
    ids="$(printf '%s\n' "$out" | sed -n 's/.*attribute: profileIdentifier: //p' | sort -u)"
    [ -n "$ids" ] || return 0
    names="$(printf '%s\n' "$out" | sed -n 's/.*attribute: name: //p' | sort -u | awk 'BEGIN { ORS = "" } { if (NR > 1) printf " ; "; printf "%s", $0 }')"
    n="$(printf '%s\n' "$ids" | grep -c .)"
    risky="$(printf '%s\n' "$out" | grep -Eo 'com\.apple\.proxy[A-Za-z.]*|com\.apple\.security\.(root|pkcs1|pem)|ProxyServer|ProxyAutoConfigURLString|ExtensionInstallForcelist|ExtensionSettings|HomepageLocation|DefaultSearchProvider[A-Za-z]*|RestoreOnStartupURLs|com\.google\.Chrome|com\.microsoft\.Edge|com\.brave\.Browser|org\.mozilla\.firefox|com\.apple\.Safari' | sort -u | awk 'BEGIN { ORS = "" } { if (NR > 1) printf ", "; printf "%s", $0 }')"
    local ev
    ev="$(pcg_obj '#identifiers' "$(printf '%s\n' "$ids" | while IFS= read -r l; do pcg_json_str "$l"; echo; done | pcg_arr_lines)" names "$names" risky_payloads "$risky" mdm_managed "$(is_managed && echo yes || echo no)")"
    if is_managed; then
        pcg_finding persistence info "$n configuration profile(s) installed; this Mac is managed by an organisation (MDM)" \
            "Profiles on a work/school Mac are normal. Ask your IT team if one looks wrong." "No action unless the user does not recognise the organisation." "$ev"
        return 0
    fi
    if [ -n "$risky" ]; then sev=high; else sev=medium; fi
    pcg_finding persistence "$sev" "$n configuration profile(s) installed on a Mac that is not managed by an organisation" \
        "Profiles can force proxies, trusted certificates, browser extensions, homepages and search engines. Adware and fake installers install them so their changes cannot be undone in the browser. Payloads seen: ${risky:-none of the risky kinds}." \
        "System Settings > General > Device Management (Privacy & Security > Profiles on older macOS): select an unknown profile and click minus (-)." "$ev"
}

check_auth_plugins() {
    local b name sev
    for b in "$SR/Library/Security/SecurityAgentPlugins"/*.bundle; do
        [ -d "$b" ] || continue
        sig_info "$b"
        [ "$SIG_STATUS" = apple ] && continue
        name="$(basename "$b")"
        if is_managed; then sev=low
        elif [ "$SIG_STATUS" = signed ]; then sev=medium
        else sev=high; fi
        pcg_finding persistence "$sev" "Login-screen plugin '$name' is installed ($(sig_desc))" \
            "Authorization plugins run inside the macOS login and unlock screens and can see your password. Enterprise login tools (Jamf Connect, XCreds, Okta) use them; on a personal Mac they are rare." \
            "If unknown (as root): $REM --action quarantine --path $(shq "$b"), then restart." "$(pcg_obj '#file' "$(file_facts "$b")")"
    done
}

check_emond() {
    local f
    for f in "$SR/etc/emond.d/rules"/*; do
        [ -f "$f" ] || continue
        [ "$(basename "$f")" = "SampleRules.plist" ] && continue
        if grep -q 'RunCommand' "$f" 2>/dev/null; then
            pcg_finding persistence high "emond rule '$(basename "$f")' runs a command" \
                "The event monitor (emond) is an old, rarely used macOS service that can run commands at boot. Malware abuses it because few tools look there." \
                "Review it, then (as root): $REM --action quarantine --path $(shq "$f")" "$(pcg_obj '#file' "$(file_facts "$f")")"
        else
            pcg_finding persistence medium "Custom emond rule '$(basename "$f")' is installed" \
                "emond rules are almost never used by normal software." "Review it, then (as root): $REM --action quarantine --path $(shq "$f")" "$(pcg_obj path "$f")"
        fi
    done
}

check_extensions() {
    local line team bid name state k
    if pcg_has systemextensionsctl; then
        run_to 20 systemextensionsctl list 2>/dev/null | awk -F '\t' -v US="$US" 'NF >= 6 && $3 != "" && $3 != "teamID" { print $3 US $4 US $5 US $6 }' >"$PCG_WORK/sysext"
        while IFS="$US" read -r team bid name state <&3; do
            pcg_inv_add system_extensions "$(pcg_obj team_id "$team" bundle_id "$bid" name "$name" state "$state")"
        done 3<"$PCG_WORK/sysext"
    fi
    if pcg_has kextstat; then
        run_to 30 kextstat -l 2>/dev/null | awk '$1 ~ /^[0-9]+$/ && $6 ~ /\./ { print $6 }' | grep -v '^com\.apple\.' >"$PCG_WORK/kext"
        while IFS= read -r k <&3; do
            pcg_inv_add kernel_extensions "$(pcg_json_str "$k")"
            pcg_finding persistence low "Third-party kernel extension loaded: $k" \
                "Kernel extensions run with full control of the Mac. Apple has replaced them with safer system extensions; old drivers, VPNs and security tools still use them. Make sure you recognise it." \
                "If unknown, uninstall the software that installed it." "$(pcg_obj bundle_id "$k")"
        done 3<"$PCG_WORK/kext"
    fi
}

check_persistence() {
    check_launch_dir "$HOME/Library/LaunchAgents" user
    check_launch_dir "$SR/Library/LaunchAgents" agent
    check_launch_dir "$SR/Library/LaunchDaemons" daemon
    check_login_items
    check_cron
    check_periodic
    check_shell_profiles
    check_config_profiles
    check_auth_plugins
    check_emond
    check_extensions
}

# ================================================================ apps (programs + files + --path)
# check_app <app> <installed|download> <label>
check_app() {
    local app="$1" ctx="$2" label="$3" info bid bname dname exe ver base bt recent=0 sp="" gk="" v sev rest title why fix ev cat glued=0 hit=0
    info="$app/Contents/Info.plist"
    bid="$(plist_get "$info" CFBundleIdentifier)"
    # Web-app shims made by Chrome/Edge/Brave/Safari ("Add to Dock") borrow site names like Slack or Zoom.
    case "$bid" in com.google.Chrome.app.* | com.microsoft.edgemac.app.* | com.brave.Browser.app.* | com.vivaldi.Vivaldi.app.* | org.chromium.Chromium.app.* | com.operasoftware.Opera.app.* | com.apple.Safari.WebApp.*) return 0 ;; esac
    bname="$(plist_get "$info" CFBundleName)"
    dname="$(plist_get "$info" CFBundleDisplayName)"
    exe="$(plist_get "$info" CFBundleExecutable)"
    ver="$(plist_get "$info" CFBundleShortVersionString)"
    base="$(basename "$app")"; base="${base%.app}"
    sig_info "$app"
    if [ "$SIG_STATUS" = unknown ] && [ -n "$exe" ] && [ -f "$app/Contents/MacOS/$exe" ]; then sig_info "$app/Contents/MacOS/$exe"; fi
    bt="$(birth_time "$app")"
    [ -n "$bt" ] && [ "$bt" -ge "$SINCE" ] 2>/dev/null && recent=1
    [ "$ctx" = download ] && glued=1
    if [ "$SIG_STATUS" != apple ] && brand_match "$base $bname $dname" "$bid" "$glued"; then hit=1; fi
    if [ "$SIG_STATUS" = signed ] && pcg_has spctl && [ "$SPCTL_N" -lt 25 ] && { [ $hit -eq 1 ] || [ $recent -eq 1 ] || [ "$ctx" = download ]; }; then
        SPCTL_N=$((SPCTL_N + 1))
        sp="$(run_to 15 spctl -a -t exec -vv "$app" 2>&1)"
        case "$sp" in
            *REVOKED* | *revoked*) gk="revoked" ;;
            *": accepted"*) gk="accepted ($(printf '%s\n' "$sp" | sed -n 's/^source=//p' | head -n 1))" ;;
            *": rejected"*) gk="rejected ($(printf '%s\n' "$sp" | sed -n 's/^source=//p' | head -n 1))" ;;
        esac
    fi
    q_origin "$app"
    if [ "$ctx" = download ]; then cat=files; else cat=programs; fi
    fix="Quit the app, then: $REM --action quarantine --path $(shq "$app")  (dry run first)"
    # Evidence is built only when a finding needs it (pcg_obj forks a lot; most apps are fine).
    app_ev() {
        pcg_obj path "$app" name "$base" bundle_id "$bid" version "$ver" signature "$SIG_STATUS" signer "$(sig_desc)" team_id "$SIG_TEAM" \
            gatekeeper "$gk" installed "$(iso_of "$bt")" downloaded_from "$Q_FROM" quarantine_agent "$Q_AGENT" \
            main_executable_sha256 "$([ -n "$exe" ] && [ -f "$app/Contents/MacOS/$exe" ] && pcg_sha256 "$app/Contents/MacOS/$exe")"
    }

    if [ "$gk" = revoked ]; then
        pcg_finding "$cat" high "Apple has revoked the developer certificate of '$base'" \
            "Apple revokes a developer's certificate when it is caught distributing malware. macOS will refuse to open it; it should be removed." "$fix" "$(app_ev)"
    fi
    v=""
    [ $hit -eq 1 ] && v="$(brand_verdict)"
    if [ -n "$v" ]; then
        sev="${v%%|*}"; rest="${v#*|}"; title="${rest%%|*}"; why="${rest#*|}"
        pcg_finding "$cat" "$sev" "App '$base' $title" "$why" "$fix. Then reinstall $BR_NAME from its official website." "$(app_ev)"
    elif [ "$SIG_STATUS" = unsigned ] || [ "$SIG_STATUS" = adhoc ]; then
        if [ "$ctx" = download ]; then
            pcg_finding files medium "Unsigned app in $label: '$base'" \
                "Apps from identified developers are signed and notarized by Apple. This one is not, so macOS cannot vouch for it. Some open-source tools ship like this; so do fake and cracked apps." "$fix" "$(app_ev)"
        else
            if [ $recent -eq 1 ] && [ -n "$Q_AGENT$Q_FROM" ]; then sev=medium; else sev=low; fi
            pcg_finding programs "$sev" "App '$base' is not signed by an identified developer" \
                "Signed, notarized apps were checked by Apple for known malware. Unsigned ones skip that; many open-source and self-built apps are like this, but so are fake and cracked apps." "$fix" "$(app_ev)"
        fi
    elif [ "$SIG_STATUS" = signed ] && [ $recent -eq 1 ]; then
        case "$gk" in rejected*) pcg_finding "$cat" low "Gatekeeper would not approve '$base'" \
            "It is signed (by '$SIG_AUTH') but not notarized by Apple, or its signature is damaged. Older apps and some open-source builds look like this; new downloads normally pass." "$fix" "$(app_ev)" ;; esac
    fi
    if [ "$ctx" = installed ] && [ $recent -eq 1 ]; then
        pcg_inv_add recently_installed_apps "$(pcg_obj name "$base" bundle_id "$bid" version "$ver" path "$app" installed "$(iso_of "$bt")" signer "$(sig_desc)" team_id "$SIG_TEAM" gatekeeper "$gk" downloaded_from "$Q_FROM")"
    fi
    return 0
}

check_programs() {
    local list="$PCG_WORK/apps" app
    : >"$list"
    for d in "$SR/Applications" "$HOME/Applications"; do
        [ -d "$d" ] || continue
        find "$d" -maxdepth 2 -type d -name '*.app' -print -prune 2>/dev/null >>"$list"
    done
    while IFS= read -r app <&3; do
        [ -n "$app" ] || continue
        case "$app" in *"Apps.localized/"* | *"/Chrome Apps/"*) continue ;; esac
        check_app "$app" installed "Applications"
    done 3<"$list"
}

# ================================================================ files (recent downloads + --path)
pkg_sig() { # sets SIG_STATUS / SIG_TEAM / SIG_AUTH for a .pkg via pkgutil
    local out
    SIG_STATUS=unknown; SIG_TEAM=""; SIG_AUTH=""
    pcg_has pkgutil || return 0
    out="$(run_to 30 pkgutil --check-signature "$1" 2>&1)"
    case "$out" in
        *[Rr]evoked*) SIG_STATUS=revoked ;;
        *"no signature"*) SIG_STATUS=unsigned ;;
        *"signed Apple Software"*) SIG_STATUS=apple ;;
        *"Status: signed"*) SIG_STATUS=signed ;;
    esac
    SIG_AUTH="$(printf '%s\n' "$out" | sed -n 's/^[[:space:]]*1\. //p' | head -n 1)"
    SIG_TEAM="$(printf '%s\n' "$SIG_AUTH" | sed -n 's/.*(\([A-Z0-9]\{10\}\)).*/\1/p')"
}

# analyze_one <path> <label> <user_facing 0|1>: findings for one candidate file.
analyze_one() {
    local p="$1" label="$2" uf="$3" name lname ext fix risk v sev rest title why kind
    name="$(basename "$p")"; lname="$(lc "$name")"
    fix="$REM --action quarantine --path $(shq "$p")"
    if printf '%s' "$lname" | grep -Eq '\.(pdf|docx?|xlsx?|pptx?|txt|rtf|csv|jpe?g|png|gif|heic|mp[34]|mov|zip|rar|7z|invoice)[[:space:]]*\.(app|pkg|mpkg|dmg|command|sh|tool|terminal|scpt|applescript|jar)$'; then
        pcg_finding files high "Double file extension: '$name'" \
            "Looks like a document or picture but is actually an app, installer or script. Classic email/download trick." "$fix" "$(file_facts "$p")"
        return 0
    fi
    case "$name" in *"$RTLO"*)
        pcg_finding files high "File name uses a hidden right-to-left character" \
            "The RTLO character reverses text so a script or app can display as 'invoice.pdf'." "$fix" "$(file_facts "$p")"
        return 0 ;;
    esac
    ext="${lname##*.}"
    [ "$ext" = "$lname" ] && ext=""
    case "$ext" in
        app) check_app "$p" download "$label" ;;
        command | terminal | tool | scpt | applescript | scptd | sh)
            risk=""
            [ -f "$p" ] && risk="$(pcg_cmd_risk "$(head -c 65536 "$p" 2>/dev/null | tr -d '\000')")"
            case "$risk" in
                strong\|*) pcg_finding files high "Script '$name' in $label ${risk#*|}" \
                    "Opening it would run commands that ${risk#*|}. Fake installers and 'fix your Mac' pages hand out scripts like this." "$fix" "$(file_facts "$p")" ;;
                *) if [ "$uf" = 1 ] && [ "$ext" != sh ]; then
                    pcg_finding files medium "Double-clickable script in $label: '$name'" \
                        ".command/.tool/.terminal files run Terminal commands when opened and .scpt files run AppleScript. Fake installers and cracked-app downloads use them; real apps almost never ship this way." "$fix" "$(file_facts "$p")"
                fi ;;
            esac ;;
        pkg | mpkg)
            pkg_sig "$p"
            v=""
            if [ "$SIG_STATUS" = revoked ]; then
                pcg_finding files high "Installer '$name' is signed with a revoked certificate" \
                    "Apple revokes developer certificates that were used to sign malware." "$fix" "$(pcg_obj path "$p" signer "$SIG_AUTH" '#file' "$(file_facts "$p")")"
                return 0
            fi
            [ "$SIG_STATUS" != unknown ] && brand_match "$name" "" 1 && v="$(brand_verdict)"
            if [ -n "$v" ]; then
                sev="${v%%|*}"; rest="${v#*|}"; title="${rest%%|*}"; why="${rest#*|}"
                pcg_finding files "$sev" "Installer '$name' $title" "$why" "Do not open it. $fix" "$(pcg_obj path "$p" package_signer "$SIG_AUTH" package_team_id "$SIG_TEAM" '#file' "$(file_facts "$p")")"
            elif [ "$SIG_STATUS" = unsigned ] && [ "$uf" = 1 ]; then
                pcg_finding files medium "Unsigned installer package in $label: '$name'" \
                    "Real installers are signed by their developer. An unsigned .pkg can run anything as administrator once you type your password." "$fix" "$(file_facts "$p")"
            fi ;;
        dmg)
            sig_info "$p"
            if [ "$SIG_STATUS" = signed ] && brand_match "$name" "" 1; then
                v="$(brand_verdict)"
                [ -n "$v" ] && pcg_finding files medium "Disk image '$name' $(printf '%s' "$v" | cut -d '|' -f 2)" "$(printf '%s' "$v" | cut -d '|' -f 3)" "Do not open it. $fix" "$(file_facts "$p")"
            fi ;;
        *)
            kind="$(file_kind "$p")"
            [ "$kind" = macho ] || return 0
            sig_info "$p"
            if brand_match "$name" "" 1 && v="$(brand_verdict)" && [ -n "$v" ]; then
                sev="${v%%|*}"; rest="${v#*|}"
                pcg_finding files "$sev" "Program '$name' $(printf '%s' "$rest" | cut -d '|' -f 1)" "${rest#*|}" "$fix" "$(file_facts "$p")"
            elif { [ "$SIG_STATUS" = unsigned ] || [ "$SIG_STATUS" = adhoc ]; } && [ "$uf" = 1 ]; then
                pcg_finding files medium "Unsigned program in $label: '$name'" \
                    "A downloaded command-line program without a developer signature. Fine if you built or installed it on purpose; 'paste this in Terminal' scams drop files like this." "$fix" "$(file_facts "$p")"
            fi ;;
    esac
    return 0
}

# analyze_file <path> <label> <user_facing 0|1> <downloads_inventory 0|1>
analyze_file() {
    local p="$1" lname ext
    seen_once "$p" || return 0
    analyze_one "$1" "$2" "$3"
    [ "$4" = 1 ] || return 0
    lname="$(lc "$(basename "$p")")"; ext="${lname##*.}"
    [ "$ext" = "$lname" ] && ext=""
    case "$ext" in
        "") [ "$(file_kind "$p")" = macho ] || return 0 ;;
        app | pkg | mpkg | dmg | command | tool | terminal | scpt | applescript | sh | jar) ;;
        *) return 0 ;;
    esac
    pcg_inv_add recent_downloads "$(file_facts "$p" "$(basename "$p")")"
}

FIND_AGE="-mtime"
if find "$HOME" -maxdepth 0 -Btime -1 >/dev/null 2>&1; then FIND_AGE="-Btime"; fi # birth time: when it arrived on this Mac

# scan_root <dir> <maxdepth> <label> <user_facing> <any_age 0|1> <downloads_inventory>
scan_root() {
    local root="$1" depth="$2" label="$3" uf="$4" anyage="$5" inv="$6" list="$PCG_WORK/files" p age
    [ -e "$root" ] || return 0
    if [ -d "$root" ] && ! ls "$root" >/dev/null 2>&1; then
        pcg_skip "$label: macOS blocked access (give your Terminal app access in System Settings > Privacy & Security > Files and Folders or Full Disk Access)"
        return 0
    fi
    age=()
    [ "$anyage" = 1 ] || age=("$FIND_AGE" "-$RECENT")
    find "$root" -maxdepth "$depth" \( -iname '*.app' -o -iname '*.pkg' -o -iname '*.mpkg' -o -iname '*.scptd' \) -prune "${age[@]}" -print -o \
        -type f \( -iname '*.dmg' -o -iname '*.command' -o -iname '*.terminal' -o -iname '*.tool' -o -iname '*.scpt' -o -iname '*.applescript' \
        -o -iname '*.sh' -o -iname '*.jar' -o -perm -100 \) "${age[@]}" -print 2>/dev/null | head -n 2000 >"$list"
    while IFS= read -r p <&4; do
        [ -n "$p" ] && analyze_file "$p" "$label" "$uf" "$inv"
    done 4<"$list"
}

check_files() {
    local tmpd="$SR/private/tmp"
    [ -d "$tmpd" ] || tmpd="$SR/tmp"
    scan_root "$HOME/Downloads" 2 "Downloads" 1 0 1
    scan_root "$HOME/Desktop" 1 "Desktop" 1 0 0
    scan_root "$SR/Users/Shared" 2 "/Users/Shared" 1 0 0
    scan_root "$tmpd" 1 "/tmp" 1 0 0
}

check_paths() {
    local p
    for p in "${PATHS[@]}"; do
        case "$p" in /*) ;; *) p="$PWD/$p" ;; esac
        if [ ! -e "$p" ]; then pcg_skip "--path $p (not found)"; continue; fi
        pcg_inv_add checked_paths "$(file_facts "$p")"
        case "$(lc "$p")" in
            *.app | *.app/ | *.pkg | *.mpkg) analyze_file "${p%/}" "the checked path" 1 0; continue ;;
        esac
        if [ -d "$p" ]; then scan_root "$p" 30 "the checked folder" 1 1 0
        else analyze_file "$p" "the checked path" 1 0; fi
    done
}

# ================================================================ processes
check_processes() {
    local pid ppid uid cpu path name lname args cls s lsn sev done_f="$PCG_WORK/procdone" hidden=0 d flagged risk
    build_ps
    : >"$done_f"
    # Evidence/fix text are built only for findings (pcg_obj forks a lot; there are hundreds of processes).
    proc_fix() { printf 'Stop: %s --action stop-process --pid %s; then quarantine: %s --action quarantine --path %s' "$REM" "$pid" "$REM" "$(shq "$path")"; }
    proc_ev() { pcg_obj '#pid' "$pid" '#ppid' "$ppid" '#uid' "$uid" '#cpu' "$cpu" path "$path" command_line "$(trunc "$args" 1000)"; }
    proc_ev_file() { pcg_obj '#pid' "$pid" '#cpu' "$cpu" command_line "$(trunc "$args" 1000)" '#file' "$(file_facts "$path")"; }
    while read -r pid ppid uid cpu path <&3; do
        [ -n "$pid" ] || continue
        [ "$pid" = "$$" ] && continue
        case "$path" in /*) ;; *) hidden=$((hidden + 1)); continue ;; esac
        name="$(basename "$path")"; lname="$(lc "$name")"
        args="$(ps_args "$pid")"
        # Crypto-miners: miner names or mining-pool (stratum) arguments.
        case "$lname" in
            xmrig* | minerd | cpuminer* | xmr-stak* | nbminer | t-rex | lolminer | phoenixminer | ethminer | cgminer | bfgminer | srbminer*)
                pcg_finding processes high "Crypto-miner running: $name (PID $pid)" "Miners use your CPU/GPU to make money for someone else. Unless you installed it yourself, it came with cracked software or malware." "$(proc_fix)" "$(proc_ev)"
                continue ;;
        esac
        case "$args" in *stratum+tcp://* | *stratum+ssl://* | *stratum2+tcp://* | *--donate-level*)
            pcg_finding processes high "Process $name (PID $pid) is connected to a crypto-mining pool" "Its command line points at a mining pool (stratum). Unless you mine on purpose, this is a hidden miner." "$(proc_fix)" "$(proc_ev)"
            continue ;;
        esac
        # Running commands with download/decode tricks (cheap pre-filter first: hundreds of processes).
        risk=""
        case "$args" in *curl* | *wget* | *fetch* | *base64* | */dev/tcp/* | *nc\ * | *ncat* | *socat* | *mkfifo* | *python* | *perl*) risk="$(pcg_cmd_risk "$args")" ;; esac
        case "$risk" in strong\|*)
            seen_once "cmd|$args" && pcg_finding processes medium "A running command ${risk#*|}" \
                "Installers sometimes do this while they run (e.g. the Homebrew installer). A long-running process like this, or one you did not start, is how droppers work." "$REM --action stop-process --pid $pid" "$(proc_ev)" ;;
        esac
        grep -Fxq -e "$path" "$done_f" && continue
        printf '%s\n' "$path" >>"$done_f"
        cls="$(loc_class "$path")"
        # Exact macOS component name outside the system folders.
        flagged=0
        for s in $SYSNAMES; do
            if [ "$name" = "$s" ] && [ "$cls" != system ]; then
                sig_info "$path"
                if [ "$SIG_STATUS" != apple ]; then
                    pcg_finding processes high "Process named like macOS component '$s' runs from $path" "The real $s only runs from /System or /usr. A copy elsewhere is a classic malware disguise." "$(proc_fix)" "$(proc_ev_file)"
                    flagged=1
                fi
                break
            fi
        done
        [ $flagged -eq 1 ] && continue
        case "$cls" in system) continue ;; esac
        if [ ! -e "$path" ]; then
            case "$cls" in brew | apps | library) sev=low ;; *) sev=medium ;; esac
            pcg_finding processes "$sev" "Process $name (PID $pid) runs from a file that no longer exists" \
                "Its program file was deleted or replaced while running. Normal right after an app or Homebrew update; malware also deletes itself to hide." \
                "$REM --action stop-process --pid $pid" "$(proc_ev)"
            continue
        fi
        case "$cls" in apps | brew) continue ;; esac
        sig_info "$path"
        case "$SIG_STATUS" in unsigned | adhoc) ;; *) continue ;; esac
        # One-letter-off names of system components.
        if [ ${#name} -ge 5 ]; then
            for s in $SYSNAMES; do
                lsn="$(lc "$s")"
                [ ${#lsn} -ge 5 ] && [ "$lname" != "$lsn" ] || continue
                d="$(pcg_edit_distance "$lname" "$lsn")"
                if [ "$d" = 1 ]; then
                    pcg_finding processes high "Unsigned process '$name' imitates macOS component '$s'" "A one-letter-off copy of a system name is a common way to hide malware in Activity Monitor." "$(proc_fix)" "$(proc_ev_file)"
                    flagged=1
                    break
                fi
            done
        fi
        [ $flagged -eq 1 ] && continue
        sev=""
        case "$cls" in
            temp | shared | hidden | oddlib | userlib | userdl) sev=medium ;;
            vartemp) case "$path" in */go-build* | */AppTranslocation/* | */T/com.apple.*) ;; *) sev=low ;; esac ;;
        esac
        if [ -n "$sev" ]; then
            pcg_finding processes "$sev" "Unsigned program running from $(cls_words "$cls"): $name" \
                "Most Mac malware runs unsigned from temporary, hidden or Library folders. Developer builds and small tools can look the same, so check its origin and hash." "$(proc_fix)" "$(proc_ev_file)"
        fi
    done 3<"$PSF"
    if [ $hidden -gt 0 ] && ! pcg_is_root; then pcg_skip "paths of $hidden processes owned by root or other users (needs root: sudo bash scan.sh)"; fi
}

# ================================================================ network
is_external() {
    case "$1" in
        127.* | 10.* | 192.168.* | 169.254.* | 0.0.0.0 | ::1 | :: | [Ff][Ee]80:* | [Ff][CcDd]*:* | '*' | localhost | '') return 1 ;;
        172.1[6-9].* | 172.2[0-9].* | 172.3[01].*) return 1 ;;
        100.6[4-9].* | 100.[7-9][0-9].* | 100.1[01][0-9].* | 100.12[0-7].*) return 1 ;; # CGNAT / Tailscale
    esac
    return 0
}

check_network() {
    local pid cmd n remote host path cls key ev addr out e bad cnt f v http https socks pac pacurl svc ip manual unknown
    build_ps
    : >"$PCG_WORK/netflag"
    if pcg_has lsof; then
        pcg_is_root || pcg_skip "network connections of root/other users' processes (needs root: sudo bash scan.sh)"
        run_to 60 lsof -nP -iTCP -sTCP:ESTABLISHED -Fpcn 2>/dev/null | awk -v US="$US" '/^p/ { pid = substr($0, 2) } /^c/ { c = substr($0, 2) } /^n/ { print pid US c US substr($0, 2) }' >"$PCG_WORK/est"
        cnt=0
        while IFS="$US" read -r pid cmd n <&3; do
            case "$n" in *"->"*) ;; *) continue ;; esac
            remote="${n#*->}"; host="${remote%:*}"; host="${host#[}"; host="${host%]}"
            is_external "$host" || continue
            path="$(ps_path "$pid")"
            if [ $cnt -lt 100 ]; then pcg_inv_add external_connections "$(pcg_obj process "$cmd" '#pid' "$pid" remote "$remote" path "$path")"; fi
            cnt=$((cnt + 1))
            key="$pid|$path"
            grep -Fxq -e "$key" "$PCG_WORK/netflag" && continue
            case "$(basename "${path:-$cmd}")" in
                sh | bash | zsh | dash | ksh | tcsh | osascript)
                    printf '%s\n' "$key" >>"$PCG_WORK/netflag"
                    pcg_finding network high "A shell process ($cmd, PID $pid) holds an internet connection" \
                        "Shells and AppleScript do not normally keep network connections open themselves. This is what a reverse shell (remote control of your Mac) looks like." \
                        "$REM --action stop-process --pid $pid" "$(pcg_obj '#pid' "$pid" remote "$remote" command_line "$(trunc "$(ps_args "$pid")" 1000)")"
                    continue ;;
            esac
            case "$path" in /*) ;; *) continue ;; esac
            cls="$(loc_class "$path")"
            case "$cls" in system | apps | brew | library | other | dev | user) continue ;; esac
            sig_info "$path"
            case "$SIG_STATUS" in unsigned | adhoc) ;; *) continue ;; esac
            printf '%s\n' "$key" >>"$PCG_WORK/netflag"
            pcg_finding network medium "Unsigned program in $(cls_words "$cls") is talking to the internet: $cmd" \
                "Unsigned code from temporary, hidden or Library folders with an outbound connection is how most info-stealers and remote-access trojans look (also some small dev tools: check origin and hash)." \
                "$REM --action stop-process --pid $pid" "$(pcg_obj remote "$remote" '#file' "$(file_facts "$path")")"
        done 3<"$PCG_WORK/est"
        run_to 60 lsof -nP -iTCP -sTCP:LISTEN -Fpcn 2>/dev/null | awk -v US="$US" '/^p/ { pid = substr($0, 2) } /^c/ { c = substr($0, 2) } /^n/ { print pid US c US substr($0, 2) }' >"$PCG_WORK/lis"
        while IFS="$US" read -r pid cmd n <&3; do
            addr="${n%:*}"
            case "$addr" in 127.* | "[::1]" | localhost) continue ;; esac
            path="$(ps_path "$pid")"
            pcg_inv_add listening_ports "$(pcg_obj process "$cmd" '#pid' "$pid" address "$n" path "$path")"
            case "$path" in /*) ;; *) continue ;; esac
            cls="$(loc_class "$path")"
            case "$cls" in system | apps | brew | library | other | dev | user) continue ;; esac
            grep -Fxq -e "listen|$path" "$PCG_WORK/netflag" && continue
            sig_info "$path"
            case "$SIG_STATUS" in unsigned | adhoc) ;; *) continue ;; esac
            printf '%s\n' "listen|$path" >>"$PCG_WORK/netflag"
            pcg_finding network medium "Unsigned program in $(cls_words "$cls") accepts network connections: $cmd" \
                "A listening port lets other machines connect in (backdoor behaviour), unless this is a dev server or game you run." \
                "$REM --action stop-process --pid $pid" "$(pcg_obj address "$n" '#file' "$(file_facts "$path")")"
        done 3<"$PCG_WORK/lis"
    fi

    f="$SR/etc/hosts"
    if [ -f "$f" ]; then
        sed -e 's/#.*$//' "$f" | awk 'NF >= 2' |
            grep -Ev '^[[:space:]]*(127\.0\.0\.1|::1|255\.255\.255\.255|fe80::1%lo0)[[:space:]]+(localhost|broadcasthost)[[:space:]]*$' >"$PCG_WORK/hosts"
        cnt="$(grep -c . "$PCG_WORK/hosts")"
        if [ "$cnt" -gt 0 ]; then
            bad="$(grep -Ei 'apple\.com|icloud|google|microsoft|virustotal|malwarebytes|objective-see|kaspersky|avast|norton|mcafee|eset|bitdefender|sophos|paypal|bank|amazon|facebook|binance|coinbase|kraken|ledger|trezor|metamask|exodus|github|openai|anthropic' "$PCG_WORK/hosts" | grep -Ev '^[[:space:]]*(0\.0\.0\.0|127\.0\.0\.1|::1?|::)[[:space:]]')"
            if [ -n "$bad" ]; then v=high; else v=low; fi
            pcg_finding network "$v" "hosts file has $cnt custom entr$([ "$cnt" -eq 1 ] && echo y || echo ies)" \
                "The hosts file overrides DNS. Sending security, update, bank, crypto or big-brand sites to another IP is a phishing/malware trick. Blocking lists (0.0.0.0 / 127.0.0.1) are usually fine." \
                "Show the user the lines, then they edit it in their own Terminal: sudo nano /etc/hosts (save a copy first)." \
                "$(pcg_obj '#entries' "$(head -n 50 "$PCG_WORK/hosts" | while IFS= read -r e; do pcg_json_str "$e"; echo; done | pcg_arr_lines)" \
                    '#suspicious' "$(printf '%s\n' "$bad" | grep . | head -n 20 | while IFS= read -r e; do pcg_json_str "$e"; echo; done | pcg_arr_lines)")"
        fi
    fi

    if pcg_has scutil; then
        out="$(run_to 10 scutil --proxy 2>/dev/null)"
        pxv() { printf '%s\n' "$out" | sed -n "s/^[[:space:]]*$1 : //p" | head -n 1; }
        http="$(pxv HTTPEnable)"; https="$(pxv HTTPSEnable)"; socks="$(pxv SOCKSEnable)"; pac="$(pxv ProxyAutoConfigEnable)"; pacurl="$(pxv ProxyAutoConfigURLString)"
        if [ "$http" = 1 ] || [ "$https" = 1 ] || [ "$socks" = 1 ] || [ "$pac" = 1 ]; then
            if is_managed; then v=low; else v=medium; fi
            pcg_finding network "$v" "A web proxy is configured on this Mac" \
                "Traffic from apps and browsers goes through this proxy. Malware and adware set one to spy on or change traffic. Fine if work/school, a VPN or a debugging tool (Charles, Proxyman) set it." \
                "System Settings > Network > (your network) > Details > Proxies: turn off unknown proxies. Also check for a configuration profile." \
                "$(pcg_obj http_proxy "$(pxv HTTPProxy):$(pxv HTTPPort)" https_proxy "$(pxv HTTPSProxy):$(pxv HTTPSPort)" socks_proxy "$(pxv SOCKSProxy):$(pxv SOCKSPort)" pac_url "$pacurl" '#http' "${http:-0}" '#https' "${https:-0}" '#socks' "${socks:-0}" '#pac' "${pac:-0}")"
        fi
        unset -f pxv
        run_to 10 scutil --dns 2>/dev/null | sed -n 's/^[[:space:]]*nameserver\[[0-9]*\][[:space:]]*:[[:space:]]*//p' | sort -u >"$PCG_WORK/dns"
        while IFS= read -r ip <&3; do pcg_inv_add dns_servers "$(pcg_json_str "$ip")"; done 3<"$PCG_WORK/dns"
    fi
    if pcg_has networksetup; then
        manual=""; unknown=""
        run_to 10 networksetup -listallnetworkservices 2>/dev/null | sed '1d; s/^\*//' >"$PCG_WORK/svc"
        while IFS= read -r svc <&3; do
            [ -n "$svc" ] || continue
            # shellcheck disable=SC2046 # values are filtered to IP characters
            for ip in $(run_to 10 networksetup -getdnsservers "$svc" 2>/dev/null | grep -E '^[0-9a-fA-F.:]+$'); do
                manual="$manual $ip"
                is_external "$ip" || continue
                case "$ip" in
                    1.1.1.1 | 1.0.0.1 | 1.1.1.2 | 1.0.0.2 | 1.1.1.3 | 1.0.0.3 | 8.8.8.8 | 8.8.4.4 | 9.9.9.9 | 149.112.112.112 | 9.9.9.11 | 208.67.222.222 | 208.67.220.220 | \
                        94.140.14.14 | 94.140.15.15 | 76.76.2.* | 76.76.10.* | 45.90.28.* | 45.90.30.* | 185.228.168.* | 185.228.169.* | 194.242.2.* | 2606:4700:4700::* | 2001:4860:4860::* | 2620:fe::* | 2620:119:35::35 | 2620:119:53::53) ;;
                    *) unknown="$unknown $ip" ;;
                esac
            done
        done 3<"$PCG_WORK/svc"
        if [ -n "$unknown" ]; then
            pcg_finding network low "DNS is manually set to unfamiliar server(s):$unknown" \
                "DNS decides which server a website name leads to. Malware (DNSChanger-style) points it at its own servers to send you to fake sites. Your ISP, VPN or a filtering service can also explain it; well-known resolvers like 1.1.1.1, 8.8.8.8 and 9.9.9.9 are fine." \
                "If the user did not set these: System Settings > Network > (network) > Details > DNS: remove them." "$(pcg_obj manual_dns "${manual# }")"
        fi
    fi
}

# ================================================================ browser
json_first() { # json_first <file> <key>: first "key":"value" string in a (flattened) JSON file
    local v
    if pcg_has plutil && v="$(plutil -extract "$2" raw -o - "$1" 2>/dev/null)"; then printf '%s' "$v"; return; fi
    tr '\n\r' '  ' <"$1" 2>/dev/null | grep -o "\"$2\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" | head -n 1 | sed 's/^[^:]*:[[:space:]]*"//; s/"$//'
}
url_host() { printf '%s' "$1" | sed -e 's#^[A-Za-z][A-Za-z0-9+.-]*://##' -e 's#[/?:].*$##' | tr '[:upper:]' '[:lower:]'; }
known_search_host() {
    case "$1" in
        "{google"* | google.* | *.google.* | bing.com | *.bing.com | duckduckgo.com | *.duckduckgo.com | *yahoo.com | *yahoo.co.jp | *ecosia.org | *brave.com | \
            *startpage.com | *yandex.* | ya.ru | *baidu.com | *naver.com | *qwant.com | *kagi.com | *perplexity.ai | *chatgpt.com | *you.com | *sogou.com | \
            *seznam.cz | *so.com | *daum.net | *mojeek.com | *metager.org | *swisscows.com | *ecosia.com) return 0 ;;
    esac
    return 1
}
known_home_host() {
    known_search_host "$1" && return 0
    case "$1" in "" | *msn.com | *apple.com | *icloud.com | *microsoft.com | *mozilla.org | *opera.com | *vivaldi.com | *arc.net | newtab | chrome* | edge* | about* | brave* | opera* | vivaldi* | arc*) return 0 ;; esac
    return 1
}

check_chromium_prefs() { # <browser> <profile dir>
    local br="$1" prof="$2" txt url host homes h sev
    txt="$(cat "$prof/Preferences" "$prof/Secure Preferences" 2>/dev/null | tr '\n\r' '  ')"
    [ -n "$txt" ] || return 0
    # The template's URL contains "{searchTerms}", so take everything after "template_url_data" and its first "url".
    url="$(printf '%s' "$txt" | grep -o '"default_search_provider_data"[[:space:]]*:[[:space:]]*{[[:space:]]*"template_url_data"[[:space:]]*:[[:space:]]*{.*' | head -n 1 |
        grep -o '"url"[[:space:]]*:[[:space:]]*"[^"]*"' | head -n 1 | sed 's/^[^:]*:[[:space:]]*"//; s/"$//')"
    host="$(url_host "$url")"
    if [ -n "$url" ] && ! known_search_host "$host"; then
        pcg_finding browser medium "$br search engine was changed to '$host'" \
            "Browser hijackers swap your search engine for one that shows extra ads or tracks you. Fine if you chose this search engine yourself." \
            "$br > Settings > Search engine: pick your usual engine and remove '$host'. Then look for the extension or profile that set it." \
            "$(pcg_obj browser "$br" profile "$(basename "$prof")" search_url "$(trunc "$url" 500)")"
    fi
    homes="$( { printf '%s' "$txt" | grep -o '"homepage"[[:space:]]*:[[:space:]]*"[^"]*"' | head -n 1 | sed 's/^[^:]*:[[:space:]]*"//; s/"$//'
        printf '%s' "$txt" | grep -o '"startup_urls"[[:space:]]*:[[:space:]]*\[[^]]*\]' | head -n 1 | grep -o '"[a-zA-Z][a-zA-Z0-9+.-]*://[^"]*"' | tr -d '"'; } |
        while IFS= read -r h; do [ -n "$h" ] && printf '%s\t%s\n' "$(url_host "$h")" "$h"; done | awk -F '\t' '!seen[$1]++')"
    printf '%s\n' "$homes" | while IFS="$TAB" read -r host h; do
        [ -n "$h" ] || continue
        known_home_host "$host" && continue
        case "$host" in *search* | *srch* | *find*) sev=medium ;; *) sev=low ;; esac
        pcg_finding browser "$sev" "$br opens '$host' as home/start page" \
            "Hijackers set the start page to their own site. Fine if you chose this page." \
            "$br > Settings > On startup / Appearance > Home button: set the pages you want." "$(pcg_obj browser "$br" profile "$(basename "$prof")" url "$(trunc "$h" 500)")"
    done
}

check_browser() {
    local AS="$HOME/Library/Application Support" entry br base store prof ed ver mf mtxt name key loc msgf msg version uurl fromstore allsites risky p overrides ev sev
    printf '%s\n' "Chrome;$AS/Google/Chrome;clients2\.google\.com" "Edge;$AS/Microsoft Edge;edge\.microsoft\.com|clients2\.google\.com" \
        "Brave;$AS/BraveSoftware/Brave-Browser;clients2\.google\.com|brave" "Vivaldi;$AS/Vivaldi;clients2\.google\.com|vivaldi" \
        "Opera;$AS/com.operasoftware.Opera;opera\.com|clients2\.google\.com" "Arc;$AS/Arc/User Data;clients2\.google\.com" \
        "Chromium;$AS/Chromium;clients2\.google\.com" >"$PCG_WORK/chromium"
    while IFS=';' read -r br base store <&3; do
        [ -d "$base" ] || continue
        # Profiles = folders with a Preferences file ("Default", "Profile 1", or the base itself for Opera).
        find "$base" -maxdepth 2 -type f -name Preferences 2>/dev/null >"$PCG_WORK/profiles"
        while IFS= read -r prof <&4; do
            prof="$(dirname "$prof")"
            check_chromium_prefs "$br" "$prof"
            for ed in "$prof/Extensions"/*; do
                [ -d "$ed" ] || continue
                case "$(basename "$ed")" in Temp) continue ;; esac
                ver="$(ls -t "$ed" 2>/dev/null | head -n 1)"
                mf="$ed/$ver/manifest.json"
                [ -n "$ver" ] && [ -f "$mf" ] || continue
                mtxt="$(tr '\n\r' '  ' <"$mf")"
                name="$(json_first "$mf" name)"
                case "$name" in __MSG_*__)
                    key="${name#__MSG_}"; key="${key%__}"
                    loc="$(json_first "$mf" default_locale)"
                    for msgf in "$ed/$ver/_locales/${loc:-en}/messages.json" "$ed/$ver/_locales/en/messages.json" "$ed/$ver/_locales/en_US/messages.json"; do
                        [ -f "$msgf" ] || continue
                        if printf '%s' "$key" | grep -Eq '^[A-Za-z0-9_@]+$'; then
                            msg="$(tr '\n\r' '  ' <"$msgf" | grep -io "\"$key\"[[:space:]]*:[[:space:]]*{[^}]*}" | head -n 1 |
                                grep -o '"message"[[:space:]]*:[[:space:]]*"[^"]*"' | head -n 1 | sed 's/^[^:]*:[[:space:]]*"//; s/"$//')"
                            [ -n "$msg" ] && { name="$msg"; break; }
                        fi
                    done ;;
                esac
                version="$(json_first "$mf" version)"
                uurl="$(json_first "$mf" update_url)"
                if printf '%s' "$uurl" | grep -Eq "$store"; then fromstore=true; else fromstore=false; fi
                if printf '%s' "$mtxt" | grep -Eq '"(<all_urls>|\*://\*/\*|https?://\*/\*)"'; then allsites=true; else allsites=false; fi
                risky=""
                for p in debugger nativeMessaging proxy management webRequestBlocking cookies clipboardRead desktopCapture; do
                    printf '%s' "$mtxt" | grep -q "\"$p\"" && risky="$risky${risky:+,}$p"
                done
                overrides=false
                printf '%s' "$mtxt" | grep -q '"chrome_settings_overrides"' && overrides=true
                ev="$(pcg_obj browser "$br" profile "$(basename "$prof")" id "$(basename "$ed")" name "$name" version "$version" '#from_store' "$fromstore" \
                    '#all_sites' "$allsites" risky_permissions "$risky" '#changes_search_or_homepage' "$overrides" update_url "$uurl" folder "$ed/$ver")"
                pcg_inv_add browser_extensions "$ev"
                if [ "$fromstore" = false ]; then
                    if [ "$allsites" = true ] || [ -n "$risky" ]; then sev=high; else sev=medium; fi
                    pcg_finding browser "$sev" "$br extension '$name' was not installed from the official store" \
                        "Sideloaded extensions skip store review. Adware and session/crypto stealers install themselves this way." \
                        "Remove it in $br > Extensions (id $(basename "$ed")). To keep a copy first: $REM --action quarantine --path $(shq "$ed")" "$ev"
                elif [ "$overrides" = true ]; then
                    pcg_finding browser medium "$br extension '$name' changes your search engine or home page" \
                        "Extensions that take over search/homepage are the most common browser hijackers, even when they come from the store. Fine if you installed it for that." \
                        "If unknown, remove it in $br > Extensions (id $(basename "$ed"))." "$ev"
                elif [ "$allsites" = true ] && printf '%s' "$risky" | grep -Eq 'debugger|nativeMessaging|proxy|management'; then
                    pcg_finding browser low "$br extension '$name' can read all sites and has powerful permissions" \
                        "Permissions: $risky. Fine for well-known tools (password managers, ad blockers); worth checking for anything you don't recognise." \
                        "Remove it in $br > Extensions if unknown." "$ev"
                fi
            done
        done 4<"$PCG_WORK/profiles"
    done 3<"$PCG_WORK/chromium"

    # Firefox: extensions.json is one big JSON line; split it into one line per add-on (BSD/GNU sed safe newline).
    local ff addon id type location signed active fname src
    for ff in "$AS/Firefox/Profiles"/*/extensions.json; do
        [ -f "$ff" ] || continue
        sed 's/{"id":\("[^"]*"\),"syncGUID"/\
ADDON \1 /g' "$ff" | grep '^ADDON ' >"$PCG_WORK/ffaddons"
        while IFS= read -r addon <&3; do
            id="$(printf '%s' "$addon" | sed -n 's/^ADDON "\([^"]*\)".*/\1/p')"
            type="$(printf '%s' "$addon" | sed -n 's/.*"type":"\([^"]*\)".*/\1/p')"
            [ "$type" = extension ] || continue
            location="$(printf '%s' "$addon" | sed -n 's/.*"location":"\([^"]*\)".*/\1/p')"
            case "$location" in app-builtin* | app-system*) continue ;; esac
            signed="$(printf '%s' "$addon" | sed -n 's/.*"signedState":\(-\{0,1\}[0-9]*\).*/\1/p')"
            active="$(printf '%s' "$addon" | grep -o '"active":[a-z]*' | head -n 1 | cut -d: -f2)"
            fname="$(printf '%s' "$addon" | sed -n 's/.*"defaultLocale":{"name":"\([^"]*\)".*/\1/p')"
            src="$(printf '%s' "$addon" | sed -n 's/.*"sourceURI":"\([^"]*\)".*/\1/p')"
            ev="$(pcg_obj browser Firefox profile "$(basename "$(dirname "$ff")")" id "$id" name "$fname" location "$location" '#signed_state' "$signed" \
                '#active' "$active" source "$src" '#from_store' "$(printf '%s' "$src" | grep -q 'addons\.mozilla\.org' && echo true || echo false)")"
            pcg_inv_add browser_extensions "$ev"
            if [ -n "$signed" ] && [ "$signed" -lt 2 ] 2>/dev/null; then
                pcg_finding browser high "Firefox extension '${fname:-$id}' is not signed by Mozilla" \
                    "Normal Firefox refuses unsigned extensions; one being present means something bypassed that (or it is a developer build you loaded yourself)." \
                    "Remove it in Firefox > Add-ons and themes." "$ev"
            fi
        done 3<"$PCG_WORK/ffaddons"
    done

    # Safari web extensions (inventory only: Safari already requires them to be signed apps).
    if pcg_has pluginkit; then
        run_to 20 pluginkit -mAvvv -p com.apple.Safari.web-extension 2>/dev/null | awk -v US="$US" '
            function flush() { if (id != "") print id US name US path US parent; id = name = path = parent = "" }
            /^[[:space:]]*[+!=-]?[[:space:]]*[A-Za-z0-9._-]+\([^)]*\)[[:space:]]*$/ { flush(); s = $0; sub(/^[[:space:]]*[+!=-]?[[:space:]]*/, "", s); sub(/\(.*$/, "", s); id = s; next }
            /Display Name = / { s = $0; sub(/.*Display Name = /, "", s); name = s }
            /^[[:space:]]*Path = / { s = $0; sub(/.*Path = /, "", s); path = s }
            /Parent Bundle = / { s = $0; sub(/.*Parent Bundle = /, "", s); parent = s }
            END { flush() }' >"$PCG_WORK/safari"
        while IFS="$US" read -r id name p loc <&3; do
            pcg_inv_add browser_extensions "$(pcg_obj browser Safari id "$id" name "$name" path "$p" app "$loc")"
        done 3<"$PCG_WORK/safari"
    fi

    # Policies forced on browsers (managed preferences / Firefox policies.json).
    local mp d keys forced sevf
    for d in "$SR/Library/Managed Preferences" "$SR/Library/Managed Preferences/$ME"; do
        for mp in "$d/com.google.Chrome.plist" "$d/com.microsoft.Edge.plist" "$d/com.brave.Browser.plist" "$d/org.mozilla.firefox.plist" "$d/com.apple.Safari.plist"; do
            [ -f "$mp" ] || continue
            if pcg_has plutil; then mtxt="$(plutil -p "$mp" 2>/dev/null)"; else mtxt="$(cat "$mp")"; fi
            keys="$(printf '%s\n' "$mtxt" | grep -Eo 'ExtensionInstallForcelist|ExtensionSettings|force_installed|Extensions|HomepageLocation|Homepage|HomePage|NewTabPageLocation|RestoreOnStartupURLs|DefaultSearchProvider[A-Za-z]*|SearchEngines|ProxySettings|ProxyServer|ProxyMode|Proxy' | sort -u | awk 'BEGIN { ORS = "" } { if (NR > 1) printf ", "; printf "%s", $0 }')"
            [ -n "$keys" ] || continue
            forced=0
            printf '%s' "$keys" | grep -Eq 'ExtensionInstallForcelist|force_installed|Extensions' && forced=1
            if is_managed; then sevf=info; elif [ $forced -eq 1 ]; then sevf=high; else sevf=medium; fi
            pcg_finding browser "$sevf" "Browser settings are forced by policy ($(basename "$mp" .plist))" \
                "Forced settings ($keys) cannot be changed in the browser. On a work/school Mac that is normal; on a personal Mac adware installs them through a configuration profile so you cannot remove its extension or search engine." \
                "Remove the configuration profile that sets them: System Settings > General > Device Management. Then restart the browser." \
                "$(pcg_obj file "$mp" keys "$keys" settings "$(trunc "$mtxt" 2000)" mdm_managed "$(is_managed && echo yes || echo no)")"
        done
    done
    mp="$SR/Applications/Firefox.app/Contents/Resources/distribution/policies.json"
    if [ -f "$mp" ] && grep -Eq '"(ExtensionSettings|Extensions|Homepage|SearchEngines|Proxy)"' "$mp"; then
        if is_managed; then sevf=info; else sevf=medium; fi
        pcg_finding browser "$sevf" "Firefox settings are forced by a policies.json file" \
            "A policies.json inside Firefox.app forces extensions, homepage, search or proxy settings. Normal for managed Macs; otherwise adware." \
            "Review it; if unknown: $REM --action quarantine --path $(shq "$mp")" "$(pcg_obj file "$mp" content "$(trunc "$(tr '\n' ' ' <"$mp")" 2000)")"
    fi
}

# ================================================================ hardening
check_hardening() {
    local sip=unknown gk=unknown fv=unknown fw=unknown stealth=unknown xp xpv xpm xpage sus ac cd ci rl ss guest auto admins newer f k val
    if pcg_has csrutil; then
        sip="$(csrutil status 2>/dev/null)"
        case "$sip" in
            *"status: enabled"*) sip=enabled ;;
            *"status: disabled"* | *"Custom Configuration"*)
                pcg_finding hardening medium "System Integrity Protection (SIP) is off" \
                    "SIP stops anything, even admin software, from changing macOS system files. Malware cannot turn it off by itself (it needs Recovery mode), but with it off, malware that gets in can dig much deeper. Some developers disable it on purpose." \
                    "Restart into Recovery (hold the power button on Apple silicon), open Terminal there and run: csrutil enable" "$(pcg_obj status "$sip")"
                sip=disabled ;;
            *) sip=unknown ;;
        esac
    fi
    if pcg_has spctl; then
        gk="$(spctl --status 2>/dev/null)"
        case "$gk" in
            *"assessments enabled"*) gk=enabled ;;
            *"assessments disabled"*)
                gk=disabled
                pcg_finding hardening medium "Gatekeeper is turned off" \
                    "Gatekeeper is what blocks unsigned and known-bad apps when you open them. Fake installers often tell people to turn it off." \
                    "The user runs in their own Terminal: sudo spctl --global-enable (or --master-enable on older macOS), then System Settings > Privacy & Security: allow apps from the App Store and identified developers." "" ;;
            *) gk=unknown ;;
        esac
    fi
    if pcg_has fdesetup; then
        fv="$(fdesetup status 2>/dev/null)"
        case "$fv" in
            *"FileVault is On"*) fv=on ;;
            *"FileVault is Off"*)
                fv=off
                pcg_finding hardening low "FileVault disk encryption is off" \
                    "Without FileVault, anyone who gets hold of this Mac can read its files by booting it from another disk." \
                    "System Settings > Privacy & Security > FileVault: Turn On (keep the recovery key somewhere safe)." "" ;;
            *) fv=unknown ;;
        esac
    fi
    f=/usr/libexec/ApplicationFirewall/socketfilterfw
    if [ -x "$f" ]; then
        fw="$("$f" --getglobalstate 2>/dev/null)"
        stealth="$("$f" --getstealthmode 2>/dev/null)"
        case "$fw" in
            *"enabled"* | *"State = 1"* | *"State = 2"*) fw=on ;;
            *"disabled"* | *"State = 0"*)
                fw=off
                pcg_finding hardening low "The macOS firewall is off" \
                    "It is off by default on Macs. Turning it on stops other devices on public Wi-Fi from reaching sharing services and apps that listen for connections." \
                    "System Settings > Network > Firewall: On." "" ;;
            *) fw=unknown ;;
        esac
        case "$stealth" in *"enabled"* | *"is on"*) stealth=on ;; *"disabled"* | *"is off"*) stealth=off ;; *) stealth=unknown ;; esac
    fi
    # XProtect (Apple's built-in malware signatures). macOS 15+ also keeps newer copies in /private/var/protected/xprotect.
    xp=""; xpm=""
    for f in "$SR/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist" "$SR/private/var/protected/xprotect/XProtect.bundle/Contents/Info.plist"; do
        [ -f "$f" ] || continue
        k="$(pcg_mtime "$f")"
        if [ -z "$xpm" ] || [ "${k:-0}" -gt "$xpm" ]; then xpm="$k"; xp="$(plist_get "$f" CFBundleShortVersionString)"; fi
    done
    xpv="$(plist_get "$SR/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist" CFBundleShortVersionString)"
    xpage=""
    if [ -n "$xpm" ]; then
        xpage=$(((NOW - xpm) / 86400))
        newer=1
        [ "$OSMAJOR" -ge 15 ] && [ ! -r "$SR/private/var/protected/xprotect" ] && newer=0
        if [ "$xpage" -gt 90 ] && [ $newer -eq 1 ]; then
            pcg_finding hardening medium "XProtect malware definitions are $xpage days old" \
                "XProtect is the malware scanner built into macOS. Apple updates it every few weeks in the background; old definitions miss new Mac malware." \
                "System Settings > General > Software Update > Automatic Updates: turn on 'Install Security Responses and system files'. Then check for updates." \
                "$(pcg_obj version "$xp" updated "$(iso_of "$xpm")")"
        elif [ "$xpage" -gt 90 ]; then
            pcg_skip "XProtect update age (macOS 15+ keeps the current copy in a root-only folder)"
        fi
    fi
    f="$SR/Library/Preferences/com.apple.SoftwareUpdate.plist"
    ac="$(plist_get "$f" AutomaticCheckEnabled)"; cd="$(plist_get "$f" ConfigDataInstall)"; ci="$(plist_get "$f" CriticalUpdateInstall)"
    sus=on
    if [ "$cd" = false ] || [ "$cd" = 0 ] || [ "$ci" = false ] || [ "$ci" = 0 ]; then
        sus=off
        pcg_finding hardening medium "Automatic security updates are turned off" \
            "macOS installs XProtect malware definitions and urgent security fixes in the background only when this is on." \
            "System Settings > General > Software Update > Automatic Updates (the (i) button): turn on 'Install Security Responses and system files'." \
            "$(pcg_obj ConfigDataInstall "$cd" CriticalUpdateInstall "$ci" AutomaticCheckEnabled "$ac")"
    elif [ "$ac" = false ] || [ "$ac" = 0 ]; then
        sus=partial
        pcg_finding hardening low "macOS does not check for updates automatically" \
            "You will not hear about security updates unless you check by hand." "System Settings > General > Software Update > Automatic Updates: turn on 'Check for updates'." "$(pcg_obj AutomaticCheckEnabled "$ac")"
    fi
    if [ "$OSMAJOR" -gt 0 ] && [ "$OSMAJOR" -lt "$MIN_SUPPORTED_MACOS" ]; then
        pcg_finding hardening medium "macOS $OSVER no longer gets all security updates" \
            "Apple fully patches only the latest macOS and the two before it. Older versions keep known holes that malware uses." \
            "System Settings > General > Software Update: upgrade if this Mac supports it. For a list of pending updates: deep-scan.sh --tool outdated" "$(pcg_obj version "$OSVER" build "$OSBUILD")"
    fi
    rl=unknown; ss=unknown
    if pcg_has launchctl; then
        launchctl print-disabled system 2>/dev/null >"$PCG_WORK/disabled"
        val="$(sed -n 's/.*"com\.openssh\.sshd" => //p' "$PCG_WORK/disabled" | head -n 1)"
        case "$val" in false* | enabled*) rl=on ;; true* | disabled*) rl=off ;; esac
        val="$(sed -n 's/.*"com\.apple\.screensharing" => //p' "$PCG_WORK/disabled" | head -n 1)"
        case "$val" in false* | enabled*) ss=on ;; true* | disabled*) ss=off ;; esac
    fi
    if [ "$rl" = on ]; then
        pcg_finding hardening low "Remote Login (SSH) is on" \
            "Anyone on the network can try passwords against your account. Turn it off if you don't log in to this Mac remotely." \
            "System Settings > General > Sharing: turn off Remote Login." ""
    fi
    if [ "$ss" = on ]; then
        pcg_finding hardening low "Screen Sharing is on" \
            "Lets others on the network view and control this Mac with your password. Turn it off if you don't use it." \
            "System Settings > General > Sharing: turn off Screen Sharing (and Remote Management)." ""
    fi
    f="$SR/Library/Preferences/com.apple.loginwindow.plist"
    guest="$(plist_get "$f" GuestEnabled)"
    auto="$(plist_get "$f" autoLoginUser)"
    case "$guest" in true | 1) guest=on
        pcg_finding hardening low "The Guest account is enabled" "Anyone can log in as Guest without a password and use the network." "System Settings > Users & Groups > Guest User: off." "" ;;
    *) guest=off ;; esac
    if [ -n "$auto" ]; then
        pcg_finding hardening low "Automatic login is on (user '$auto')" \
            "Whoever opens this Mac is logged in without a password." "System Settings > Users & Groups > Automatically log in as: Off." "$(pcg_obj user "$auto")"
    fi
    if pcg_has dscl; then
        admins="$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/^GroupMembership:[[:space:]]*//')"
        # shellcheck disable=SC2086 # split the member list into words on purpose
        pcg_inv_set admin_users "$(pcg_arr $admins)"
    fi
    pcg_inv_set security "$(pcg_obj sip "$sip" gatekeeper "$gk" filevault "$fv" firewall "$fw" firewall_stealth "$stealth" \
        xprotect_version "$xp" xprotect_updated "$(iso_of "$xpm")" '#xprotect_age_days' "$xpage" xprotect_remediator_version "$xpv" \
        auto_security_updates "$sus" remote_login "$rl" screen_sharing "$ss" guest_account "$guest" auto_login_user "$auto" \
        macos_version "$OSVER" mdm_managed "$(is_managed && echo yes || echo no)")"
}

# ================================================================ run
is_managed # cache the MDM state in this shell (later calls happen inside $(...) subshells)
has_check persistence && check_persistence
has_check programs && check_programs
has_check processes && check_processes
has_check network && check_network
has_check files && check_files
[ ${#PATHS[@]} -gt 0 ] && check_paths
has_check browser && check_browser
has_check hardening && check_hardening

pcg_scan_finish macos "macOS ${OSVER:-unknown}${OSBUILD:+ ($OSBUILD)}" "$CHECKS" "$RECENT" "$OUT" "$HTML"
