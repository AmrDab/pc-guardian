#!/usr/bin/env bash
# pc-guardian: look up SHA-256 hashes in free reputation services (macOS + Linux). Sends ONLY hashes.
#   CIRCL hashlookup (no key)        known-good files
#   MalwareBazaar ($ABUSECH_AUTH_KEY) known malware        free key: https://auth.abuse.ch/
#   VirusTotal ($VT_API_KEY)          engine verdicts      free tier: 4 lookups/min
# Dry run unless --confirmed.
#   reputation.sh --path FILE [--path FILE] [--sha256 HASH] [--confirmed]
set -u
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"

confirmed=0
hashes=""
while [ $# -gt 0 ]; do
    case "$1" in
        --path) shift; h="$(pcg_sha256 "${1:-}")"; [ -n "$h" ] || { pcg_result reputation error "Cannot read file: ${1:-}"; exit 1; }; hashes="$hashes $h" ;;
        --sha256) shift; hashes="$hashes $(printf '%s' "${1:-}" | tr ',' ' ' | tr '[:lower:]' '[:upper:]')" ;;
        --confirmed) confirmed=1 ;;
        -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
        *) pcg_result reputation error "Unknown option: $1"; exit 1 ;;
    esac
    shift
done

list=""
for h in $hashes; do
    printf '%s' "$h" | grep -Eq '^[0-9A-F]{64}$' || continue
    case " $list " in *" $h "*) ;; *) list="$list $h" ;; esac
done
[ -n "$list" ] || { pcg_result reputation error 'Give --path or --sha256 (64 hex characters).'; exit 1; }
pcg_has curl || { pcg_result reputation missing 'curl is required for reputation lookups. Install it with the package manager (e.g. sudo apt install curl), then retry.'; exit 2; }

services="CIRCL hashlookup"
[ -n "${ABUSECH_AUTH_KEY:-}" ] && services="$services, MalwareBazaar"
[ -n "${VT_API_KEY:-}" ] && services="$services, VirusTotal"
count=0; for h in $list; do count=$((count + 1)); done

if [ $confirmed -eq 0 ]; then
    # shellcheck disable=SC2086
    pcg_result reputation dry-run "Would send $count SHA-256 hash(es) (not the files) to: $services. Ask the user, then re-run with --confirmed." "$(pcg_obj '#hashes' "$(pcg_arr $list)")"
    exit 0
fi

tmp="$(mktemp "${TMPDIR:-/tmp}/pcg-rep.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
results=""
for h in $list; do
    # CIRCL: 200 = in a known-good set, 404 = not known
    code="$(curl -s -o "$tmp" -w '%{http_code}' -m 20 -H 'Accept: application/json' "https://hashlookup.circl.lu/lookup/sha256/$h")"
    if [ "$code" = 200 ]; then
        circl="$(pcg_obj '#known_good_set' true name "$(pcg_json_get '"FileName"' <"$tmp")" source "$(pcg_json_get '"source"' <"$tmp")")"
    elif [ "$code" = 404 ]; then circl='{"known_good_set":false}'
    else circl="$(pcg_obj error "HTTP $code")"; fi
    item="$(pcg_obj sha256 "$h" '#circl' "$circl")"

    if [ -n "${ABUSECH_AUTH_KEY:-}" ]; then
        code="$(curl -s -o "$tmp" -w '%{http_code}' -m 20 -H "Auth-Key: $ABUSECH_AUTH_KEY" --data-urlencode 'query=get_info' --data-urlencode "hash=$h" https://mb-api.abuse.ch/api/v1/)"
        status="$(pcg_json_get '"query_status"' <"$tmp")"
        if [ "$status" = ok ]; then
            mb="$(pcg_obj '#known_malware' true signature "$(pcg_json_get '"signature"' <"$tmp")" first_seen "$(pcg_json_get '"first_seen"' <"$tmp")" file_name "$(pcg_json_get '"file_name"' <"$tmp")")"
        elif [ -n "$status" ]; then mb="$(pcg_obj '#known_malware' false status "$status")"
        else mb="$(pcg_obj error "HTTP $code")"; fi
        item="${item%\}},\"malwarebazaar\":$mb}"
    fi

    if [ -n "${VT_API_KEY:-}" ]; then
        code="$(curl -s -o "$tmp" -w '%{http_code}' -m 30 -H "x-apikey: $VT_API_KEY" "https://www.virustotal.com/api/v3/files/$h")"
        if [ "$code" = 200 ]; then
            mal="$(pcg_json_get '"malicious"' <"$tmp")"; sus="$(pcg_json_get '"suspicious"' <"$tmp")"; und="$(pcg_json_get '"undetected"' <"$tmp")"
            vt="$(pcg_obj '#found' true '#malicious' "${mal:-0}" '#suspicious' "${sus:-0}" '#undetected' "${und:-0}" label "$(pcg_json_get '"suggested_threat_label"' <"$tmp")")"
        elif [ "$code" = 404 ]; then vt='{"found":false}'
        else vt="$(pcg_obj error "HTTP $code")"; fi
        item="${item%\}},\"virustotal\":$vt}"
        [ "$count" -gt 1 ] && sleep 16   # free tier: 4 requests per minute
    fi
    results="$results$item
"
done
pcg_result reputation "done" "Looked up $count hash(es) in: $services." "$(pcg_obj services "$services" '#results' "$(printf '%s' "$results" | pcg_arr_lines)")"
