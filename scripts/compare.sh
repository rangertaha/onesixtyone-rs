#!/bin/sh
# Runs onesixtyone and onesixtyone-rs with the same arguments against the same
# target and compares stdout, stderr and exit codes. The target defaults to
# 127.0.0.1, which usually has no SNMP agent, so both tools print the scan
# header and no hits; point it at a host you own that runs snmpd to compare
# hits too.
#
# Usage: scripts/compare.sh [path/to/onesixtyone-rs] [target]
#   ONESIXTYONE  the onesixtyone to compare with (default: onesixtyone)
#   VERBOSE      set to 1 to print both outputs for every case that differs
# Exit status is 1 if a case differs that isn't listed as a known difference.
#
# Only run this against 127.0.0.1 or hosts you own or are allowed to test.

set -u

RS=${1:-target/release/onesixtyone-rs}
TARGET=${2:-127.0.0.1}
ORIG=${ONESIXTYONE:-onesixtyone}

command -v "$ORIG" >/dev/null || { echo "$ORIG is not installed" >&2; exit 2; }
[ -x "$RS" ] || { echo "$RS not found, run make build" >&2; exit 2; }
RS=$(realpath "$RS")

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf 'public\nprivate\ncommunity\n' > "$tmp/comm"
printf '%s\n' "$TARGET" > "$tmp/hosts"

# Known, intended differences (see README). These still run but don't fail.
# Debug output (-d) and the quiet-mode warning are worded differently, and the
# input/community file errors read differently.
known="-d $TARGET public|-q $TARGET public|-i $tmp/nope $tmp/comm"

# Masks what legitimately changes: the program name and version in any banner,
# and the exact log path. Message prefixes are dropped so the text is compared.
norm() {
    sed -E \
        -e 's#^(onesixtyone-rs: |onesixtyone: |ERROR: |Warning: )##' \
        -e 's#onesixtyone(-rs)? [0-9.]+#NAME#g' \
        -e "s#$tmp/#/#g" |
        sort
}

same=0
known_diff=0
diff_count=0

run_case() {
    args=$1
    # shellcheck disable=SC2086
    "$ORIG" $args >"$tmp/a.out" 2>"$tmp/a.err"; a=$?
    # shellcheck disable=SC2086
    "$RS" $args >"$tmp/b.out" 2>"$tmp/b.err"; b=$?
    norm <"$tmp/a.out" >"$tmp/a.n"; norm <"$tmp/b.out" >"$tmp/b.n"
    norm <"$tmp/a.err" >"$tmp/a.en"; norm <"$tmp/b.err" >"$tmp/b.en"

    status=same
    if [ "$a" != "$b" ] || ! cmp -s "$tmp/a.n" "$tmp/b.n" || ! cmp -s "$tmp/a.en" "$tmp/b.en"; then
        status=differs
    fi
    case "|$known|" in
        *"|$args|"*) [ $status = differs ] && status="differs (known)" ;;
    esac
    case $status in
        same) same=$((same + 1)) ;;
        differs) diff_count=$((diff_count + 1)) ;;
        *) known_diff=$((known_diff + 1)) ;;
    esac
    printf '%-17s %s\n' "$status" "$(echo "$args" | sed "s#$tmp/##g")"
    if [ "$status" = differs ] || { [ "$status" != same ] && [ "${VERBOSE:-0}" = 1 ]; }; then
        echo "  exit: onesixtyone $a, onesixtyone-rs $b"
        diff -u "$tmp/a.n" "$tmp/b.n" | sed -e '1,2d' -e 's/^/  /'
        diff -u "$tmp/a.en" "$tmp/b.en" | sed -e '1,2d' -e 's/^/  /'
    fi
}

run_case "$TARGET public"
run_case "$TARGET"
run_case "$TARGET private"
run_case "-w 50 $TARGET public"
run_case "-p 161 $TARGET public"
run_case "-c $tmp/comm $TARGET"
run_case "-i $tmp/hosts public"
run_case "-o $tmp/log $TARGET public"
run_case "-d $TARGET public"
run_case "-q $TARGET public"
run_case "-i $tmp/nope $tmp/comm"

echo
echo "$same same, $known_diff known differences, $diff_count unexpected differences"
[ "$diff_count" = 0 ]
