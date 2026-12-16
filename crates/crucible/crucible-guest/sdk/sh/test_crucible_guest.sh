# POSIX sh test suite for crucible-guest.sh (run with `sh` and `bash`).
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=crucible-guest.sh
. "$SCRIPT_DIR/crucible-guest.sh"

FAST_ID="0101010101010101010101010101010101010101010101010101010101010101"
SAFE_ID="0202020202020202020202020202020202020202020202020202020202020202"

TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/cg-sh-test-XXXXXX")
trap 'rm -rf "$TMP_ROOT"' EXIT

assert_eq() {
    if [ "$1" != "$2" ]; then
        printf 'ASSERTION FAILED: %s: got [%s], expected [%s]\n' "$3" "$1" "$2" >&2
        exit 1
    fi
}

make_mock_bin() {
    _mock_path=$1
    _mock_mode=$2
    _mock_log=$3
    _sh_bin=$(command -v sh)
    cat > "$_mock_path" <<EOF
#!$_sh_bin
_log="$_mock_log"
_mode="$_mock_mode"
_first=1
for _a in "\$@"; do
    if [ "\$_first" = "1" ]; then
        printf '%s' "\$_a" >> "\$_log"
        _first=0
    else
        printf '|%s' "\$_a" >> "\$_log"
    fi
done
printf '\n' >> "\$_log"

if [ "\$_mode" = "fail" ]; then
    echo "doorbell unavailable" >&2
    exit 1
fi
if [ "\$_mode" = "bad-reply" ]; then
    echo "u64=999"
    exit 0
fi

if [ "\${1:-}" = "selectable" ]; then
    case "\${2:-}" in
        choose-bool) echo "boolean=true" ;;
        choose-u64) echo "u64=7" ;;
        choose-discrete) echo "discrete=$FAST_ID" ;;
        choose-group)
            echo "recovery.fast=boolean:false"
            echo "recovery.retries=u64:5"
            echo "recovery.strategy=discrete:$FAST_ID"
            ;;
    esac
elif [ "\${1:-}" = "get-random" ]; then
    _w=\$2
    _sample="78563412efcdab90"
    awk -v s="\$_sample" -v n="\$(( _w * 2 ))" 'BEGIN { print substr(s, 1, n) }'
fi
EOF
    chmod 0755 "$_mock_path"
}

# --- Test 1: Live mock round-trip & subshell sequence persistence ------------
LIVE_LOG="$TMP_ROOT/live.log"
LIVE_BIN="$TMP_ROOT/mock-live"
make_mock_bin "$LIVE_BIN" ok "$LIVE_LOG"

unset CRUCIBLE_GUEST_DISABLE || :
crucible_guest_init --bin "$LIVE_BIN"

crucible_register_bool feature.fast_path --default false
crucible_register_u64 retry.limit --min 1 --max 9 --step 2 --default 3 --unit quanta
crucible_register_discrete recovery.policy \
    --default "$SAFE_ID" \
    --alt "$FAST_ID=fast" \
    --alt "$SAFE_ID=safe"
crucible_register_group recovery.bundle \
    --node router-a --adapter envoy.recovery --version 1 \
    --member "bool@recovery.fast@true" \
    --member "u64@recovery.retries@1@9@2@3@count" \
    --member "discrete@recovery.strategy@$SAFE_ID@$FAST_ID=fast,$SAFE_ID=safe"
crucible_setup_complete

# Capture outputs via $(...) subshells and verify sequences still advance 1, 2, 3, 4!
fast_val=$(crucible_choose_bool feature.fast_path --instance req/1)
assert_eq "$fast_val" "true" "choose_bool live"

retry_val=$(crucible_choose_u64 retry.limit --instance req/1)
assert_eq "$retry_val" "7" "choose_u64 live"

policy_val=$(crucible_choose_discrete recovery.policy --instance req/1)
assert_eq "$policy_val" "$FAST_ID" "choose_discrete live"

group_val=$(crucible_choose_group recovery.bundle --instance req/1)
case "$group_val" in
    *"recovery.retries=u64:5"*) ;;
    *) printf 'unexpected group_val: %s\n' "$group_val" >&2; exit 1 ;;
esac

rand_hex=$(crucible_random_bytes --width 4 --tag backoff)
assert_eq "$rand_hex" "78563412" "random_bytes live"

rand_u64=$(crucible_random_u64 --tag backoff)
assert_eq "$rand_u64" "10424652189165442680" "random_u64 live (0x90abcdef12345678)"

crucible_event selection.applied "policy=fast" "retry=7"
crucible_coverage fast-path
crucible_assert_always inv.retries "retries bounded" true
crucible_assert_sometimes cov.fast "fast path seen" false
crucible_reachable boot.ready "guest ready"
crucible_unreachable bug.dead "impossible branch"
crucible_test_done

# Verify monotonic sequences 1..4 on register and 1..4 on choose across subshells!
line1=$(sed -n '1p' "$LIVE_LOG")
assert_eq "$line1" "selectable|register-bool|1|feature.fast_path|false" "reg seq 1"
line6=$(sed -n '6p' "$LIVE_LOG")
assert_eq "$line6" "selectable|choose-bool|1|feature.fast_path|req/1" "choose seq 1"
line7=$(sed -n '7p' "$LIVE_LOG")
assert_eq "$line7" "selectable|choose-u64|2|retry.limit|req/1|1|9|2" "choose seq 2 persisted across subshell"
line8=$(sed -n '8p' "$LIVE_LOG")
assert_eq "$line8" "selectable|choose-discrete|3|recovery.policy|req/1|$FAST_ID|$SAFE_ID" "choose seq 3 persisted across subshell"
line9=$(sed -n '9p' "$LIVE_LOG")
case "$line9" in
    "selectable|choose-group|4|recovery.bundle|req/1|router-a|envoy.recovery|1|"*) ;;
    *) printf 'unexpected choose-group line: %s\n' "$line9" >&2; exit 1 ;;
esac
crucible_guest_cleanup

# --- Test 2: Automatic fallback outside Crucible -----------------------------
FAIL_LOG="$TMP_ROOT/fail.log"
FAIL_BIN="$TMP_ROOT/mock-fail"
make_mock_bin "$FAIL_BIN" fail "$FAIL_LOG"

crucible_guest_init --bin "$FAIL_BIN"
crucible_register_bool fb.flag --default true
if ! crucible_guest_fallback_active; then
    echo "expected fallback active after failing binary" >&2
    exit 1
fi
crucible_register_u64 fb.retries --min 1 --max 9 --step 2 --default 5
crucible_register_discrete fb.policy --default "$SAFE_ID" --alt "$FAST_ID=fast" --alt "$SAFE_ID=safe"
crucible_setup_complete

assert_eq "$(crucible_choose_bool fb.flag --instance req/1)" "true" "fallback bool"
assert_eq "$(crucible_choose_u64 fb.retries --instance req/1)" "5" "fallback u64"
assert_eq "$(crucible_choose_discrete fb.policy --instance req/1)" "$SAFE_ID" "fallback discrete"

fb_hex=$(crucible_random_bytes --width 4 --tag fb)
assert_eq "${#fb_hex}" "8" "fallback random_bytes hex length"
fb_u64=$(crucible_random_u64 --tag fb)
_cg_is_uint "$fb_u64" || { echo "fallback random_u64 not uint: $fb_u64" >&2; exit 1; }
crucible_test_done

fail_lines=$(wc -l < "$FAIL_LOG" | tr -d ' ')
assert_eq "$fail_lines" "1" "only 1 invocation before latching fallback"

# Validation still fails in fallback mode!
if crucible_register_u64 fb.bad --min 1 --max 9 --step 2 --default 4 2>/dev/null; then
    echo "expected off-step u64 default to fail validation" >&2
    exit 1
fi
if crucible_register_bool "bad id!" --default true 2>/dev/null; then
    echo "expected illegal id to fail validation" >&2
    exit 1
fi
if crucible_choose_bool fb.unknown --instance req/1 >/dev/null 2>&1; then
    echo "expected unknown selectable to fail" >&2
    exit 1
fi
crucible_guest_cleanup

# --- Test 3: Strict mode and bad reply rejection -----------------------------
crucible_guest_init --bin /nonexistent/crucible-guest --strict
if crucible_setup_complete 2>/dev/null; then
    echo "expected strict mode to fail when binary missing" >&2
    exit 1
fi
crucible_guest_cleanup

BAD_LOG="$TMP_ROOT/bad.log"
BAD_BIN="$TMP_ROOT/mock-bad"
make_mock_bin "$BAD_BIN" bad-reply "$BAD_LOG"
crucible_guest_init --bin "$BAD_BIN"
crucible_register_u64 bad.retries --min 1 --max 9 --step 2 --default 3
if crucible_choose_u64 bad.retries --instance req/1 >/dev/null 2>&1; then
    echo "expected out-of-domain u64 reply to fail" >&2
    exit 1
fi
crucible_guest_cleanup

printf 'POSIX sh / Bash crucible-guest.sh SDK tests passed\n'
