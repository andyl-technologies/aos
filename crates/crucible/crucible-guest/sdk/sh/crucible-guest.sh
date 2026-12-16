# Zero-dependency POSIX sh / Bash SDK for Crucible white-box guest workloads.
#
# Source this library from any POSIX sh or Bash script:
#
#   . /path/to/crucible-guest.sh
#   crucible_guest_init
#   crucible_register_bool feature.fast_path --default false
#   crucible_register_u64 retry.limit --min 1 --max 9 --step 2 --default 3 --unit quanta
#   crucible_setup_complete
#   fast=$(crucible_choose_bool feature.fast_path --instance req/1)
#   retries=$(crucible_choose_u64 retry.limit --instance req/1)
#   crucible_event request.configured "fast=$fast" "retries=$retries"
#   crucible_test_done
#   crucible_guest_cleanup
#
# Sequence numbers and outside-Crucible fallback state persist across `$(...)`
# command substitutions via a private state directory created by
# `crucible_guest_init` (or `CRUCIBLE_GUEST_STATE_DIR`).

_CG_DEFAULT_RANDOM_TAG="crucible-guest"
_CG_STATE_DIR="${CRUCIBLE_GUEST_STATE_DIR:-}"
_CG_STATE_DIR_OWNED=0
_CG_BIN="${CRUCIBLE_GUEST_BIN:-}"
_CG_STRICT="${CRUCIBLE_GUEST_STRICT:-0}"
_CG_FALLBACK_ACTIVE=0
_CG_REGISTER_SEQ=1
_CG_REQUEST_SEQ=1

_cg_err() {
    printf 'crucible-guest.sh: %s\n' "$1" >&2
}

_cg_is_disabled_env() {
    case "${CRUCIBLE_GUEST_DISABLE:-}" in
        1|true|TRUE|yes|YES) return 0 ;;
        *) return 1 ;;
    esac
}

_cg_resolve_bin() {
    if [ -n "$_CG_BIN" ]; then
        printf '%s' "$_CG_BIN"
        return 0
    fi
    if [ -n "${CRUCIBLE_GUEST_BIN:-}" ]; then
        printf '%s' "$CRUCIBLE_GUEST_BIN"
        return 0
    fi
    if _cg_found=$(command -v crucible-guest 2>/dev/null) && [ -x "$_cg_found" ]; then
        printf '%s' "$_cg_found"
        return 0
    fi
    if [ -x /bin/crucible-guest ]; then
        printf '%s' /bin/crucible-guest
        return 0
    fi
    if [ -x /crucible-guest ]; then
        printf '%s' /crucible-guest
        return 0
    fi
    return 1
}

_cg_state_read() {
    _cg_sf="$_CG_STATE_DIR/$1"
    if [ -n "$_CG_STATE_DIR" ] && [ -r "$_cg_sf" ]; then
        cat "$_cg_sf"
        return 0
    fi
    printf '%s' "$2"
}

_cg_state_write() {
    if [ -n "$_CG_STATE_DIR" ] && [ -d "$_CG_STATE_DIR" ]; then
        printf '%s' "$2" > "$_CG_STATE_DIR/$1"
    fi
}

_cg_is_fallback() {
    _cg_fb=$(_cg_state_read fallback "$_CG_FALLBACK_ACTIVE")
    [ "$_cg_fb" = "1" ]
}

_cg_set_fallback() {
    _CG_FALLBACK_ACTIVE=1
    _cg_state_write fallback 1
}

_cg_next_register_seq() {
    _cg_state_read register_seq "$_CG_REGISTER_SEQ"
}

_cg_advance_register_seq() {
    _cg_next=$(( $1 + 1 ))
    _CG_REGISTER_SEQ=$_cg_next
    _cg_state_write register_seq "$_cg_next"
}

_cg_next_request_seq() {
    _cg_state_read request_seq "$_CG_REQUEST_SEQ"
}

_cg_advance_request_seq() {
    _cg_next=$(( $1 + 1 ))
    _CG_REQUEST_SEQ=$_cg_next
    _cg_state_write request_seq "$_cg_next"
}

# Validate 1..=128 ASCII bytes matching [A-Za-z0-9._/:-].
_cg_validate_id() {
    _cg_field=$1
    _cg_val=$2
    if [ -z "$_cg_val" ] || [ "${#_cg_val}" -gt 128 ]; then
        _cg_err "invalid $_cg_field '$_cg_val': must be 1..=128 ASCII bytes"
        return 1
    fi
    case "$_cg_val" in
        *[!A-Za-z0-9._/:-]*)
            _cg_err "invalid $_cg_field '$_cg_val': illegal character"
            return 1
            ;;
    esac
    return 0
}

# Injective encoding of a validated identifier into a POSIX shell variable suffix.
_cg_key_for_id() {
    _cg_rest=$1
    _cg_out=""
    while [ -n "$_cg_rest" ]; do
        _cg_ch=${_cg_rest%"${_cg_rest#?}"}
        _cg_rest=${_cg_rest#?}
        case "$_cg_ch" in
            _) _cg_out="${_cg_out}_u_" ;;
            .) _cg_out="${_cg_out}_d_" ;;
            -) _cg_out="${_cg_out}_h_" ;;
            /) _cg_out="${_cg_out}_s_" ;;
            :) _cg_out="${_cg_out}_c_" ;;
            *) _cg_out="${_cg_out}${_cg_ch}" ;;
        esac
    done
    printf '%s' "$_cg_out"
}

_cg_is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

_cg_is_hex64() {
    if [ "${#1}" -ne 64 ]; then
        return 1
    fi
    case "$1" in
        *[!0-9a-fA-F]*) return 1 ;;
        *) return 0 ;;
    esac
}

_cg_to_lower() {
    printf '%s' "$1" | tr 'A-F' 'a-f'
}

_cg_validate_u64_domain() {
    _cg_mn=$1
    _cg_mx=$2
    _cg_st=$3
    _cg_df=$4
    if ! _cg_is_uint "$_cg_mn" || ! _cg_is_uint "$_cg_mx" || ! _cg_is_uint "$_cg_st" || ! _cg_is_uint "$_cg_df"; then
        _cg_err "u64 domain bounds, step, and default must be unsigned integers"
        return 1
    fi
    if [ "$_cg_st" -eq 0 ] 2>/dev/null; then
        _cg_err "u64 step must be positive"
        return 1
    fi
    if awk -v mn="$_cg_mn" -v mx="$_cg_mx" -v st="$_cg_st" -v df="$_cg_df" 'BEGIN {
        if (mn + 0 > mx + 0) exit 1;
        if (df + 0 < mn + 0 || df + 0 > mx + 0) exit 1;
        if (((df - mn) % st) != 0) exit 1;
        exit 0;
    }'; then
        return 0
    fi
    _cg_err "u64 default $_cg_df is outside [$_cg_mn, $_cg_mx] step $_cg_st"
    return 1
}

_cg_parse_bool_bit() {
    case "$1" in
        1|true) printf '1' ;;
        0|false) printf '0' ;;
        *)
            _cg_err "condition '$1' must be 0, 1, true, or false"
            return 1
            ;;
    esac
}

# Execute crucible-guest. Sets _CG_LAST_OUT and _CG_LAST_FELL_BACK.
_cg_exec() {
    _CG_LAST_OUT=""
    _CG_LAST_FELL_BACK=0

    if _cg_is_fallback; then
        _CG_LAST_FELL_BACK=1
        return 0
    fi

    if ! _cg_exe=$(_cg_resolve_bin); then
        if [ "$_CG_STRICT" = "1" ]; then
            _cg_err "crucible-guest binary not found"
            return 1
        fi
        _cg_set_fallback
        _CG_LAST_FELL_BACK=1
        return 0
    fi

    if _CG_LAST_OUT=$("$_cg_exe" "$@" 2>/dev/null); then
        return 0
    fi

    if [ "$_CG_STRICT" = "1" ]; then
        _cg_err "crucible-guest $* failed"
        return 1
    fi
    _cg_set_fallback
    _CG_LAST_FELL_BACK=1
    _CG_LAST_OUT=""
    return 0
}

crucible_guest_init() {
    _CG_BIN="${CRUCIBLE_GUEST_BIN:-}"
    _CG_STRICT="${CRUCIBLE_GUEST_STRICT:-0}"
    _CG_FALLBACK_ACTIVE=0
    _CG_REGISTER_SEQ=1
    _CG_REQUEST_SEQ=1
    _cg_force_disable=0
    _cg_explicit_state="${CRUCIBLE_GUEST_STATE_DIR:-}"

    while [ $# -gt 0 ]; do
        case "$1" in
            --bin)
                shift
                if [ $# -eq 0 ]; then
                    _cg_err "--bin requires a path"
                    return 1
                fi
                _CG_BIN=$1
                ;;
            --strict)
                _CG_STRICT=1
                ;;
            --fallback)
                _CG_STRICT=0
                ;;
            --disable)
                _cg_force_disable=1
                ;;
            --state-dir)
                shift
                if [ $# -eq 0 ]; then
                    _cg_err "--state-dir requires a directory"
                    return 1
                fi
                _cg_explicit_state=$1
                ;;
            *)
                _cg_err "unknown crucible_guest_init option '$1'"
                return 1
                ;;
        esac
        shift
    done

    if [ -n "$_cg_explicit_state" ]; then
        mkdir -p "$_cg_explicit_state" || return 1
        _CG_STATE_DIR=$_cg_explicit_state
        _CG_STATE_DIR_OWNED=0
    else
        if _cg_tmp=$(mktemp -d "${TMPDIR:-/tmp}/crucible-guest-XXXXXX" 2>/dev/null); then
            _CG_STATE_DIR=$_cg_tmp
            _CG_STATE_DIR_OWNED=1
        else
            _CG_STATE_DIR=""
            _CG_STATE_DIR_OWNED=0
        fi
    fi

    if [ "$_CG_STRICT" != "1" ]; then
        if [ "$_cg_force_disable" = "1" ] || _cg_is_disabled_env || ! _cg_resolve_bin >/dev/null; then
            _CG_FALLBACK_ACTIVE=1
        fi
    fi

    _cg_state_write fallback "$_CG_FALLBACK_ACTIVE"
    _cg_state_write register_seq 1
    _cg_state_write request_seq 1
    return 0
}

crucible_guest_cleanup() {
    if [ "$_CG_STATE_DIR_OWNED" = "1" ] && [ -n "$_CG_STATE_DIR" ] && [ -d "$_CG_STATE_DIR" ]; then
        rm -rf "$_CG_STATE_DIR"
    fi
    _CG_STATE_DIR=""
    _CG_STATE_DIR_OWNED=0
}

crucible_guest_fallback_active() {
    _cg_is_fallback
}

# --- Lifecycle ---------------------------------------------------------------

crucible_setup_complete() {
    _cg_exec setup-complete
}

crucible_test_done() {
    _cg_exec test-done
}

# --- Observational markers ---------------------------------------------------

crucible_event() {
    if [ $# -lt 1 ] || [ -z "$1" ]; then
        _cg_err "crucible_event requires <name> [k=v ...]"
        return 1
    fi
    _cg_ev_name=$1
    shift
    for _cg_pair in "$@"; do
        case "$_cg_pair" in
            *=*)
                _cg_k=${_cg_pair%%=*}
                if [ -z "$_cg_k" ]; then
                    _cg_err "event detail key must not be empty"
                    return 1
                fi
                ;;
            *)
                _cg_err "event detail '$_cg_pair' must use key=value syntax"
                return 1
                ;;
        esac
    done
    _cg_exec event "$_cg_ev_name" "$@"
}

crucible_coverage() {
    if [ $# -ne 1 ] || [ -z "$1" ]; then
        _cg_err "crucible_coverage requires <point>"
        return 1
    fi
    _cg_exec coverage "$1"
}

crucible_assert_always() {
    if [ $# -ne 3 ] || [ -z "$1" ]; then
        _cg_err "crucible_assert_always requires <id> <message> <0|1|true|false>"
        return 1
    fi
    _cg_bit=$(_cg_parse_bool_bit "$3") || return 1
    _cg_exec always "$1" "$2" "$_cg_bit"
}

crucible_assert_sometimes() {
    if [ $# -ne 3 ] || [ -z "$1" ]; then
        _cg_err "crucible_assert_sometimes requires <id> <message> <0|1|true|false>"
        return 1
    fi
    _cg_bit=$(_cg_parse_bool_bit "$3") || return 1
    _cg_exec sometimes "$1" "$2" "$_cg_bit"
}

crucible_reachable() {
    if [ $# -ne 2 ] || [ -z "$1" ]; then
        _cg_err "crucible_reachable requires <id> <message>"
        return 1
    fi
    _cg_exec reachable "$1" "$2"
}

crucible_unreachable() {
    if [ $# -ne 2 ] || [ -z "$1" ]; then
        _cg_err "crucible_unreachable requires <id> <message>"
        return 1
    fi
    _cg_exec unreachable "$1" "$2"
}

# --- Typed selectables -------------------------------------------------------

crucible_register_bool() {
    if [ $# -lt 2 ]; then
        _cg_err "usage: crucible_register_bool <id> --default <true|false>"
        return 1
    fi
    _cg_id=$1
    shift
    _cg_validate_id "selectable id" "$_cg_id" || return 1

    _cg_def=""
    if [ $# -eq 1 ]; then
        _cg_def=$1
    else
        while [ $# -gt 0 ]; do
            case "$1" in
                --default)
                    shift
                    [ $# -gt 0 ] || { _cg_err "--default requires true or false"; return 1; }
                    _cg_def=$1
                    ;;
                *)
                    _cg_err "unknown crucible_register_bool option '$1'"
                    return 1
                    ;;
            esac
            shift
        done
    fi

    case "$_cg_def" in
        true|false) ;;
        *)
            _cg_err "boolean default '$_cg_def' must be true or false"
            return 1
            ;;
    esac

    _cg_key=$(_cg_key_for_id "$_cg_id")
    eval "_cg_existing=\${_CG_KIND_${_cg_key}:-}"
    if [ -n "$_cg_existing" ]; then
        _cg_err "selectable '$_cg_id' is already registered"
        return 1
    fi

    _cg_seq=$(_cg_next_register_seq)
    _cg_exec selectable register-bool "$_cg_seq" "$_cg_id" "$_cg_def" || return 1
    _cg_advance_register_seq "$_cg_seq"

    eval "_CG_KIND_${_cg_key}=bool"
    eval "_CG_DEF_${_cg_key}=\$_cg_def"
    return 0
}

_cg_parse_choose_instance() {
    if [ $# -eq 1 ]; then
        _CG_PARSED_INSTANCE=$1
        return 0
    fi
    if [ $# -eq 2 ] && [ "$1" = "--instance" ]; then
        _CG_PARSED_INSTANCE=$2
        return 0
    fi
    _cg_err "choose requires [--instance] <instance>"
    return 1
}

crucible_choose_bool() {
    if [ $# -lt 2 ]; then
        _cg_err "usage: crucible_choose_bool <id> --instance <instance>"
        return 1
    fi
    _cg_id=$1
    shift
    _cg_validate_id "selectable id" "$_cg_id" || return 1
    _cg_parse_choose_instance "$@" || return 1
    _cg_inst=$_CG_PARSED_INSTANCE
    _cg_validate_id "instance" "$_cg_inst" || return 1

    _cg_key=$(_cg_key_for_id "$_cg_id")
    eval "_cg_kind=\${_CG_KIND_${_cg_key}:-}"
    if [ "$_cg_kind" != "bool" ]; then
        _cg_err "selectable '$_cg_id' is not a registered bool selectable"
        return 1
    fi
    eval "_cg_def=\$_CG_DEF_${_cg_key}"

    _cg_seq=$(_cg_next_request_seq)
    _cg_advance_request_seq "$_cg_seq"
    _cg_exec selectable choose-bool "$_cg_seq" "$_cg_id" "$_cg_inst" || return 1
    if [ "$_CG_LAST_FELL_BACK" = "1" ]; then
        printf '%s\n' "$_cg_def"
        return 0
    fi
    case "$_CG_LAST_OUT" in
        boolean=true) printf 'true\n' ;;
        boolean=false) printf 'false\n' ;;
        *)
            _cg_err "invalid boolean reply '$_CG_LAST_OUT'"
            return 1
            ;;
    esac
}

crucible_register_u64() {
    if [ $# -lt 2 ]; then
        _cg_err "usage: crucible_register_u64 <id> --min N --max N --default N [--step N] [--unit U]"
        return 1
    fi
    _cg_id=$1
    shift
    _cg_validate_id "selectable id" "$_cg_id" || return 1

    _cg_mn=""
    _cg_mx=""
    _cg_st=1
    _cg_df=""
    _cg_unit="-"
    while [ $# -gt 0 ]; do
        case "$1" in
            --min) shift; [ $# -gt 0 ] || { _cg_err "--min requires value"; return 1; }; _cg_mn=$1 ;;
            --max) shift; [ $# -gt 0 ] || { _cg_err "--max requires value"; return 1; }; _cg_mx=$1 ;;
            --step) shift; [ $# -gt 0 ] || { _cg_err "--step requires value"; return 1; }; _cg_st=$1 ;;
            --default) shift; [ $# -gt 0 ] || { _cg_err "--default requires value"; return 1; }; _cg_df=$1 ;;
            --unit) shift; [ $# -gt 0 ] || { _cg_err "--unit requires value"; return 1; }; _cg_unit=${1:--} ;;
            *)
                _cg_err "unknown crucible_register_u64 option '$1'"
                return 1
                ;;
        esac
        shift
    done

    _cg_validate_u64_domain "$_cg_mn" "$_cg_mx" "$_cg_st" "$_cg_df" || return 1

    _cg_key=$(_cg_key_for_id "$_cg_id")
    eval "_cg_existing=\${_CG_KIND_${_cg_key}:-}"
    if [ -n "$_cg_existing" ]; then
        _cg_err "selectable '$_cg_id' is already registered"
        return 1
    fi

    _cg_seq=$(_cg_next_register_seq)
    _cg_exec selectable register-u64 "$_cg_seq" "$_cg_id" \
        "$_cg_mn" "$_cg_mx" "$_cg_st" "$_cg_df" "$_cg_unit" || return 1
    _cg_advance_register_seq "$_cg_seq"

    eval "_CG_KIND_${_cg_key}=u64"
    eval "_CG_DEF_${_cg_key}=\$_cg_df"
    eval "_CG_MIN_${_cg_key}=\$_cg_mn"
    eval "_CG_MAX_${_cg_key}=\$_cg_mx"
    eval "_CG_STEP_${_cg_key}=\$_cg_st"
    return 0
}

crucible_choose_u64() {
    if [ $# -lt 2 ]; then
        _cg_err "usage: crucible_choose_u64 <id> --instance <instance>"
        return 1
    fi
    _cg_id=$1
    shift
    _cg_validate_id "selectable id" "$_cg_id" || return 1
    _cg_parse_choose_instance "$@" || return 1
    _cg_inst=$_CG_PARSED_INSTANCE
    _cg_validate_id "instance" "$_cg_inst" || return 1

    _cg_key=$(_cg_key_for_id "$_cg_id")
    eval "_cg_kind=\${_CG_KIND_${_cg_key}:-}"
    if [ "$_cg_kind" != "u64" ]; then
        _cg_err "selectable '$_cg_id' is not a registered u64 selectable"
        return 1
    fi
    eval "_cg_def=\$_CG_DEF_${_cg_key}"
    eval "_cg_mn=\$_CG_MIN_${_cg_key}"
    eval "_cg_mx=\$_CG_MAX_${_cg_key}"
    eval "_cg_st=\$_CG_STEP_${_cg_key}"

    _cg_seq=$(_cg_next_request_seq)
    _cg_advance_request_seq "$_cg_seq"
    _cg_exec selectable choose-u64 "$_cg_seq" "$_cg_id" "$_cg_inst" \
        "$_cg_mn" "$_cg_mx" "$_cg_st" || return 1
    if [ "$_CG_LAST_FELL_BACK" = "1" ]; then
        printf '%s\n' "$_cg_def"
        return 0
    fi
    case "$_CG_LAST_OUT" in
        u64=*)
            _cg_val=${_CG_LAST_OUT#u64=}
            _cg_validate_u64_domain "$_cg_mn" "$_cg_mx" "$_cg_st" "$_cg_val" || return 1
            printf '%s\n' "$_cg_val"
            ;;
        *)
            _cg_err "invalid u64 reply '$_CG_LAST_OUT'"
            return 1
            ;;
    esac
}

crucible_register_discrete() {
    if [ $# -lt 3 ]; then
        _cg_err "usage: crucible_register_discrete <id> --default <hex64> --alt <hex64>=<label>..."
        return 1
    fi
    _cg_id=$1
    shift
    _cg_validate_id "selectable id" "$_cg_id" || return 1

    _cg_def=""
    _cg_alt_ids=""
    _cg_alt_pairs=""
    _cg_found_def=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --default)
                shift
                [ $# -gt 0 ] || { _cg_err "--default requires 64-hex id"; return 1; }
                _cg_is_hex64 "$1" || { _cg_err "invalid discrete default '$1'"; return 1; }
                _cg_def=$(_cg_to_lower "$1")
                ;;
            --alt)
                shift
                [ $# -gt 0 ] || { _cg_err "--alt requires <hex64>=<label>"; return 1; }
                case "$1" in
                    *=*)
                        _cg_aid=${1%%=*}
                        _cg_lbl=${1#*=}
                        ;;
                    *)
                        _cg_err "discrete --alt '$1' must use <hex64>=<label>"
                        return 1
                        ;;
                esac
                _cg_is_hex64 "$_cg_aid" || { _cg_err "invalid discrete alt id '$_cg_aid'"; return 1; }
                [ -n "$_cg_lbl" ] || { _cg_err "discrete label must not be empty"; return 1; }
                _cg_aid=$(_cg_to_lower "$_cg_aid")
                case " $_cg_alt_ids " in
                    *" $_cg_aid "*)
                        _cg_err "duplicate discrete alt id '$_cg_aid'"
                        return 1
                        ;;
                esac
                _cg_alt_ids="${_cg_alt_ids:+$_cg_alt_ids }$_cg_aid"
                _cg_alt_pairs="${_cg_alt_pairs:+$_cg_alt_pairs
}$_cg_aid=$_cg_lbl"
                ;;
            *)
                _cg_err "unknown crucible_register_discrete option '$1'"
                return 1
                ;;
        esac
        shift
    done

    if [ -z "$_cg_def" ] || [ -z "$_cg_alt_ids" ]; then
        _cg_err "crucible_register_discrete requires --default and at least one --alt"
        return 1
    fi
    case " $_cg_alt_ids " in
        *" $_cg_def "*) _cg_found_def=1 ;;
    esac
    if [ "$_cg_found_def" != "1" ]; then
        _cg_err "discrete default '$_cg_def' is not in --alt list"
        return 1
    fi

    _cg_key=$(_cg_key_for_id "$_cg_id")
    eval "_cg_existing=\${_CG_KIND_${_cg_key}:-}"
    if [ -n "$_cg_existing" ]; then
        _cg_err "selectable '$_cg_id' is already registered"
        return 1
    fi

    _cg_seq=$(_cg_next_register_seq)
    set -- selectable register-discrete "$_cg_seq" "$_cg_id" "$_cg_def"
    _cg_old_ifs=$IFS
    IFS='
'
    for _cg_pair in $_cg_alt_pairs; do
        set -- "$@" "$_cg_pair"
    done
    IFS=$_cg_old_ifs

    _cg_exec "$@" || return 1
    _cg_advance_register_seq "$_cg_seq"

    eval "_CG_KIND_${_cg_key}=discrete"
    eval "_CG_DEF_${_cg_key}=\$_cg_def"
    eval "_CG_ALTS_${_cg_key}=\$_cg_alt_ids"
    return 0
}

crucible_choose_discrete() {
    if [ $# -lt 2 ]; then
        _cg_err "usage: crucible_choose_discrete <id> --instance <instance>"
        return 1
    fi
    _cg_id=$1
    shift
    _cg_validate_id "selectable id" "$_cg_id" || return 1
    _cg_parse_choose_instance "$@" || return 1
    _cg_inst=$_CG_PARSED_INSTANCE
    _cg_validate_id "instance" "$_cg_inst" || return 1

    _cg_key=$(_cg_key_for_id "$_cg_id")
    eval "_cg_kind=\${_CG_KIND_${_cg_key}:-}"
    if [ "$_cg_kind" != "discrete" ]; then
        _cg_err "selectable '$_cg_id' is not a registered discrete selectable"
        return 1
    fi
    eval "_cg_def=\$_CG_DEF_${_cg_key}"
    eval "_cg_alt_ids=\$_CG_ALTS_${_cg_key}"

    _cg_seq=$(_cg_next_request_seq)
    _cg_advance_request_seq "$_cg_seq"
    # shellcheck disable=SC2086
    _cg_exec selectable choose-discrete "$_cg_seq" "$_cg_id" "$_cg_inst" $_cg_alt_ids || return 1
    if [ "$_CG_LAST_FELL_BACK" = "1" ]; then
        printf '%s\n' "$_cg_def"
        return 0
    fi
    case "$_CG_LAST_OUT" in
        discrete=*)
            _cg_chosen=$(_cg_to_lower "${_CG_LAST_OUT#discrete=}")
            case " $_cg_alt_ids " in
                *" $_cg_chosen "*) printf '%s\n' "$_cg_chosen" ;;
                *)
                    _cg_err "host selected unknown discrete id '$_cg_chosen'"
                    return 1
                    ;;
            esac
            ;;
        *)
            _cg_err "invalid discrete reply '$_CG_LAST_OUT'"
            return 1
            ;;
    esac
}

_cg_parse_group_member_spec() {
    _cg_spec=$1
    _cg_old_ifs=$IFS
    IFS='@'
    # shellcheck disable=SC2086
    set -- $_cg_spec
    IFS=$_cg_old_ifs
    case "$1" in
        bool)
            if [ $# -ne 3 ] || { [ "$3" != "true" ] && [ "$3" != "false" ]; }; then
                _cg_err "invalid bool group member '$_cg_spec'"
                return 1
            fi
            _CG_PARSED_MEMBER_DEF="$2=boolean:$3"
            ;;
        u64)
            if [ $# -ne 7 ]; then
                _cg_err "invalid u64 group member '$_cg_spec'"
                return 1
            fi
            _cg_validate_u64_domain "$3" "$4" "$5" "$6" || return 1
            _CG_PARSED_MEMBER_DEF="$2=u64:$6"
            ;;
        discrete)
            if [ $# -ne 4 ] || ! _cg_is_hex64 "$3"; then
                _cg_err "invalid discrete group member '$_cg_spec'"
                return 1
            fi
            _CG_PARSED_MEMBER_DEF="$2=discrete:$(_cg_to_lower "$3")"
            ;;
        *)
            _cg_err "invalid group member spec '$_cg_spec'"
            return 1
            ;;
    esac
    return 0
}

crucible_register_group() {
    if [ $# -lt 3 ]; then
        _cg_err "usage: crucible_register_group <id> --node N --adapter A [--version V] --member <spec>..."
        return 1
    fi
    _cg_id=$1
    shift
    _cg_validate_id "selectable id" "$_cg_id" || return 1

    _cg_node=""
    _cg_adapter=""
    _cg_ver=1
    _cg_members=""
    _cg_defaults=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --node) shift; [ $# -gt 0 ] || { _cg_err "--node requires value"; return 1; }; _cg_node=$1 ;;
            --adapter) shift; [ $# -gt 0 ] || { _cg_err "--adapter requires value"; return 1; }; _cg_adapter=$1 ;;
            --version) shift; [ $# -gt 0 ] || { _cg_err "--version requires value"; return 1; }; _cg_ver=$1 ;;
            --member)
                shift
                [ $# -gt 0 ] || { _cg_err "--member requires a member spec"; return 1; }
                _cg_parse_group_member_spec "$1" || return 1
                _cg_members="${_cg_members:+$_cg_members
}$1"
                _cg_defaults="${_cg_defaults:+$_cg_defaults
}$_CG_PARSED_MEMBER_DEF"
                ;;
            *)
                _cg_err "unknown crucible_register_group option '$1'"
                return 1
                ;;
        esac
        shift
    done

    _cg_validate_id "node" "$_cg_node" || return 1
    _cg_validate_id "adapter" "$_cg_adapter" || return 1
    _cg_is_uint "$_cg_ver" || { _cg_err "group --version must be unsigned int"; return 1; }
    [ -n "$_cg_members" ] || { _cg_err "group requires at least one --member"; return 1; }

    _cg_key=$(_cg_key_for_id "$_cg_id")
    eval "_cg_existing=\${_CG_KIND_${_cg_key}:-}"
    if [ -n "$_cg_existing" ]; then
        _cg_err "selectable '$_cg_id' is already registered"
        return 1
    fi

    _cg_seq=$(_cg_next_register_seq)
    set -- selectable register-group "$_cg_seq" "$_cg_id" "$_cg_node" "$_cg_adapter" "$_cg_ver"
    _cg_old_ifs=$IFS
    IFS='
'
    for _cg_m in $_cg_members; do
        set -- "$@" "$_cg_m"
    done
    IFS=$_cg_old_ifs

    _cg_exec "$@" || return 1
    _cg_advance_register_seq "$_cg_seq"

    eval "_CG_KIND_${_cg_key}=group"
    eval "_CG_GNODE_${_cg_key}=\$_cg_node"
    eval "_CG_GADAPT_${_cg_key}=\$_cg_adapter"
    eval "_CG_GVER_${_cg_key}=\$_cg_ver"
    eval "_CG_GMEM_${_cg_key}=\$_cg_members"
    eval "_CG_GDEF_${_cg_key}=\$_cg_defaults"
    return 0
}

crucible_choose_group() {
    if [ $# -lt 2 ]; then
        _cg_err "usage: crucible_choose_group <id> --instance <instance>"
        return 1
    fi
    _cg_id=$1
    shift
    _cg_validate_id "selectable id" "$_cg_id" || return 1
    _cg_parse_choose_instance "$@" || return 1
    _cg_inst=$_CG_PARSED_INSTANCE
    _cg_validate_id "instance" "$_cg_inst" || return 1

    _cg_key=$(_cg_key_for_id "$_cg_id")
    eval "_cg_kind=\${_CG_KIND_${_cg_key}:-}"
    if [ "$_cg_kind" != "group" ]; then
        _cg_err "selectable '$_cg_id' is not a registered group selectable"
        return 1
    fi
    eval "_cg_node=\$_CG_GNODE_${_cg_key}"
    eval "_cg_adapter=\$_CG_GADAPT_${_cg_key}"
    eval "_cg_ver=\$_CG_GVER_${_cg_key}"
    eval "_cg_members=\$_CG_GMEM_${_cg_key}"
    eval "_cg_defaults=\$_CG_GDEF_${_cg_key}"

    _cg_seq=$(_cg_next_request_seq)
    _cg_advance_request_seq "$_cg_seq"
    set -- selectable choose-group "$_cg_seq" "$_cg_id" "$_cg_inst" "$_cg_node" "$_cg_adapter" "$_cg_ver"
    _cg_old_ifs=$IFS
    IFS='
'
    for _cg_m in $_cg_members; do
        set -- "$@" "$_cg_m"
    done
    IFS=$_cg_old_ifs

    _cg_exec "$@" || return 1
    if [ "$_CG_LAST_FELL_BACK" = "1" ]; then
        printf '%s\n' "$_cg_defaults"
        return 0
    fi
    if [ -z "$_CG_LAST_OUT" ]; then
        _cg_err "empty group reply from crucible-guest"
        return 1
    fi
    printf '%s\n' "$_CG_LAST_OUT"
}

# --- App-controlled randomness -----------------------------------------------

crucible_random_bytes() {
    _cg_width=8
    _cg_tag=$_CG_DEFAULT_RANDOM_TAG
    if [ $# -gt 0 ] && _cg_is_uint "$1"; then
        _cg_width=$1
        shift
        if [ $# -gt 0 ] && [ "${1#--}" = "$1" ]; then
            _cg_tag=$1
            shift
        fi
    fi
    while [ $# -gt 0 ]; do
        case "$1" in
            --width) shift; [ $# -gt 0 ] || { _cg_err "--width requires 1..=8"; return 1; }; _cg_width=$1 ;;
            --tag) shift; [ $# -gt 0 ] || { _cg_err "--tag requires stream tag"; return 1; }; _cg_tag=${1:-$_CG_DEFAULT_RANDOM_TAG} ;;
            *)
                _cg_err "unknown crucible_random_bytes option '$1'"
                return 1
                ;;
        esac
        shift
    done

    if ! _cg_is_uint "$_cg_width" || [ "$_cg_width" -lt 1 ] || [ "$_cg_width" -gt 8 ]; then
        _cg_err "random width '$_cg_width' must be in 1..=8"
        return 1
    fi

    _cg_exec get-random "$_cg_width" "$_cg_tag" || return 1
    if [ "$_CG_LAST_FELL_BACK" = "1" ]; then
        od -An -tx1 -N "$_cg_width" /dev/urandom | tr -d ' \t\n\r'
        printf '\n'
        return 0
    fi
    _cg_expected_len=$(( _cg_width * 2 ))
    if [ "${#_CG_LAST_OUT}" -ne "$_cg_expected_len" ]; then
        _cg_err "unexpected get-random hex length: '$_CG_LAST_OUT'"
        return 1
    fi
    case "$_CG_LAST_OUT" in
        *[!0-9a-fA-F]*)
            _cg_err "invalid hex from get-random: '$_CG_LAST_OUT'"
            return 1
            ;;
    esac
    _cg_to_lower "$_CG_LAST_OUT"
    printf '\n'
}

crucible_random_u64() {
    _cg_tag=$_CG_DEFAULT_RANDOM_TAG
    if [ $# -eq 1 ] && [ "${1#--}" = "$1" ]; then
        _cg_tag=$1
    else
        while [ $# -gt 0 ]; do
            case "$1" in
                --tag) shift; [ $# -gt 0 ] || { _cg_err "--tag requires stream tag"; return 1; }; _cg_tag=${1:-$_CG_DEFAULT_RANDOM_TAG} ;;
                *)
                    _cg_err "unknown crucible_random_u64 option '$1'"
                    return 1
                    ;;
            esac
            shift
        done
    fi
    _cg_hex=$(crucible_random_bytes --width 8 --tag "$_cg_tag") || return 1
    # Convert 8 little-endian hex bytes (16 hex chars) to unsigned 64-bit decimal.
    _cg_b0=${_cg_hex%??????????????}
    _cg_r=${_cg_hex#??}
    _cg_b1=${_cg_r%????????????}
    _cg_r=${_cg_r#??}
    _cg_b2=${_cg_r%??????????}
    _cg_r=${_cg_r#??}
    _cg_b3=${_cg_r%????????}
    _cg_r=${_cg_r#??}
    _cg_b4=${_cg_r%??????}
    _cg_r=${_cg_r#??}
    _cg_b5=${_cg_r%????}
    _cg_r=${_cg_r#??}
    _cg_b6=${_cg_r%??}
    _cg_b7=${_cg_r#??}
    printf '%u\n' "0x${_cg_b7}${_cg_b6}${_cg_b5}${_cg_b4}${_cg_b3}${_cg_b2}${_cg_b1}${_cg_b0}"
}
