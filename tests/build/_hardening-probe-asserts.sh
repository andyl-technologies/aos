# Shared POSIX shell assertion helpers for hardening compile-and-inspect probes.
fail() {
  echo "FAIL: $1"
  exit 1
}

assert_pie() {
  readelf -h ./probe | grep -q 'Type:.*DYN' || fail "expected PIE (ET_DYN)"
  echo "ok: PIE"
}

assert_not_pie() {
  readelf -h ./probe | grep -q 'Type:.*EXEC' || fail "expected non-PIE (ET_EXEC)"
  echo "ok: non-PIE"
}

assert_relro() {
  readelf -l ./probe | grep -q 'GNU_RELRO' || fail "expected GNU_RELRO segment"
  echo "ok: RELRO"
}

assert_bindnow() {
  readelf -d ./probe | grep -Eq 'BIND_NOW|Flags:.*NOW' || fail "expected BIND_NOW"
  echo "ok: BIND_NOW"
}

assert_noexecstack() {
  line=$(readelf -l ./probe | grep 'GNU_STACK' || true)
  [ -n "$line" ] || fail "no GNU_STACK segment"
  if echo "$line" | grep -q 'RWE'; then fail "executable stack"; fi
  echo "ok: noexecstack"
}

assert_ssp() {
  objdump -d ./probe | grep -q '__stack_chk_fail' || fail "expected stack protector"
  echo "ok: SSP"
}

assert_no_ssp() {
  if objdump -d ./probe | grep -q '__stack_chk_fail'; then
    fail "unexpected stack protector"
  fi
  echo "ok: no SSP"
}

assert_fortify() {
  objdump -d ./probe | grep -q '_chk' || fail "expected a fortified (__*_chk) call"
  echo "ok: Fortify"
}
