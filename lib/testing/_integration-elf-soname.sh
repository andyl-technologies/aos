# SONAME and exported symbol checks extracted from lib/testing/_integration-elf.nix.
# Embedded via builtins.readFile after GREP_BIN export.

FAIL=0

check_soname() {
  LIB_PATH="$1"
  LIB_NAME="$2"

  if [ ! -f "$LIB_PATH" ]; then
    echo "SKIP: $LIB_NAME ($LIB_PATH not found)"
    return
  fi

  SONAME_LINE=$(readelf -d "$LIB_PATH" 2>/dev/null | "$GREP_BIN/grep" SONAME || true)
  if [ -z "$SONAME_LINE" ]; then
    echo "FAIL: $LIB_NAME has no SONAME"
    FAIL=1
    return
  fi
  echo "PASS: $LIB_NAME SONAME: $SONAME_LINE"
}

check_symbol() {
  LIB_PATH="$1"
  LIB_NAME="$2"
  SYMBOL="$3"

  if [ ! -f "$LIB_PATH" ]; then
    echo "SKIP: $LIB_NAME ($LIB_PATH not found)"
    return
  fi

  if nm -D "$LIB_PATH" 2>/dev/null | "$GREP_BIN/grep" -q " T $SYMBOL"; then
    echo "PASS: $LIB_NAME exports $SYMBOL"
  else
    echo "FAIL: $LIB_NAME missing symbol $SYMBOL"
    FAIL=1
  fi
}

finish_check() {
  LABEL="$1"
  if [ "$FAIL" -ne 0 ]; then
    echo "==> $LABEL check FAILED"
    exit 1
  fi
  echo "==> All $LABEL checks passed"
}
