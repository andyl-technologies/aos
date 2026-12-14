# RPATH and dynamic linker checks extracted from lib/testing/_integration-elf.nix.
# Embedded via builtins.readFile after GREP_BIN, SED_BIN, and PKG_ROOT exports.

FAIL=0

check_rpath() {
  BINARY="$1"
  LABEL="$2"

  echo "==> Checking RPATH for $LABEL ($BINARY)"

  RPATH_LINE=$(readelf -d "$BINARY" 2>/dev/null | "$GREP_BIN/grep" -E 'RPATH|RUNPATH' || true)

  if [ -z "$RPATH_LINE" ]; then
    echo "  WARN: $LABEL has no RPATH/RUNPATH"
    return
  fi

  echo "  $RPATH_LINE"

  RPATH_VAL=$(echo "$RPATH_LINE" | "$SED_BIN/sed" 's/.*\[//' | "$SED_BIN/sed" 's/\]//')

  OLD_IFS="$IFS"
  IFS=":"
  for dir in $RPATH_VAL; do
    IFS="$OLD_IFS"

    case "$dir" in
      /usr/lib*|/lib|/lib64)
        echo "  FAIL: $LABEL has non-Nix RPATH entry: $dir"
        FAIL=1
        ;;
    esac

    if [ ! -d "$dir" ]; then
      echo "  FAIL: $LABEL RPATH directory does not exist: $dir"
      FAIL=1
    else
      echo "  OK: $dir exists"
    fi
  done
  IFS="$OLD_IFS"
}

check_interp() {
  BINARY="$1"
  LABEL="$2"

  echo "==> Checking dynamic linker for $LABEL ($BINARY)"

  INTERP_LINE=$(readelf -l "$BINARY" 2>/dev/null | "$GREP_BIN/grep" "interpreter" || true)

  if [ -z "$INTERP_LINE" ]; then
    echo "  INFO: $LABEL has no interpreter (possibly static)"
    return
  fi

  echo "  $INTERP_LINE"

  INTERP=$(echo "$INTERP_LINE" | "$SED_BIN/sed" 's/.*interpreter: //' | "$SED_BIN/sed" 's/\].*//')

  if [ -z "$INTERP" ]; then
    echo "  FAIL: could not parse interpreter path for $LABEL"
    FAIL=1
    return
  fi

  if [ -f "$INTERP" ]; then
    echo "  PASS: interpreter exists: $INTERP"
  else
    echo "  FAIL: interpreter does not exist: $INTERP"
    FAIL=1
  fi
}

check_pkg_bin() {
  CHECK_FN="$1"
  BIN_PATH="$2"
  LABEL="$3"

  if [ -f "$BIN_PATH" ]; then
    "$CHECK_FN" "$BIN_PATH" "$LABEL"
  elif [ -f "$PKG_ROOT/sbin/$LABEL" ]; then
    "$CHECK_FN" "$PKG_ROOT/sbin/$LABEL" "$LABEL"
  else
    echo "SKIP: $LABEL not found in $PKG_ROOT/bin/ or $PKG_ROOT/sbin/"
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
