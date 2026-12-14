# Dependency role check script extracted from tests/build/cross-platform-foundation.nix.
# Embedded via builtins.readFile after probe derivation path exports.

case ":$PATH:" in
  *":$TARGET_RUNTIME/bin:"*)
    echo "Darwin runtime dependency leaked into Linux builder PATH" >&2
    exit 1
    ;;
esac
case ":${LD_LIBRARY_PATH:-}:" in
  *":$TARGET_RUNTIME/lib:"*)
    echo "Darwin runtime dependency leaked into Linux loader path" >&2
    exit 1
    ;;
esac
case ":$C_INCLUDE_PATH:" in
  *":$TARGET_RUNTIME/include:"*) ;;
  *)
    echo "Darwin runtime headers missing from target include path" >&2
    exit 1
    ;;
esac
case ":$C_INCLUDE_PATH:" in
  *":$NATIVE_BUILD_RUNTIME/include:"*)
    echo "native build headers leaked into Darwin target include path" >&2
    exit 1
    ;;
esac
case ":$AOS_BUILD_C_INCLUDE_PATH:" in
  *":$NATIVE_BUILD_RUNTIME/include:"*) ;;
  *)
    echo "native build headers missing from build compiler include path" >&2
    exit 1
    ;;
esac
case ":$AOS_BUILD_C_INCLUDE_PATH:" in
  *":$TARGET_RUNTIME/include:"*)
    echo "Darwin target headers leaked into native build include path" >&2
    exit 1
    ;;
esac

printf '#include <probe.h>\n' | "$CC" -E -x c - >/dev/null
printf '#include <native-build-probe.h>\n' | "$CC_FOR_BUILD" -E -x c - >/dev/null

mkdir -p "$out"
printf 'PASS\n' > "$out/result"
