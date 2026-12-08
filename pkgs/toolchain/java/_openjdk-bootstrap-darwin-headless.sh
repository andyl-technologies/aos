# Gate macOS Metal tooling probes and libosxui on ENABLE_HEADLESS_ONLY for
# intermediate OpenJDK bootstrap builds targeting Darwin.
# Invoked via $CONFIG_SHELL from the unpacked OpenJDK source root.
set -eu

: "${AOS_MAJOR:?}" "${AOS_AUTOCONF_DIR:?}"
AOS_JDK_TREE_PREFIX=${AOS_JDK_TREE_PREFIX:-}

if [ "$AOS_MAJOR" -eq 12 ]; then
  osxuiModernGuardPattern='^ifeq ($(OPENJDK_TARGET_OS), macosx)$'
  osxuiModernGuardReplacement='ifeq ($(OPENJDK_TARGET_OS)+$(ENABLE_HEADLESS_ONLY), macosx+false)'
else
  osxuiModernGuardPattern='^ifeq ($(call isTargetOs, macosx), true)$'
  osxuiModernGuardReplacement='ifeq ($(call isTargetOs, macosx)+$(ENABLE_HEADLESS_ONLY), true+false)'
fi

# AOS deliberately builds the existing headless JDK variant. The
# macOS port otherwise probes Xcode's proprietary Metal tools and
# builds libosxui even when headless-only is enabled. Gate both
# together so this feature boundary is honored without fake tools.
toolchainM4=${AOS_AUTOCONF_DIR}/toolchain.m4
if [ -f "$toolchainM4" ] \
  && grep -q '^    UTIL_LOOKUP_TOOLCHAIN_PROGS(METAL, metal)$' "$toolchainM4"; then
  sed -i \
    '/^    UTIL_LOOKUP_TOOLCHAIN_PROGS(METAL, metal)$/i\    if test "x$ENABLE_HEADLESS_ONLY" = "xfalse"; then' \
    "$toolchainM4"
  sed -i \
    '/^    UTIL_LOOKUP_TOOLCHAIN_PROGS(METALLIB, metallib)$/,/^  fi$/{
      /^  fi$/i\    fi
    }' \
    "$toolchainM4"
  grep -q '^    if test "x$ENABLE_HEADLESS_ONLY" = "xfalse"; then$' \
    "$toolchainM4"
fi

clientLibraries=
for candidate in \
  "${AOS_JDK_TREE_PREFIX}make/modules/java.desktop/lib/ClientLibraries.gmk" \
  "${AOS_JDK_TREE_PREFIX}make/modules/java.desktop/lib/Awt2dLibraries.gmk" \
  "${AOS_JDK_TREE_PREFIX}make/lib/Awt2dLibraries.gmk"; do
  if [ -f "$candidate" ] \
    && grep -Eq \
      'SetupJdkLibrary, BUILD_LIBOSXUI|SetupNativeCompilation,BUILD_LIBOSXUI' \
      "$candidate"; then
    clientLibraries=$candidate
    break
  fi
done

if [ -n "$clientLibraries" ]; then
  modernOsxui=$(grep -Fc \
    'SetupJdkLibrary, BUILD_LIBOSXUI' \
    "$clientLibraries" || true)
  legacyOsxui=$(grep -Fc \
    'SetupNativeCompilation,BUILD_LIBOSXUI' \
    "$clientLibraries" || true)
  if [ "$modernOsxui" -eq 1 ] \
    && [ "$legacyOsxui" -eq 0 ]; then
    osxuiLine=$(grep -n \
      'SetupJdkLibrary, BUILD_LIBOSXUI' \
      "$clientLibraries" | cut -d: -f1)
    osxuiGuardLine=$(head -n "$osxuiLine" "$clientLibraries" \
      | grep -n "$osxuiModernGuardPattern" \
      | tail -n 1 | cut -d: -f1)
    test -n "$osxuiGuardLine"
    sed -i \
      "${osxuiGuardLine}s|${osxuiModernGuardPattern}|${osxuiModernGuardReplacement}|" \
      "$clientLibraries"
    test "$(sed -n "${osxuiGuardLine}p" "$clientLibraries")" = \
      "$osxuiModernGuardReplacement"
  elif [ "$modernOsxui" -eq 0 ] \
    && [ "$legacyOsxui" -eq 1 ]; then
    osxuiLine=$(grep -n \
      'SetupNativeCompilation,BUILD_LIBOSXUI' \
      "$clientLibraries" | cut -d: -f1)
    osxuiGuardLine=$(head -n "$osxuiLine" "$clientLibraries" \
      | grep -n '^ifeq ($(OPENJDK_TARGET_OS), macosx)$' \
      | tail -n 1 | cut -d: -f1)
    test -n "$osxuiGuardLine"
    sed -i \
      "${osxuiGuardLine}s|^ifeq (\$(OPENJDK_TARGET_OS), macosx)$|ifeq (\$(OPENJDK_TARGET_OS)+\$(ENABLE_HEADLESS_ONLY), macosx+false)|" \
      "$clientLibraries"
    test "$(sed -n "${osxuiGuardLine}p" "$clientLibraries")" = \
      'ifeq ($(OPENJDK_TARGET_OS)+$(ENABLE_HEADLESS_ONLY), macosx+false)'
  else
    echo "OpenJDK $AOS_MAJOR has an unknown libosxui definition" >&2
    exit 1
  fi
fi
