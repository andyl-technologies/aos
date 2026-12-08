# Darwin cross-compilation source, autoconf, and makefile patches for
# intermediate OpenJDK bootstrap builds (JDK 9-24).
# Invoked via $CONFIG_SHELL from the unpacked OpenJDK source root.
set -eu

: "${AOS_MAJOR:?}" "${AOS_AUTOCONF_DIR:?}" "${AOS_NATIVE_MIG:?}" "${AOS_DARWIN_KRB5:?}" "${AOS_CUPS:?}"
AOS_JDK_TREE_PREFIX=${AOS_JDK_TREE_PREFIX:-}
AOS_HOTSPOT_TREE_PREFIX=${AOS_HOTSPOT_TREE_PREFIX:-}

if [ "$AOS_MAJOR" -eq 12 ]; then
  buildFlagsCpuDepAnchor='\[BUILD\], \[OPENJDK_BUILD_\]'
else
  buildFlagsCpuDepAnchor='\[BUILD\], \[OPENJDK_BUILD_\], \[BUILD_\]'
fi

# flags-cflags computes OS definitions once from the Darwin target,
# then reuses them while compiling the native Linux BuildJDK. Keep
# the upstream build/target source split and correct the build-side
# definitions before its BUILD flag set is materialized.
flagsCflags=${AOS_AUTOCONF_DIR}/flags-cflags.m4
if [ -f "$flagsCflags" ]; then
  sed -i \
    '/^  FLAGS_SETUP_CFLAGS_CPU_DEP('"$buildFlagsCpuDepAnchor"')$/i\
  if test "x$OPENJDK_BUILD_OS" = xlinux; then\
    CFLAGS_OS_DEF_JVM="-DLINUX -D_FILE_OFFSET_BITS=64"\
    CFLAGS_OS_DEF_JDK="-D_GNU_SOURCE -D_REENTRANT -D_FILE_OFFSET_BITS=64 -DLINUX"\
  else\
    AC_MSG_ERROR([AOS Darwin cross BuildJDK requires a Linux build OS])\
  fi\
' "$flagsCflags"
  test "$(grep -c 'AOS Darwin cross BuildJDK requires' "$flagsCflags")" -eq 1
else
  # JDK 10 keeps the equivalent flag setup in flags.m4.
  # Its helper is parameterized by BUILD/TARGET and already
  # derives the Linux BuildJDK definitions from
  # OPENJDK_BUILD_OS, so no target-definition override is
  # needed. Fail closed if that source contract changes.
  flagsM4=${AOS_AUTOCONF_DIR}/flags.m4
  test -f "$flagsM4"
  test "$(grep -Fc \
    'FLAGS_SETUP_COMPILER_FLAGS_FOR_JDK_HELPER([BUILD], [OPENJDK_BUILD_])' \
    "$flagsM4")" -eq 1
  test "$(grep -Fc \
    'if test "x$OPENJDK_$1_OS" = xlinux; then' \
    "$flagsM4")" -ge 1
  # These releases do not select a C++ dialect for the
  # Clang HotSpot path. Keep their pre-C++11 source in
  # the dialect used by their upstream GCC path.
  test "$(grep -Fc \
    '$2JVM_CFLAGS="[$]$2JVM_CFLAGS -flimit-debug-info"' \
    "$flagsM4")" -eq 1
  sed -i \
    '/\$2JVM_CFLAGS="\[\$\]\$2JVM_CFLAGS -flimit-debug-info"/a\    $2JVM_CFLAGS="[$]$2JVM_CFLAGS -std=gnu++98"' \
    "$flagsM4"
  test "$(grep -Fc \
    '$2JVM_CFLAGS="[$]$2JVM_CFLAGS -std=gnu++98"' \
    "$flagsM4")" -eq 1
  # JDK 9/10 still select Apple's removed libstdc++ for
  # every Clang link. Retain it for the native Linux
  # BuildJDK, but use Darwin's libc++ ABI for the target.
  test "$(grep -Fc \
    '$2JVM_LDFLAGS="[$]$2JVM_LDFLAGS -mno-omit-leaf-frame-pointer -mstack-alignment=16 -stdlib=libstdc++ -fPIC"' \
    "$flagsM4")" -eq 1
  sed -i \
    '/\$2JVM_LDFLAGS="\[\$\]\$2JVM_LDFLAGS -mno-omit-leaf-frame-pointer -mstack-alignment=16 -stdlib=libstdc++ -fPIC"/c\      if test "x$OPENJDK_$1_OS" = xmacosx; then $2JVM_LDFLAGS="[$]$2JVM_LDFLAGS -mno-omit-leaf-frame-pointer -mstack-alignment=16 -stdlib=libc++ -fPIC"; else $2JVM_LDFLAGS="[$]$2JVM_LDFLAGS -mno-omit-leaf-frame-pointer -mstack-alignment=16 -stdlib=libstdc++ -fPIC"; fi' \
    "$flagsM4"
  test "$(grep -Fc -- '-stdlib=libc++ -fPIC' "$flagsM4")" -eq 1
  test "$(grep -Fc -- '-stdlib=libstdc++ -fPIC' "$flagsM4")" -eq 1
  # Match the public SDK/runtime deployment baseline.
  # The obsolete 10.7 setting asks modern Clang for
  # crt1.10.6.o, which Apple no longer ships.
  test "$(grep -Fc 'MACOSX_VERSION_MIN=10.7.0' "$flagsM4")" -eq 1
  sed -i 's/MACOSX_VERSION_MIN=10.7.0/MACOSX_VERSION_MIN=11.0.0/' \
    "$flagsM4"
  test "$(grep -Fc 'MACOSX_VERSION_MIN=11.0.0' "$flagsM4")" -eq 1

  if [ "$AOS_MAJOR" -eq 9 ]; then
    # Older JDK 9 make logic encodes 10.x deployment versions by
    # removing dots. macOS 11 switched AvailabilityMacros to the
    # six-digit encoding used by Clang's deployment macro.
    test "$(grep -Fc -- \
      '-DMAC_OS_X_VERSION_MAX_ALLOWED=\$(subst .,,\$(MACOSX_VERSION_MIN))' \
      "$flagsM4")" -eq 1
    sed -i \
      's|\\\$(subst .,,\\\$(MACOSX_VERSION_MIN))|110000|' \
      "$flagsM4"
    test "$(grep -Fc -- \
      '-DMAC_OS_X_VERSION_MAX_ALLOWED=\$(subst .,,\$(MACOSX_VERSION_MIN))' \
      "$flagsM4")" -eq 0
    test "$(grep -Fc -- \
      '-DMAC_OS_X_VERSION_MAX_ALLOWED=110000' \
      "$flagsM4")" -eq 1
  fi
fi

# Older source archives include a generated configure script,
# but their wrapper only refreshes it inside a Mercurial checkout.
# Newer archives removed autogen.sh and their top-level configure
# generates build/.configure-support/generated-configure.sh on
# every clean build. In both layouts, ensure the cross-role flag
# fixes above are represented in the configure result.
if [ -f "${AOS_AUTOCONF_DIR}/autogen.sh" ]; then
  "$CONFIG_SHELL" "${AOS_AUTOCONF_DIR}/autogen.sh"
else
  test -f "${AOS_AUTOCONF_DIR}/configure"
  test -f "${AOS_AUTOCONF_DIR}/configure.ac"
  test ! -e build/.configure-support/generated-configure.sh
fi

# Modern Clang rejects the legacy implicit signed-to-
# unsigned narrowing in the retained HotSpot gtest.
# Keep the test enabled and make its intended all-ones
# value explicit.
alignTest=test/hotspot/gtest/utilities/test_align.cpp
if [ -f "$alignTest" ]; then
  if grep -Fq ', -1 };' "$alignTest"; then
    test "$(grep -Fc ', -1 };' "$alignTest")" -eq 1
    sed -i 's/, -1 };/, uint64_t(-1) };/' "$alignTest"
    test "$(grep -Fc ', uint64_t(-1) };' "$alignTest")" -eq 1
  else
    test "$(grep -Fc 'uint64_t(-1)' "$alignTest")" -ge 1
  fi
fi

# The serviceability agent runs MIG over XNU's source
# definition, which is not an installed SDK header.
# Consume the exact pinned copy carried by the private
# native MIG package without publishing that build tool.
saGensrc=
for candidate in \
  "${AOS_JDK_TREE_PREFIX}make/modules/jdk.hotspot.agent/Gensrc.gmk" \
  "${AOS_HOTSPOT_TREE_PREFIX}make/gensrc/Gensrc-jdk.hotspot.agent.gmk"; do
  if [ -f "$candidate" ]; then
    test -z "$saGensrc"
    saGensrc=$candidate
  fi
done
if [ -n "$saGensrc" ]; then
  expectedMigDefs=2
  sysrootMachDefs=$(grep -Fc \
    '$(SYSROOT)/usr/include/mach/mach_exc.defs' \
    "$saGensrc" || true)
  sdkrootMachDefs=$(grep -Fc \
    '$(SDKROOT)/usr/include/mach/mach_exc.defs' \
    "$saGensrc" || true)
  if [ "$sysrootMachDefs" -eq 2 ] \
    && [ "$sdkrootMachDefs" -eq 0 ]; then
    sed -i \
      's|$(SYSROOT)/usr/include/mach/mach_exc.defs|'"$AOS_NATIVE_MIG"'/share/mig/mach/mach_exc.defs|g' \
      "$saGensrc"
  elif [ "$sysrootMachDefs" -eq 0 ] \
    && [ "$sdkrootMachDefs" -eq 2 ]; then
    sed -i \
      's|$(SDKROOT)/usr/include/mach/mach_exc.defs|'"$AOS_NATIVE_MIG"'/share/mig/mach/mach_exc.defs|g' \
      "$saGensrc"
  elif [ "$sysrootMachDefs" -eq 0 ] \
    && [ "$sdkrootMachDefs" -eq 0 ]; then
    # JDK 9/10 carry this generated-source file but do
    # not invoke MIG at all. Accept that older source
    # contract only while neither a MIG command nor a
    # mach_exc input has appeared.
    ! grep -Eq '\$\(MIG\)|mach_exc\.defs' "$saGensrc"
    expectedMigDefs=0
  else
    echo "OpenJDK $AOS_MAJOR has an unknown Darwin MIG input" >&2
    exit 1
  fi
  test "$(grep -Fc \
    "$AOS_NATIVE_MIG/share/mig/mach/mach_exc.defs" \
    "$saGensrc")" -eq "$expectedMigDefs"
fi

# OpenJDK's macOS credential-cache bridge uses the
# public MIT krb5 and com_err APIs, but upstream selects
# them through Apple's legacy Kerberos umbrella. Use the
# target AOS krb5 headers and libraries on every release
# while retaining the native credential-cache bridge.
nativeCcache=${AOS_JDK_TREE_PREFIX}src/java.security.jgss/macosx/native/libosxkrb5/nativeccache.c
test "$(grep -Fc '#import <Kerberos/Kerberos.h>' \
  "$nativeCcache")" -eq 1
sed -i \
  's|#import <Kerberos/Kerberos.h>|#include <krb5.h>\n#include <com_err.h>|' \
  "$nativeCcache"
test "$(grep -Fc '#include <krb5.h>' "$nativeCcache")" -eq 1
test "$(grep -Fc '#include <com_err.h>' "$nativeCcache")" -eq 1

legacySecurityLibraries=${AOS_JDK_TREE_PREFIX}make/lib/Lib-java.security.jgss.gmk
modernSecurityLibraries=${AOS_JDK_TREE_PREFIX}make/modules/java.security.jgss/Lib.gmk
if [ -f "$legacySecurityLibraries" ] \
  && grep -Fq 'BUILD_LIBKRB5_NAME := osxkrb5' \
    "$legacySecurityLibraries"; then
  securityLibraries=$legacySecurityLibraries
  test "$(grep -Fc '    BUILD_LIBKRB5_NAME := osxkrb5' \
    "$securityLibraries")" -eq 1
  test "$(grep -Fc -- '-framework Kerberos' \
    "$securityLibraries")" -eq 1
  sed -i \
    's|-framework Kerberos|-L'"$AOS_DARWIN_KRB5"'/lib -lkrb5 -lk5crypto -lcom_err|' \
    "$securityLibraries"
else
  securityLibraries=
  for candidate in \
    "$modernSecurityLibraries" \
    "$legacySecurityLibraries"; do
    if [ -f "$candidate" ] \
      && grep -Fq 'SetupJdkLibrary, BUILD_LIBOSXKRB5' \
        "$candidate"; then
      securityLibraries=$candidate
      break
    fi
  done
  if [ -z "$securityLibraries" ]; then
    echo "OpenJDK $AOS_MAJOR has no Darwin GSS native library definition" >&2
    exit 1
  fi
  test "$(grep -Fc '        NAME := osxkrb5,' \
    "$securityLibraries")" -eq 1
  test "$(grep -Fc -- '-framework Kerberos' \
    "$securityLibraries")" -eq 1
  sed -i \
    '/SetupJdkLibrary, BUILD_LIBOSXKRB5/,/    ))/ s|-framework Kerberos|-L'"$AOS_DARWIN_KRB5"'/lib -lkrb5 -lk5crypto -lcom_err|' \
    "$securityLibraries"
fi
test "$(grep -Fc -- \
  "-L$AOS_DARWIN_KRB5/lib -lkrb5 -lk5crypto -lcom_err" \
  "$securityLibraries")" -eq 1
if grep -Fq \
  '            $(addprefix -I, $(BUILD_LIBKRB5_SRC)) \' \
  "$securityLibraries"; then
  test "$(grep -Fc \
    '            $(addprefix -I, $(BUILD_LIBKRB5_SRC)) \' \
    "$securityLibraries")" -eq 1
  sed -i \
    '/            $(addprefix -I, $(BUILD_LIBKRB5_SRC)) \\/a\            -I'"$AOS_DARWIN_KRB5"'/include \\' \
    "$securityLibraries"
elif grep -Fq '        CFLAGS := $(CFLAGS_JDKLIB),' \
  "$securityLibraries"; then
  sed -i \
    '/SetupJdkLibrary, BUILD_LIBOSXKRB5/,/    ))/ s|CFLAGS := $(CFLAGS_JDKLIB),|CFLAGS := $(CFLAGS_JDKLIB) -I'"$AOS_DARWIN_KRB5"'/include,|' \
    "$securityLibraries"
else
  sed -i \
    '/SetupJdkLibrary, BUILD_LIBOSXKRB5/,/    ))/ {
      /        OPTIMIZATION := LOW, \\/a\        CFLAGS := $(CFLAGS_JDKLIB) -I'"$AOS_DARWIN_KRB5"'/include, \\
    }' \
    "$securityLibraries"
fi
test "$(grep -Fc -- "-I$AOS_DARWIN_KRB5/include" \
  "$securityLibraries")" -eq 1

if [ "$AOS_MAJOR" -eq 12 ]; then
  # JDK 12 asks Clang to infer the Objective-C runtime libraries.
  # With its 10.9 deployment target, current Clang consequently asks
  # for Apple's source-unavailable libarclite compatibility archive.
  # The object uses the public libobjc ABI and Foundation directly, so
  # name those canonical owners instead of invoking that inference.
  baseNativeLibraries=${AOS_JDK_TREE_PREFIX}make/lib/Lib-java.base.gmk
  test -f "$baseNativeLibraries"
  test "$(grep -Fc \
    'SetupJdkLibrary, BUILD_LIBOSXSECURITY' \
    "$baseNativeLibraries")" -eq 1
  test "$(sed -n \
    '/SetupJdkLibrary, BUILD_LIBOSXSECURITY/,/    ))/p' \
    "$baseNativeLibraries" | grep -Fc \
    '            -fobjc-link-runtime,')" -eq 1
  test "$(sed -n \
    '/SetupJdkLibrary, BUILD_LIBOSXSECURITY/,/    ))/p' \
    "$baseNativeLibraries" | grep -Fc \
    '            -lobjc -framework Foundation,')" -eq 0
  sed -i \
    '/SetupJdkLibrary, BUILD_LIBOSXSECURITY/,/    ))/ s|            -fobjc-link-runtime,|            -lobjc -framework Foundation,|' \
    "$baseNativeLibraries"
  test "$(sed -n \
    '/SetupJdkLibrary, BUILD_LIBOSXSECURITY/,/    ))/p' \
    "$baseNativeLibraries" | grep -Fc \
    '            -lobjc -framework Foundation,')" -eq 1
elif [ "$AOS_MAJOR" -eq 14 ] || [ "$AOS_MAJOR" -eq 16 ]; then
  # JDK 14 and 16's osxsecurity Objective-C object catches
  # NSException but their library lists only C frameworks. Link its
  # canonical Foundation owner directly.
  baseNativeLibraries=
  for candidate in \
    "${AOS_JDK_TREE_PREFIX}make/lib/Lib-java.base.gmk" \
    "${AOS_JDK_TREE_PREFIX}make/modules/java.base/Lib.gmk"; do
    if [ -f "$candidate" ] \
      && grep -Fq 'SetupJdkLibrary, BUILD_LIBOSXSECURITY' \
        "$candidate"; then
      baseNativeLibraries=$candidate
      break
    fi
  done
  test -n "$baseNativeLibraries"
  test "$(grep -Fc \
    'SetupJdkLibrary, BUILD_LIBOSXSECURITY' \
    "$baseNativeLibraries")" -eq 1
  test "$(sed -n \
    '/SetupJdkLibrary, BUILD_LIBOSXSECURITY/,/    ))/p' \
    "$baseNativeLibraries" | grep -Fc \
    '            -framework JavaNativeFoundation \')" -eq 1
  test "$(sed -n \
    '/SetupJdkLibrary, BUILD_LIBOSXSECURITY/,/    ))/p' \
    "$baseNativeLibraries" | grep -Fc \
    '            -framework Foundation \')" -eq 0
  sed -i \
    '/SetupJdkLibrary, BUILD_LIBOSXSECURITY/,/    ))/ {
      /            -framework JavaNativeFoundation \\/a\            -framework Foundation \\
    }' \
    "$baseNativeLibraries"
  test "$(sed -n \
    '/SetupJdkLibrary, BUILD_LIBOSXSECURITY/,/    ))/p' \
    "$baseNativeLibraries" | grep -Fc \
    '            -framework Foundation \')" -eq 1
fi

# macOS always implements JAWT through libawt_lwawt;
# it deliberately does not build the Unix
# libawt_headless. Upstream nevertheless adds the Unix
# dependency when a headless image is selected.
awtLibraries=
for candidate in \
  "${AOS_JDK_TREE_PREFIX}make/modules/java.desktop/lib/AwtLibraries.gmk" \
  "${AOS_JDK_TREE_PREFIX}make/modules/java.desktop/lib/Awt2dLibraries.gmk" \
  "${AOS_JDK_TREE_PREFIX}make/lib/Awt2dLibraries.gmk"; do
  if [ -f "$candidate" ]; then
    awtLibraries=$candidate
    break
  fi
done
test -n "$awtLibraries"
if grep -Fq \
  '    $(BUILD_LIBJAWT): $(call FindLib, $(MODULE), awt_headless)' \
  "$awtLibraries"; then
  test "$(grep -Fc \
    '    $(BUILD_LIBJAWT): $(call FindLib, $(MODULE), awt_headless)' \
    "$awtLibraries")" -eq 1
  sed -i \
    '/$(BUILD_LIBJAWT): $(BUILD_LIBAWT_XAWT)/,/^  endif$/ s/^  else$/  else ifeq ($(call isTargetOs, macosx), false)/' \
    "$awtLibraries"
  test "$(grep -Fc \
    '  else ifeq ($(call isTargetOs, macosx), false)' \
    "$awtLibraries")" -eq 1
elif grep -Fq \
  '    $(BUILD_LIBJAWT): $(INSTALL_LIBRARIES_HERE)/$(LIBRARY_PREFIX)awt_headless$(SHARED_LIBRARY_SUFFIX)' \
  "$awtLibraries"; then
  test "$(grep -Fc \
    '    $(BUILD_LIBJAWT): $(INSTALL_LIBRARIES_HERE)/$(LIBRARY_PREFIX)awt_headless$(SHARED_LIBRARY_SUFFIX)' \
    "$awtLibraries")" -eq 1
  sed -i \
    's|    $(BUILD_LIBJAWT): $(INSTALL_LIBRARIES_HERE)/$(LIBRARY_PREFIX)awt_headless$(SHARED_LIBRARY_SUFFIX)|    $(BUILD_LIBJAWT): $(if $(filter macosx,$(OPENJDK_TARGET_OS)),,$(INSTALL_LIBRARIES_HERE)/$(LIBRARY_PREFIX)awt_headless$(SHARED_LIBRARY_SUFFIX))|' \
    "$awtLibraries"
  test "$(grep -Fc \
    '    $(BUILD_LIBJAWT): $(if $(filter macosx,$(OPENJDK_TARGET_OS)),,$(INSTALL_LIBRARIES_HERE)/$(LIBRARY_PREFIX)awt_headless$(SHARED_LIBRARY_SUFFIX))' \
    "$awtLibraries")" -eq 1
fi

# The macOS AWT library compiles the shared Unix CUPS
# bridge, but does not consume the configured CUPS flags.
# Keep printing enabled with the explicit target package.
awtNativeLibraries=
for candidate in \
  "${AOS_JDK_TREE_PREFIX}make/modules/java.desktop/lib/AwtLibraries.gmk" \
  "${AOS_JDK_TREE_PREFIX}make/modules/java.desktop/lib/Awt2dLibraries.gmk" \
  "${AOS_JDK_TREE_PREFIX}make/lib/Awt2dLibraries.gmk"; do
  if [ -f "$candidate" ] \
    && grep -Eq \
      '^  LIBAWT_LWAWT_CFLAGS .*=|SetupJdkLibrary, BUILD_LIBAWT_LWAWT' \
      "$candidate"; then
    awtNativeLibraries=$candidate
    break
  fi
done
test -n "$awtNativeLibraries"
if grep -Fq '  LIBAWT_LWAWT_CFLAGS := \' \
  "$awtNativeLibraries"; then
  test "$(grep -Fc '  LIBAWT_LWAWT_CFLAGS := \' \
    "$awtNativeLibraries")" -eq 1
  if ! grep -Fq '      -I'"$AOS_CUPS"'/include \' \
    "$awtNativeLibraries"; then
    sed -i \
      '/^  LIBAWT_LWAWT_CFLAGS := \\$/a\      -I'"$AOS_CUPS"'/include \\' \
      "$awtNativeLibraries"
  fi
  test "$(grep -Fc '      -I'"$AOS_CUPS"'/include \' \
    "$awtNativeLibraries")" -eq 1
elif grep -Eq '^  LIBAWT_LWAWT_CFLAGS .*=' \
  "$awtNativeLibraries"; then
  if ! grep -Eq \
    '^  LIBAWT_LWAWT_CFLAGS .*=.*\$\(CUPS_CFLAGS\)' \
    "$awtNativeLibraries"; then
    sed -i \
      '/^  LIBAWT_LWAWT_CFLAGS .*=/ s|$| $(CUPS_CFLAGS)|' \
      "$awtNativeLibraries"
  fi
  test "$(grep -Ec \
    '^  LIBAWT_LWAWT_CFLAGS .*=.*\$\(CUPS_CFLAGS\)' \
    "$awtNativeLibraries")" -eq 1
else
  # JDK 23/24 inline all libawt_lwawt flags in the
  # SetupJdkLibrary call and have no intermediate flag
  # variable. Add the configured target CUPS include
  # flags to that exact library only.
  test "$(grep -Fc \
    '      EXTRA_HEADER_DIRS := $(LIBAWT_LWAWT_EXTRA_HEADER_DIRS), \' \
    "$awtNativeLibraries")" -eq 1
  sed -i \
    '/SetupJdkLibrary, BUILD_LIBAWT_LWAWT/,/^  ))/ {
      /EXTRA_HEADER_DIRS := $(LIBAWT_LWAWT_EXTRA_HEADER_DIRS), \\/a\      CFLAGS := $(CUPS_CFLAGS), \\
    }' \
    "$awtNativeLibraries"
  test "$(grep -Fc \
    '      CFLAGS := $(CUPS_CFLAGS), \' \
    "$awtNativeLibraries")" -eq 1
fi

# JDK 23/24 retained an obsolete ExceptionHandling
# framework link despite using only Foundation's
# NSSetUncaughtExceptionHandler. Do not require the
# unrelated legacy framework when no native source
# consumes its header or NSExceptionHandler class.
if grep -Fq \
  'SetupJdkLibrary, BUILD_LIBAWT_LWAWT' \
  "$awtNativeLibraries" \
  && grep -Fq -- '-framework ExceptionHandling' \
    "$awtNativeLibraries"; then
  test "$(grep -Fc -- '-framework ExceptionHandling' \
    "$awtNativeLibraries")" -eq 1
  if grep -REq \
    '<ExceptionHandling/|NSExceptionHandler' \
    "${AOS_JDK_TREE_PREFIX}src/java.desktop/macosx/native"; then
    echo "OpenJDK $AOS_MAJOR consumes ExceptionHandling APIs" >&2
    exit 1
  fi
  sed -i \
    '/SetupJdkLibrary, BUILD_LIBAWT_LWAWT/,/^  ))/ {
      /-framework ExceptionHandling/d
    }' \
    "$awtNativeLibraries"
  test "$(grep -Fc -- '-framework ExceptionHandling' \
    "$awtNativeLibraries")" -eq 0
fi

# These sources use public IOKit pixel encodings and
# Blocks runtime macros directly. Include their
# canonical headers instead of relying on umbrella
# side effects from a full proprietary SDK.
graphicsDevice=${AOS_JDK_TREE_PREFIX}src/java.desktop/macosx/native/libawt_lwawt/awt/CGraphicsDevice.m
if ! grep -Fq \
  '#import <IOKit/graphics/IOGraphicsTypes.h>' \
  "$graphicsDevice"; then
  test "$(grep -Fc '#import "ThreadUtilities.h"' \
    "$graphicsDevice")" -eq 1
  sed -i \
    '/#import "ThreadUtilities.h"/a\#import <IOKit/graphics/IOGraphicsTypes.h>' \
    "$graphicsDevice"
fi
test "$(grep -Fc \
  '#import <IOKit/graphics/IOGraphicsTypes.h>' \
  "$graphicsDevice")" -eq 1

threadUtilities=${AOS_JDK_TREE_PREFIX}src/java.desktop/macosx/native/libosxapp/ThreadUtilities.m
if ! grep -Fq '#include <Block.h>' "$threadUtilities"; then
  test "$(grep -Fc '#import <objc/message.h>' \
    "$threadUtilities")" -eq 1
  sed -i \
    '/#import <objc\/message.h>/a\#include <Block.h>' \
    "$threadUtilities"
fi
test "$(grep -Fc '#include <Block.h>' \
  "$threadUtilities")" -eq 1

# Backport the OpenJDK 20 compatibility definition.
# Some Darwin headers can include
# netinet/in.h before this source enables RFC 3542,
# leaving the public IPV6_DONTFRAG value hidden behind
# the header guard. Retain the socket option on those
# SDKs instead of disabling IPv6 fragmentation support.
socketOptions=${AOS_JDK_TREE_PREFIX}src/jdk.net/macosx/native/libextnet/MacOSXSocketOptions.c
if [ -f "$socketOptions" ] \
  && grep -Fq 'IPV6_DONTFRAG' "$socketOptions" \
  && ! grep -Fq '#ifndef IPV6_DONTFRAG' "$socketOptions"; then
  test "$(grep -Fc 'IPV6_DONTFRAG' "$socketOptions")" -eq 3
  test "$(grep -Fc '#ifndef IP_DONTFRAG' "$socketOptions")" -eq 1
  sed -i \
    '/#ifndef IP_DONTFRAG/,/#endif/{
  /#endif/a\
  #ifndef IPV6_DONTFRAG\
  #define IPV6_DONTFRAG           62\
  #endif
}' "$socketOptions"
  test "$(grep -Fc '#ifndef IPV6_DONTFRAG' \
    "$socketOptions")" -eq 1
  test "$(grep -Fc '#define IPV6_DONTFRAG           62' \
    "$socketOptions")" -eq 1
fi

# Backport JDK-8257148 to source releases which still
# probe for macOS 10.6. The supported Darwin deployment
# baseline is 11.0, where press-and-hold is always
# available, so retain that feature while removing the
# obsolete JRSCopyOSVersion dependency exactly as
# upstream did.
osVersion=${AOS_JDK_TREE_PREFIX}src/java.desktop/macosx/native/libawt_lwawt/awt/OSVersion.m
if [ -f "$osVersion" ]; then
  awtView=${AOS_JDK_TREE_PREFIX}src/java.desktop/macosx/native/libawt_lwawt/awt/AWTView.m
  test "$(grep -Fc '#import "OSVersion.h"' \
    "$awtView")" -eq 1
  test "$(grep -Fc \
    '    shouldUsePressAndHold = !isSnowLeopardOrLower();' \
    "$awtView")" -eq 1
  sed -i \
    -e '/#import "OSVersion.h"/d' \
    -e '/static BOOL shouldUsePressAndHold()/,/^}/c\static BOOL shouldUsePressAndHold() {\n    return YES;\n}' \
    "$awtView"
  test "$(grep -Fc 'static BOOL shouldUsePressAndHold() {' \
    "$awtView")" -eq 1
  test "$(sed -n \
    '/static BOOL shouldUsePressAndHold()/,/^}/p' \
    "$awtView" | grep -Fc '    return YES;')" -eq 1
  ! grep -Fq 'isSnowLeopardOrLower' "$awtView"

  rm -f \
    "${AOS_JDK_TREE_PREFIX}src/java.desktop/macosx/native/libawt_lwawt/awt/OSVersion.h" \
    "$osVersion"
  test ! -e "$osVersion"
fi

# The macOS library lists the obsolete
# ExceptionHandling framework even though no native
# source consumes that framework's API. Modern public
# SDKs no longer ship it. Remove only the unused link
# input, and fail closed if a release starts using the
# API or changes the library definitions.
if grep -R -Eq \
  'NSExceptionHandler|ExceptionHandling/' \
  "${AOS_JDK_TREE_PREFIX}src/java.desktop/macosx/native"; then
  echo "OpenJDK $AOS_MAJOR consumes the ExceptionHandling API" >&2
  exit 1
fi
for candidate in \
  "${AOS_JDK_TREE_PREFIX}make/lib/Awt2dLibraries.gmk" \
  "${AOS_JDK_TREE_PREFIX}make/lib/Lib-java.desktop.gmk" \
  "${AOS_JDK_TREE_PREFIX}make/lib/PlatformLibraries.gmk" \
  "${AOS_JDK_TREE_PREFIX}make/modules/java.desktop/Lib.gmk" \
  "${AOS_JDK_TREE_PREFIX}make/modules/java.desktop/lib/Awt2dLibraries.gmk" \
  "${AOS_JDK_TREE_PREFIX}make/modules/java.desktop/lib/ClientLibraries.gmk"; do
  if [ -f "$candidate" ]; then
    candidateLinks=$(grep -Fc -- \
      '-framework ExceptionHandling' "$candidate" || true)
    if [ "$candidateLinks" -gt 0 ]; then
      sed -i \
        '/-framework ExceptionHandling/d' \
        "$candidate"
    fi
  fi
done
# Some maintained releases already removed the stale
# link input. The source API scan above is the contract:
# an absent framework is valid only while no source
# consumes it, and any remaining link is removed below.
for frameworkRoot in \
  "${AOS_JDK_TREE_PREFIX}make/lib" "${AOS_JDK_TREE_PREFIX}make/modules/java.desktop"; do
  if [ -d "$frameworkRoot" ]; then
    ! grep -R -q -- '-framework ExceptionHandling' \
      "$frameworkRoot"
  fi
done

# Apple's linker historically supported `ld -r` for a
# partial Mach-O link. LLVM's ld64 does not implement
# that mode. These two results are immediately copied
# and consumed as .a files, so create real archives
# from the same complete object sets instead.
if [ "$AOS_MAJOR" -eq 12 ] || [ "$AOS_MAJOR" -eq 13 ]; then
  packConstants=${AOS_JDK_TREE_PREFIX}src/jdk.pack/share/native/common-unpack/constants.h
  test "$(grep -Fc \
    'AO_UNUSED_MBZ             = (int)((~0U)<<13),' \
    "$packConstants")" -eq 1
  sed -i \
    's/AO_UNUSED_MBZ             = (int)((~0U)<<13),/AO_UNUSED_MBZ             = ~((1 << 13) - 1),/' \
    "$packConstants"
fi

# The pack200 option mask intentionally selects every
# bit above bit 12. Releases through JDK 11 retain a
# signed negative shift that modern Clang correctly
# rejects as a non-constant expression. Spell the same
# mask as the complement of its low bits whenever that
# source is present.
packConstants=${AOS_JDK_TREE_PREFIX}src/jdk.pack/share/native/common-unpack/constants.h
if [ -f "$packConstants" ]; then
  oldPackMask=$(grep -Fc \
    'AO_UNUSED_MBZ             = (-1)<<13,' \
    "$packConstants" || true)
  newPackMask=$(grep -Fc \
    'AO_UNUSED_MBZ             = ~((1 << 13) - 1),' \
    "$packConstants" || true)
  if [ "$oldPackMask" -eq 1 ] \
    && [ "$newPackMask" -eq 0 ]; then
    sed -i \
      's/AO_UNUSED_MBZ             = (-1)<<13,/AO_UNUSED_MBZ             = ~((1 << 13) - 1),/' \
      "$packConstants"
  elif [ "$oldPackMask" -ne 0 ] \
    || [ "$newPackMask" -ne 1 ]; then
    echo "OpenJDK $AOS_MAJOR has an unknown pack200 option mask" >&2
    exit 1
  fi
  test "$(grep -Fc \
    'AO_UNUSED_MBZ             = ~((1 << 13) - 1),' \
    "$packConstants")" -eq 1
fi

if [ "$AOS_MAJOR" -le 10 ]; then
  coreLibraries=${AOS_JDK_TREE_PREFIX}make/lib/CoreLibraries.gmk
  test "$(grep -Fc 'SetupNativeCompilation,BUILD_LIBFDLIBM_MAC' \
    "$coreLibraries")" -eq 1
  test "$(grep -Fc 'SetupNativeCompilation,BUILD_LIBJLI_STATIC' \
    "$coreLibraries")" -ge 2
  test "$(grep -Fc 'LDFLAGS := -nostdlib -r -arch x86_64,' \
    "$coreLibraries")" -eq 1
  test "$(grep -Fc 'LDFLAGS := -nostdlib -r,' \
    "$coreLibraries")" -eq 1

  sed -i \
    '/SetupNativeCompilation,BUILD_LIBFDLIBM_MAC/,/^  ))/{
      s/LIBRARY := fdlibm,/STATIC_LIBRARY := fdlibm,/
      /LDFLAGS := -nostdlib -r -arch x86_64,/d
    }' "$coreLibraries"
  sed -i \
    '/else ifeq ($(OPENJDK_TARGET_OS), macosx)/,/else ifeq ($(OPENJDK_TARGET_OS), aix)/{
      /SetupNativeCompilation,BUILD_LIBJLI_STATIC/,/^  ))/{
        s/LIBRARY := jli_static,/STATIC_LIBRARY := jli_static,/
        s|OUTPUT_DIR := $(SUPPORT_OUTPUTDIR)/native/$(MODULE),|OUTPUT_DIR := $(SUPPORT_OUTPUTDIR)/native/$(MODULE)/libjli_static,|
        /LDFLAGS := -nostdlib -r,/d
      }
    }' "$coreLibraries"
  test "$(grep -Fc 'LDFLAGS := -nostdlib -r' \
    "$coreLibraries")" -eq 0
  test "$(grep -Fc 'STATIC_LIBRARY := fdlibm,' \
    "$coreLibraries")" -ge 2
  test "$(grep -Fc 'STATIC_LIBRARY := jli_static,' \
    "$coreLibraries")" -ge 3
fi

# OpenJDK generates its C++ precompiled header with CC plus
# `-x c++-header`. AOS intentionally gives the CXX wrapper the
# target libc++ isolation flags, so select that equivalent driver
# role instead of falling through into native LLVM's libc++.
if [ -f make/common/native/CompileFile.gmk ]; then
  pchGmk=make/common/native/CompileFile.gmk
  sed -i \
    's/$1_PCH_COMMAND := $$($1_CC)/$1_PCH_COMMAND := $$($1_CXX)/' \
    "$pchGmk"
  grep -q '^        $1_PCH_COMMAND := $$($1_CXX)' "$pchGmk"
else
  pchGmk=make/common/NativeCompilation.gmk
  test "$(grep -Fc \
    '$$($1_CC) $$($1_CFLAGS) $$($1_EXTRA_CFLAGS) $$($1_SYSROOT_CFLAGS)' \
    "$pchGmk")" -eq 1
  sed -i \
    's/$$($1_CC) $$($1_CFLAGS) $$($1_EXTRA_CFLAGS) $$($1_SYSROOT_CFLAGS)/$$($1_CXX) $$($1_CFLAGS) $$($1_EXTRA_CFLAGS) $$($1_SYSROOT_CFLAGS)/' \
    "$pchGmk"
  test "$(grep -Fc \
    '$$($1_CXX) $$($1_CFLAGS) $$($1_EXTRA_CFLAGS) $$($1_SYSROOT_CFLAGS)' \
    "$pchGmk")" -eq 1
fi
