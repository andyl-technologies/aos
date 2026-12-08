# Post-extraction source compatibility fixes for intermediate OpenJDK bootstrap
# builds (JDK 9-24). Invoked via $CONFIG_SHELL after unpacking and entering the
# OpenJDK source tree.
set -eu

: "${AOS_IS_DARWIN_CROSS:?}" "${AOS_MAJOR:?}"

# GCC 14 makes "ordered comparison of pointer with integer zero" a hard
# error in C++.  Fix the two occurrences in JDK 9 hotspot source.
for f in hotspot/src/share/vm/opto/lcm.cpp src/hotspot/share/opto/lcm.cpp; do
  if [ -f "$f" ]; then
    sed -i 's/narrow_oop_base() > 0/narrow_oop_base() != (address)0/' "$f"
  fi
done
for f in hotspot/src/share/vm/memory/virtualspace.cpp src/hotspot/share/gc/shared/virtualspace.cpp; do
  if [ -f "$f" ]; then
    sed -i 's/base() > 0/base() != (char*)0/' "$f"
  fi
done

# These collectors call BlockOffsetTable::block_start(), whose body
# lives in the inline header. GCC 16 no longer happens to emit an
# external copy from blockOffsetTable.cpp for callers that omit it.
for f in \
  hotspot/src/share/vm/gc/cms/parCardTableModRefBS.cpp \
  hotspot/src/share/vm/gc/shared/cardTableRS.cpp \
  src/hotspot/share/gc/cms/parCardTableModRefBS.cpp \
  src/hotspot/share/gc/shared/cardTableRS.cpp; do
  if [ -f "$f" ]; then
    case "$f" in
      hotspot/*) inlineHeader=hotspot/src/share/vm/gc/shared/blockOffsetTable.inline.hpp ;;
      src/*) inlineHeader=src/hotspot/share/gc/shared/blockOffsetTable.inline.hpp ;;
    esac
    if [ -f "$inlineHeader" ] \
      && ! grep -Fq '#include "gc/shared/blockOffsetTable.inline.hpp"' "$f"; then
      test "$(grep -Fc '#include "precompiled.hpp"' "$f")" -eq 1
      sed -i \
        '/#include "precompiled.hpp"/a #include "gc/shared/blockOffsetTable.inline.hpp"' \
        "$f"
      test "$(grep -Fc '#include "gc/shared/blockOffsetTable.inline.hpp"' "$f")" -eq 1
    fi
  fi
done

# Fix os_linux.cpp: "if (p < 0)" where p is char*
for f in hotspot/src/os/linux/vm/os_linux.cpp src/hotspot/os/linux/os_linux.cpp; do
  if [ -f "$f" ]; then
    sed -i 's/if (p < 0)/if (p == NULL)/' "$f"
  fi
done

# Extend currency date range check from 10 to 20 years (builds break
# when currency data entries exceed 10 years from build date).
for f in \
  jdk/make/src/classes/build/tools/generatecurrencydata/GenerateCurrencyData.java \
  make/jdk/src/classes/build/tools/generatecurrencydata/GenerateCurrencyData.java; do
  if [ -f "$f" ]; then
    sed -i 's/((long) 10) \* 365/((long) 20) * 365/; s/more than 10 years/more than 20 years/' "$f"
  fi
done

# Fix DependOnVariable for GNU Make 4.3+ compatibility (JDK-8237879).
# Replace $(eval -include ...) with $(if $(wildcard ...),$(eval include ...))
# This was fixed upstream in JDK 11.0.8+ but never backported to JDK 9/10.
if [ -f make/common/MakeBase.gmk ]; then
  sed -i 's/$(eval -include $(call DependOnVariableFileName, $1, $2))/$(if $(wildcard $(call DependOnVariableFileName, $1, $2)),$(eval include $(call DependOnVariableFileName, $1, $2)))/' make/common/MakeBase.gmk
fi

if [ "$AOS_IS_DARWIN_CROSS" = "1" ] && [ "$AOS_MAJOR" -eq 10 ]; then
  : "${AOS_PATCH_MEDIALIB:?}"

  # Clang treats an empty C parameter list as a zero-argument
  # prototype; the implementation and callers pass JNIEnv.
  encodingHeader=src/java.base/share/native/libjava/jni_util.h
  test "$(grep -Fc 'void initializeEncoding();' "$encodingHeader")" -eq 1
  sed -i 's/void initializeEncoding();/void initializeEncoding(JNIEnv *env);/' "$encodingHeader"

  # The dlsym result is assigned to main_fptr's two-argument
  # function pointer; use that signature in the explicit cast.
  launcherSource=src/java.base/macosx/native/libjli/java_md_macosx.c
  test "$(grep -Fc 'main_fptr = (int (*)())dlsym' "$launcherSource")" -eq 1
  sed -i 's/main_fptr = (int (\*)())dlsym/main_fptr = (int (*)(int, char **))dlsym/' "$launcherSource"

  # The printing helper takes the same JNI arguments at its
  # declaration, definition, and three call sites.
  printerSource=src/java.desktop/macosx/native/libawt_lwawt/awt/CPrinterJob.m
  test "$(grep -Fc 'createDefaultNSPrintInfo();' "$printerSource")" -eq 1
  sed -i 's/createDefaultNSPrintInfo();/createDefaultNSPrintInfo(JNIEnv* env, jstring printer);/' "$printerSource"

  # Modern Clang supplies bool in C23, C++, and Objective-C;
  # the macOS debugger's old compatibility typedef conflicts.
  debuggerHeader=src/jdk.hotspot.agent/macosx/native/libsaproc/libproc.h
  test "$(grep -Fc '#ifndef bool' "$debuggerHeader")" -eq 1
  sed -i 's/#ifndef bool/#if !defined(__cplusplus) \&\& !defined(__OBJC__) \&\& (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 202311L) \&\& !defined(bool)/' "$debuggerHeader"

  # AWT stores typed callbacks in unions through AnyFunc. Clang's
  # current C mode no longer treats AnyFunc() as an open signature;
  # cast only the four generic initializer entries explicitly.
  graphicsHeader=src/java.desktop/share/native/libawt/java2d/loops/GraphicsPrimitiveMgr.h
  test "$(grep -Fc '{FUNC}' "$graphicsHeader")" -eq 4
  sed -i 's/{FUNC}/{(AnyFunc *)(FUNC)}/g' "$graphicsHeader"

  # MediaLib loads four different function signatures through
  # one table. Use their upstream prototypes at each call site.
  mediaSource=src/java.desktop/share/native/libawt/awt/medialib/awt_ImagingLib.c
  python3 "$AOS_PATCH_MEDIALIB" "$mediaSource"
fi

if [ "$AOS_IS_DARWIN_CROSS" = "1" ] && [ "$AOS_MAJOR" -ge 11 ] && [ "$AOS_MAJOR" -le 16 ]; then
  : "${AOS_PATCH_MEDIALIB:?}"

  # Older launchers cast dlsym(main) to an unspecified signature;
  # Clang now requires the two arguments declared by main_fptr.
  launcherCount=0
  for launcherSource in \
    src/java.base/macosx/native/libjli/java_md_macosx.c \
    src/java.base/macosx/native/libjli/java_md_macosx.m; do
    if [ -f "$launcherSource" ]; then
      test "$(grep -Fc 'main_fptr = (int (*)())dlsym' "$launcherSource")" -eq 1
      sed -i 's/main_fptr = (int (\*)())dlsym/main_fptr = (int (*)(int, char **))dlsym/' "$launcherSource"
      launcherCount=$((launcherCount + 1))
    fi
  done
  test "$launcherCount" -eq 1

  # The printing helper's declaration must match its JNI
  # definition and the call sites that pass both arguments.
  printerSource=src/java.desktop/macosx/native/libawt_lwawt/awt/CPrinterJob.m
  test "$(grep -Fc 'createDefaultNSPrintInfo();' "$printerSource")" -eq 1
  sed -i 's/createDefaultNSPrintInfo();/createDefaultNSPrintInfo(JNIEnv* env, jstring printer);/' "$printerSource"

  # The AWT primitive table stores typed callbacks through a
  # generic union member. Clang's current C mode requires the
  # initializer conversion to be explicit.
  graphicsHeader=src/java.desktop/share/native/libawt/java2d/loops/GraphicsPrimitiveMgr.h
  test "$(grep -Fc '{FUNC}' "$graphicsHeader")" -eq 4
  sed -i 's/{FUNC}/{(AnyFunc *)(FUNC)}/g' "$graphicsHeader"

  # Modern Clang supplies bool in C23, C++, and Objective-C;
  # the macOS debugger's old compatibility typedef conflicts.
  debuggerHeader=src/jdk.hotspot.agent/macosx/native/libsaproc/libproc.h
  test "$(grep -Fc '#ifndef bool' "$debuggerHeader")" -eq 1
  sed -i 's/#ifndef bool/#if !defined(__cplusplus) \&\& !defined(__OBJC__) \&\& (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 202311L) \&\& !defined(bool)/' "$debuggerHeader"

  # MediaLib stores four distinct typed functions in one table.
  # Preserve each source signature at its indirect call sites.
  mediaSource=src/java.desktop/share/native/libawt/awt/medialib/awt_ImagingLib.c
  python3 "$AOS_PATCH_MEDIALIB" "$mediaSource"
fi
