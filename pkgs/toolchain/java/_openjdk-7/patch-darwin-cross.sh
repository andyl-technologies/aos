# Darwin Canadian-cross post-extraction patches for OpenJDK 7 target sources
# and makefiles. Runs after patch-host-toolchain.sh so openjdk-boot remains
# the native Linux BuildJDK while openjdk targets Darwin.
# Invoked via $CONFIG_SHELL with AOS_* environment variables.
set -eu

: "${AOS_JNF_FRAMEWORKS:?}" "${AOS_KRB5:?}" "${AOS_TARGET_CC:?}" "${AOS_XORG_STUBS_FOR_BUILD:?}"

# openjdk-boot is a Linux BuildJDK. Its launchers and headless
# native libraries must use the native X11 publication, while
# the final openjdk tree keeps the Darwin target stubs above.
boot_defs=openjdk-boot/jdk/make/common/Defs-linux.gmk
test -f "$boot_defs"
{
  echo 'OPENWIN_HOME = '"$AOS_XORG_STUBS_FOR_BUILD"''
  echo 'override OPENWIN_LIB = '"$AOS_XORG_STUBS_FOR_BUILD"'/lib'
} >> "$boot_defs"

# HotSpot otherwise selects its makefile from the Linux builder's
# uname. Select the pinned BSD/Darwin port only for the final
# target VM; openjdk-boot remains the native Linux BuildJDK.
target_hotspot_rules=openjdk/make/hotspot-rules.gmk
test -f "$target_hotspot_rules"
test "$(grep -Fxc \
  'HOTSPOT_BUILD_ARGUMENTS += BUILD_FLAVOR=$(BUILD_FLAVOR)' \
  "$target_hotspot_rules")" = 1
sed -i \
  '/^HOTSPOT_BUILD_ARGUMENTS += BUILD_FLAVOR=/a HOTSPOT_BUILD_ARGUMENTS += OS=bsd' \
  "$target_hotspot_rules"
sed -i \
  '/^HOTSPOT_BUILD_ARGUMENTS += OS=bsd/a HOTSPOT_BUILD_ARGUMENTS += OS_VENDOR=Darwin' \
  "$target_hotspot_rules"

# The Darwin serviceability agent is a real
# JavaNativeFoundation consumer. Build and link it against the
# pinned source-built framework and retain an image-relative
# runtime path to the framework bundled below.
mkdir -p openjdk-target-java-headers/JavaVM
ln -s ../openjdk/jdk/src/share/javavm/export/jni.h \
  openjdk-target-java-headers/jni.h
ln -s ../openjdk/jdk/src/macosx/javavm/export/jni_md.h \
  openjdk-target-java-headers/jni_md.h
ln -s ../jni.h openjdk-target-java-headers/JavaVM/jni.h
ln -s ../jni_md.h openjdk-target-java-headers/JavaVM/jni_md.h
target_saproc_make=openjdk/hotspot/make/bsd/makefiles/saproc.make
test -f "$target_saproc_make"
test "$(grep -Fxc \
  '    SALIBS = -g -framework Foundation -F/System/Library/Frameworks/JavaVM.framework/Frameworks -framework JavaNativeFoundation -framework Security -framework CoreFoundation' \
  "$target_saproc_make")" = 1
sed -i \
  's|^    SALIBS = -g |    SALIBS = -I$(GAMMADIR)/../../openjdk-target-java-headers -F'"$AOS_JNF_FRAMEWORKS"' -Wl,-rpath,@loader_path/.. -g |' \
  "$target_saproc_make"

# The ordinary osxapp library is also a complete
# JavaNativeFoundation consumer. Its legacy makefile assumes
# Xcode's ambient framework search path for both headers and
# the final link; publish the source-built target framework
# explicitly instead.
target_jdk_osxapp_make=openjdk/jdk/make/sun/osxapp/Makefile
test -f "$target_jdk_osxapp_make"
test "$(grep -Ec \
  '^[[:space:]]+-framework JavaNativeFoundation \\$' \
  "$target_jdk_osxapp_make")" = 1
test "$(grep -Fxc 'CPPFLAGS += \' \
  "$target_jdk_osxapp_make")" = 1
# ExceptionHandling was an ambient, link-only Xcode
# dependency: none of the four pinned osxapp translation units
# includes or references its API, and it is no longer a public
# framework. Keep every active framework while dropping only
# that unused legacy load command.
test "$(grep -Ec \
  '^[[:space:]]+-framework ExceptionHandling \\$' \
  "$target_jdk_osxapp_make")" = 1
sed -i \
  -e '/^CPPFLAGS += \\$/a\        -F'"$AOS_JNF_FRAMEWORKS"' \\' \
  -e '/^[[:space:]]*-framework JavaNativeFoundation \\$/i\	-F'"$AOS_JNF_FRAMEWORKS"' \\' \
  -e '/^[[:space:]]*-framework ExceptionHandling \\$/d' \
  "$target_jdk_osxapp_make"
test "$(grep -Fxc \
  '        -F'"$AOS_JNF_FRAMEWORKS"' \' \
  "$target_jdk_osxapp_make")" = 1
test "$(grep -Ec \
  '^[[:space:]]+-F'"$AOS_JNF_FRAMEWORKS"' \\$' \
  "$target_jdk_osxapp_make")" = 2
test "$(grep -Fc 'ExceptionHandling' \
  "$target_jdk_osxapp_make")" = 0

# libawt is a separate JavaNativeFoundation consumer. Its
# framework list likewise assumes Xcode's ambient search path,
# so publish the same source-built target framework to its final
# link without changing the ordinary native build.
target_jdk_awt_make=openjdk/jdk/make/sun/awt/Makefile
test -f "$target_jdk_awt_make"
test "$(grep -Ec \
  '^[[:space:]]+-framework JavaNativeFoundation \\$' \
  "$target_jdk_awt_make")" = 1
test "$(grep -Fc ''"$AOS_JNF_FRAMEWORKS"'' \
  "$target_jdk_awt_make")" = 0
sed -i \
  '/^[[:space:]]*-framework JavaNativeFoundation \\$/i\    -F'"$AOS_JNF_FRAMEWORKS"' \\' \
  "$target_jdk_awt_make"
test "$(grep -Fxc \
  '    -F'"$AOS_JNF_FRAMEWORKS"' \' \
  "$target_jdk_awt_make")" = 1

# The macOS lightweight AWT owns the Cocoa peer and must not
# compile the Solaris X11 peer classes selected through the
# broad sun/awt source root. Its native library is another real
# JavaNativeFoundation consumer, installed one directory below
# the bundled framework. Keep the complete Cocoa implementation,
# prune only the foreign X11 package, and publish the framework
# search path plus image-relative runtime path explicitly.
target_jdk_lwawt_make=openjdk/jdk/make/sun/lwawt/Makefile
test -f "$target_jdk_lwawt_make"
test "$(grep -Fxc \
  'AUTO_FILES_JAVA_DIRS = sun/awt sun/font sun/lwawt sun/lwawt/macosx sun/java2d sun/java2d/opengl com/apple/eawt' \
  "$target_jdk_lwawt_make")" = 1
test "$(grep -Ec \
  '^[[:space:]]+-framework JavaNativeFoundation \\$' \
  "$target_jdk_lwawt_make")" = 1
test "$(grep -Ec \
  '^[[:space:]]+-framework ExceptionHandling \\$' \
  "$target_jdk_lwawt_make")" = 1
test "$(grep -Fc ''"$AOS_JNF_FRAMEWORKS"'' \
  "$target_jdk_lwawt_make")" = 0
sed -i \
  -e '/^AUTO_FILES_JAVA_DIRS = /a AUTO_JAVA_PRUNE += X11' \
  -e '/^CPPFLAGS += \\$/a\        -F'"$AOS_JNF_FRAMEWORKS"' \\' \
  -e '/^[[:space:]]*-framework JavaNativeFoundation \\$/i\        -F'"$AOS_JNF_FRAMEWORKS"' -Wl,-rpath,@loader_path/.. \\' \
  -e '/^[[:space:]]*-framework ExceptionHandling \\$/d' \
  "$target_jdk_lwawt_make"
test "$(grep -Fxc 'AUTO_JAVA_PRUNE += X11' \
  "$target_jdk_lwawt_make")" = 1
test "$(grep -Fc ''"$AOS_JNF_FRAMEWORKS"'' \
  "$target_jdk_lwawt_make")" = 2
test "$(grep -Fc 'ExceptionHandling' \
  "$target_jdk_lwawt_make")" = 0

# CGraphicsDevice consumes the public IOGraphics pixel-format
# constants, but the pinned source relied on an old umbrella
# header to publish them indirectly. Include their canonical
# owning header explicitly for the target translation unit.
target_jdk_graphics_device=openjdk/jdk/src/macosx/native/sun/awt/CGraphicsDevice.m
test "$(grep -Fxc '#import "LWCToolkit.h"' \
  "$target_jdk_graphics_device")" = 1
test "$(grep -Fxc '#include <IOKit/graphics/IOGraphicsTypes.h>' \
  "$target_jdk_graphics_device")" = 0
sed -i \
  's@^#import "LWCToolkit.h"$@#import "LWCToolkit.h"\n#include <IOKit/graphics/IOGraphicsTypes.h>@' \
  "$target_jdk_graphics_device"

# GNU javah omits private static-final fields from generated JNI
# headers, while the pinned Cocoa event bridge shares their exact
# Java values with native code. Restore only those generated names
# in the native target source; the Java API and notification paths
# remain unchanged.
target_jdk_app_delegate=openjdk/jdk/src/macosx/native/sun/awt/ApplicationDelegate.m
target_jdk_app_events=openjdk/jdk/src/macosx/classes/com/apple/eawt/_AppEventHandler.java
for constant_value in \
  'NOTIFY_ABOUT 1' \
  'NOTIFY_PREFS 2' \
  'NOTIFY_OPEN_APP 3' \
  'NOTIFY_REOPEN_APP 4' \
  'NOTIFY_QUIT 5' \
  'NOTIFY_SHUTDOWN 6' \
  'NOTIFY_ACTIVE_APP_GAINED 7' \
  'NOTIFY_ACTIVE_APP_LOST 8' \
  'NOTIFY_APP_HIDDEN 9' \
  'NOTIFY_APP_SHOWN 10' \
  'NOTIFY_USER_SESSION_ACTIVE 11' \
  'NOTIFY_USER_SESSION_INACTIVE 12' \
  'NOTIFY_SCREEN_SLEEP 13' \
  'NOTIFY_SCREEN_WAKE 14' \
  'NOTIFY_SYSTEM_SLEEP 15' \
  'NOTIFY_SYSTEM_WAKE 16' \
  'REGISTER_USER_SESSION 1' \
  'REGISTER_SCREEN_SLEEP 2' \
  'REGISTER_SYSTEM_SLEEP 3'; do
  constant="${constant_value% *}"
  value="${constant_value#* }"
  test "$(grep -Fxc \
    "    private static final int $constant = $value;" \
    "$target_jdk_app_events")" = 1
done
target_jdk_menu_events=openjdk/jdk/src/macosx/classes/com/apple/eawt/_AppMenuBarHandler.java
for constant_value in 'MENU_ABOUT 1' 'MENU_PREFS 2'; do
  constant="${constant_value% *}"
  value="${constant_value#* }"
  test "$(grep -Fxc \
    "    private static final int $constant = $value;" \
    "$target_jdk_menu_events")" = 1
done
test "$(grep -Fxc '#import "com_apple_eawt__AppEventHandler.h"' \
  "$target_jdk_app_delegate")" = 1
test "$(grep -Fc \
  'com_apple_eawt__AppEventHandler_NOTIFY_ABOUT' \
  "$target_jdk_app_delegate")" = 1
sed -i \
  '/^#import "com_apple_eawt__AppEventHandler.h"$/a\
#ifndef com_apple_eawt__AppEventHandler_NOTIFY_ABOUT\
#define com_apple_eawt__AppEventHandler_NOTIFY_ABOUT 1L\
#define com_apple_eawt__AppEventHandler_NOTIFY_PREFS 2L\
#define com_apple_eawt__AppEventHandler_NOTIFY_OPEN_APP 3L\
#define com_apple_eawt__AppEventHandler_NOTIFY_REOPEN_APP 4L\
#define com_apple_eawt__AppEventHandler_NOTIFY_QUIT 5L\
#define com_apple_eawt__AppEventHandler_NOTIFY_SHUTDOWN 6L\
#define com_apple_eawt__AppEventHandler_NOTIFY_ACTIVE_APP_GAINED 7L\
#define com_apple_eawt__AppEventHandler_NOTIFY_ACTIVE_APP_LOST 8L\
#define com_apple_eawt__AppEventHandler_NOTIFY_APP_HIDDEN 9L\
#define com_apple_eawt__AppEventHandler_NOTIFY_APP_SHOWN 10L\
#define com_apple_eawt__AppEventHandler_NOTIFY_USER_SESSION_ACTIVE 11L\
#define com_apple_eawt__AppEventHandler_NOTIFY_USER_SESSION_INACTIVE 12L\
#define com_apple_eawt__AppEventHandler_NOTIFY_SCREEN_SLEEP 13L\
#define com_apple_eawt__AppEventHandler_NOTIFY_SCREEN_WAKE 14L\
#define com_apple_eawt__AppEventHandler_NOTIFY_SYSTEM_SLEEP 15L\
#define com_apple_eawt__AppEventHandler_NOTIFY_SYSTEM_WAKE 16L\
#define com_apple_eawt__AppEventHandler_REGISTER_USER_SESSION 1L\
#define com_apple_eawt__AppEventHandler_REGISTER_SCREEN_SLEEP 2L\
#define com_apple_eawt__AppEventHandler_REGISTER_SYSTEM_SLEEP 3L\
#define com_apple_eawt__AppMenuBarHandler_MENU_ABOUT 1L\
#define com_apple_eawt__AppMenuBarHandler_MENU_PREFS 2L\
#endif' \
  "$target_jdk_app_delegate"
test "$(grep -Fc \
  '#define com_apple_eawt__AppEventHandler_NOTIFY_ABOUT 1L' \
  "$target_jdk_app_delegate")" = 1
test "$(grep -Fc \
  '#define com_apple_eawt__AppEventHandler_REGISTER_SYSTEM_SLEEP 3L' \
  "$target_jdk_app_delegate")" = 1
test "$(grep -Fc \
  '#define com_apple_eawt__AppMenuBarHandler_MENU_PREFS 2L' \
  "$target_jdk_app_delegate")" = 1

# Backport JDK-8257148 for the supported Darwin baseline.
# Press-and-hold is always available after Snow Leopard and the
# obsolete grow-box implementation is never selected, so retain
# those exact outcomes without the removed JRSCopyOSVersion API.
target_jdk_awt_view=openjdk/jdk/src/macosx/native/sun/awt/AWTView.m
test "$(grep -Fxc '#import "OSVersion.h"' \
  "$target_jdk_awt_view")" = 1
test "$(grep -Fc \
  '    shouldUsePressAndHold = !isSnowLeopardOrLower();' \
  "$target_jdk_awt_view")" = 1
sed -i \
  -e '/#import "OSVersion.h"/d' \
  -e '/static BOOL shouldUsePressAndHold()/,/^}/c\static BOOL shouldUsePressAndHold() {\n    return YES;\n}' \
  "$target_jdk_awt_view"
test "$(sed -n \
  '/static BOOL shouldUsePressAndHold()/,/^}/p' \
  "$target_jdk_awt_view" | grep -Fc '    return YES;')" = 1
! grep -Fq 'isSnowLeopardOrLower' "$target_jdk_awt_view"

target_jdk_awt_window=openjdk/jdk/src/macosx/native/sun/awt/AWTWindow.m
test "$(grep -Fxc '#import "OSVersion.h"' \
  "$target_jdk_awt_window")" = 1
test "$(grep -Fxc \
  '    return isSnowLeopardOrLower() && IS(self.styleBits, RESIZABLE);' \
  "$target_jdk_awt_window")" = 1
sed -i \
  -e '/#import "OSVersion.h"/d' \
  -e 's/    return isSnowLeopardOrLower() && IS(self.styleBits, RESIZABLE);/    return NO;/' \
  "$target_jdk_awt_window"
test "$(sed -n \
  '/- (BOOL) shouldShowGrowBox {/,/^}/p' \
  "$target_jdk_awt_window" | grep -Fxc '    return NO;')" = 1
! grep -Fq 'isSnowLeopardOrLower' "$target_jdk_awt_window"

target_jdk_lwawt_sources=openjdk/jdk/make/sun/lwawt/FILES_c_macosx.gmk
test "$(grep -Ec '^[[:space:]]+OSVersion[.]m \\' \
  "$target_jdk_lwawt_sources")" = 1
sed -i '/^[[:space:]]*OSVersion[.]m \\/d' \
  "$target_jdk_lwawt_sources"
! grep -Fq 'OSVersion.m' "$target_jdk_lwawt_sources"
rm -f \
  openjdk/jdk/src/macosx/native/sun/awt/OSVersion.h \
  openjdk/jdk/src/macosx/native/sun/awt/OSVersion.m

# Later pinned JDK sources publish the JNI utility declaration
# consumed by CRobot and use the already-global mouse coordinates
# directly. Backport those source fixes without changing Robot's
# button, keyboard, wheel, or screen-capture paths.
target_jdk_robot=openjdk/jdk/src/macosx/native/sun/awt/CRobot.m
test "$(grep -Fxc \
  '#import <JavaNativeFoundation/JavaNativeFoundation.h>' \
  "$target_jdk_robot")" = 1
test "$(grep -Fc '#import "jni_util.h"' \
  "$target_jdk_robot")" = 0
sed -i \
  '/#import <JavaNativeFoundation\/JavaNativeFoundation.h>/i\#import "jni_util.h"\n' \
  "$target_jdk_robot"
test "$(grep -Fxc '#import "jni_util.h"' \
  "$target_jdk_robot")" = 1
test "$(grep -Fxc \
  '    point.x = mouseLastX + globalDeviceBounds.origin.x;' \
  "$target_jdk_robot")" = 1
test "$(grep -Fxc \
  '    point.y = mouseLastY + globalDeviceBounds.origin.y;' \
  "$target_jdk_robot")" = 1
sed -i \
  -e 's/    point.x = mouseLastX + globalDeviceBounds.origin.x;/    point.x = mouseLastX;/' \
  -e 's/    point.y = mouseLastY + globalDeviceBounds.origin.y;/    point.y = mouseLastY;/' \
  "$target_jdk_robot"
! grep -Fq 'globalDeviceBounds' "$target_jdk_robot"

# JMX generates portable RMI stub bytecode after the target
# launcher has already been linked. The pinned makefile selects
# that new launcher unless CROSS_COMPILE_ARCH is set, but this
# Canadian build selects Darwin through the package stdenv and
# leaves the legacy variable empty. Run the Java generator with
# the Linux BuildJDK while retaining the target classes and
# generated sources unchanged.
target_jdk_jmx=openjdk/jdk/make/com/sun/jmx/Makefile
test "$(grep -Fxc \
  'RMIC_JAVA = $(OUTPUTDIR)/bin/java' \
  "$target_jdk_jmx")" = 1
test "$(grep -Fxc \
  'RMIC_JAVA = $(BOOT_JAVA_CMD)' \
  "$target_jdk_jmx")" = 0
sed -i \
  's|^RMIC_JAVA = $(OUTPUTDIR)/bin/java$|RMIC_JAVA = $(BOOT_JAVA_CMD)|' \
  "$target_jdk_jmx"
test "$(grep -Fxc \
  'RMIC_JAVA = $(BOOT_JAVA_CMD)' \
  "$target_jdk_jmx")" = 1

# The com.apple.osx JNI library is another direct
# JavaNativeFoundation consumer. Its pinned makefile
# names the framework for the final link but assumes
# Xcode supplies the framework search path to both
# compilation and linking. Publish the source-built
# target framework explicitly instead.
target_jdk_apple_osx_make=openjdk/jdk/make/com/apple/osx/Makefile
test -f "$target_jdk_apple_osx_make"
test "$(grep -Fxc 'CPPFLAGS += \' \
  "$target_jdk_apple_osx_make")" = 1
test "$(grep -Ec \
  '^[[:space:]]+-framework JavaNativeFoundation \\$' \
  "$target_jdk_apple_osx_make")" = 1
test "$(grep -Fc ''"$AOS_JNF_FRAMEWORKS"'' \
  "$target_jdk_apple_osx_make")" = 0
sed -i \
  -e '/^CPPFLAGS += \\$/a\        -F'"$AOS_JNF_FRAMEWORKS"' \\' \
  -e '/^[[:space:]]*-framework JavaNativeFoundation \\$/i\    -F'"$AOS_JNF_FRAMEWORKS"' \\' \
  "$target_jdk_apple_osx_make"
test "$(grep -Fc ''"$AOS_JNF_FRAMEWORKS"'' \
  "$target_jdk_apple_osx_make")" = 2

# The companion osxui library has the same legacy
# ambient-Xcode assumption for its eight Cocoa/JRSUI
# translation units and final framework link.
target_jdk_apple_osxui_make=openjdk/jdk/make/com/apple/osxui/Makefile
test -f "$target_jdk_apple_osxui_make"
test "$(grep -Fxc 'CPPFLAGS += \' \
  "$target_jdk_apple_osxui_make")" = 1
test "$(grep -Ec \
  '^[[:space:]]+-framework JavaNativeFoundation \\$' \
  "$target_jdk_apple_osxui_make")" = 1
test "$(grep -Fc ''"$AOS_JNF_FRAMEWORKS"'' \
  "$target_jdk_apple_osxui_make")" = 0
sed -i \
  -e '/^CPPFLAGS += \\$/a\        -F'"$AOS_JNF_FRAMEWORKS"' \\' \
  -e '/^[[:space:]]*-framework JavaNativeFoundation \\$/i\    -F'"$AOS_JNF_FRAMEWORKS"' \\' \
  "$target_jdk_apple_osxui_make"
test "$(grep -Fc ''"$AOS_JNF_FRAMEWORKS"'' \
  "$target_jdk_apple_osxui_make")" = 2

# AppleScriptEngine is the remaining pinned Apple
# JNI library which imports JavaNativeFoundation.
# Publish the same source-built target framework to
# both its Objective-C compile and final link.
target_jdk_applescript_make=openjdk/jdk/make/apple/applescript/Makefile
test -f "$target_jdk_applescript_make"
test "$(grep -Fxc 'CPPFLAGS += \' \
  "$target_jdk_applescript_make")" = 1
test "$(grep -Ec \
  '^[[:space:]]+-framework JavaNativeFoundation$' \
  "$target_jdk_applescript_make")" = 1
test "$(grep -Fc ''"$AOS_JNF_FRAMEWORKS"'' \
  "$target_jdk_applescript_make")" = 0
sed -i \
  -e '/^CPPFLAGS += \\$/a\        -F'"$AOS_JNF_FRAMEWORKS"' \\' \
  -e '/^[[:space:]]*-framework JavaNativeFoundation$/i\    -F'"$AOS_JNF_FRAMEWORKS"' \\' \
  "$target_jdk_applescript_make"
test "$(grep -Fc ''"$AOS_JNF_FRAMEWORKS"'' \
  "$target_jdk_applescript_make")" = 2

# SetFile only records the Finder bundle bit in
# HFS metadata. Nix store objects cannot retain that
# metadata, while the bundle directories, launchers,
# and Info.plist files are all produced normally.
# Avoid executing the undeclared Xcode host utility
# in the Canadian build without changing bundle
# contents.
target_jdk_release_macosx=openjdk/jdk/make/common/Release-macosx.gmk
test -f "$target_jdk_release_macosx"
test "$(grep -Ec \
  '^[[:space:]]*/usr/bin/SetFile -a B \$\((JRE|JDK|JDK_SERVER)_BUNDLE_DIR\)/\.\./$' \
  "$target_jdk_release_macosx")" = 3
sed -i \
  's|^[[:space:]]*/usr/bin/SetFile -a B \(.*\)$|\t$(TRUE) # HFS Finder bundle metadata is not representable in the Nix store|' \
  "$target_jdk_release_macosx"
test "$(grep -Ec \
  '^[[:space:]]+\$\(TRUE\) # HFS Finder bundle metadata is not representable in the Nix store$' \
  "$target_jdk_release_macosx")" = 3

# Later OpenJDK corrected the Keychain import's format
# variable to match SecKeychainItemImport and restored
# the cleanup label used by the password conversion
# failure path. Backport those source fixes verbatim;
# the import formats and keychain behavior are unchanged.
target_jdk_keystore=openjdk/jdk/src/macosx/native/apple/security/KeystoreImpl.m
test "$(grep -Fxc \
  '    SecExternalItemType dataType = (isCertificate == JNI_TRUE ? kSecFormatX509Cert : kSecFormatWrappedPKCS8);' \
  "$target_jdk_keystore")" = 1
test "$(grep -Fxc \
  '    err = SecKeychainItemImport(cfDataToImport, NULL, &dataType, NULL,' \
  "$target_jdk_keystore")" = 1
test "$(grep -Fxc 'errOut:' \
  "$target_jdk_keystore")" = 3
sed -i \
  -e 's/SecExternalItemType dataType =/SecExternalFormat dataFormat =/' \
  -e 's/SecKeychainItemImport(cfDataToImport, NULL, &dataType, NULL,/SecKeychainItemImport(cfDataToImport, NULL, \&dataFormat, NULL,/' \
  -e '/^    (\*env)->ReleaseByteArrayElements(env, rawDataObj, rawData, JNI_ABORT);$/i\errOut:' \
  "$target_jdk_keystore"
test "$(grep -Fxc \
  '    SecExternalFormat dataFormat = (isCertificate == JNI_TRUE ? kSecFormatX509Cert : kSecFormatWrappedPKCS8);' \
  "$target_jdk_keystore")" = 1
test "$(grep -Fxc \
  '    err = SecKeychainItemImport(cfDataToImport, NULL, &dataFormat, NULL,' \
  "$target_jdk_keystore")" = 1
test "$(grep -Fxc 'errOut:' \
  "$target_jdk_keystore")" = 4

# fView is stored as NSView for the common accessibility base,
# but this path sends AWTView-specific JNI selectors. Make that
# established runtime contract explicit for modern Clang.
target_jdk_accessibility=openjdk/jdk/src/macosx/native/sun/awt/JavaComponentAccessibility.m
test "$(grep -Fc 'AWTView *view = fView;' \
  "$target_jdk_accessibility")" = 1
sed -i \
  's/AWTView \*view = fView;/AWTView *view = (AWTView *)fView;/' \
  "$target_jdk_accessibility"
test "$(grep -Fc 'AWTView *view = (AWTView *)fView;' \
  "$target_jdk_accessibility")" = 1

# Platform.gmk otherwise runs Darwin discovery programs on the
# Linux builder after SYSTEM_UNAME selects the target sources.
# Publish deterministic target-baseline values; the Linux boot
# build never enters this branch.
target_jdk_platform=openjdk/jdk/make/common/shared/Platform.gmk
test -f "$target_jdk_platform"
test "$(grep -Fc \
  'GB_OF_MEMORY := $(shell system_profiler SPHardwareDataType' \
  "$target_jdk_platform")" = 1
test "$(grep -Fc \
  '  MB_OF_MEMORY := $(shell expr' \
  "$target_jdk_platform")" = 1
test "$(grep -Fxc '  OS_VERSION := $(shell uname -r)' "$target_jdk_platform")" = 1
sed -i \
  -e 's|^  GB_OF_MEMORY := .*|  GB_OF_MEMORY := 4|' \
  -e 's|^  MB_OF_MEMORY := .*|  MB_OF_MEMORY := 4096|' \
  -e 's|^  OS_VERSION := $(shell uname -r)$|  OS_VERSION := 20.0.0|' \
  "$target_jdk_platform"

# The pinned LLVM compiler configuration creates archives by
# driving ld -r through the compiler, including a 32+64-bit
# universal request. Current ld64 does not implement relocatable
# links. Use the target archiver to retain the ordinary static
# fdlibm archive selected by the x86_64-only platform build.
target_jdk_llvm=openjdk/jdk/make/common/shared/Compiler-llvm.gmk
test -f "$target_jdk_llvm"
test "$(grep -Fxc '  AR = $(CC)' "$target_jdk_llvm")" = 1
test "$(grep -Fxc \
  '  ARFLAGS = -nostdlib -r -arch i386 -arch x86_64 -o' \
  "$target_jdk_llvm")" = 1
sed -i \
  -e 's|^  AR = $(CC)$|  AR = '"$AOS_TARGET_CC"'/bin/ar|' \
  -e 's|^  ARFLAGS = -nostdlib -r -arch i386 -arch x86_64 -o$|  ARFLAGS = rcs|' \
  "$target_jdk_llvm"

# The pinned JDK uses a tentative definition of parentPathv in
# childproc.h, included by both childproc.c and UNIXProcess_md.c.
# Match the common-symbol semantics of its contemporary Apple
# compiler for target C only; modern Clang otherwise rejects the
# duplicate while linking libjava.dylib.
target_jdk_defs=openjdk/jdk/make/common/Defs-macosx.gmk
test -f "$target_jdk_defs"
test "$(grep -Fxc '  CFLAGS_COMMON   = -fno-strict-aliasing' \
  "$target_jdk_defs")" = 1
sed -i \
  's|^  CFLAGS_COMMON   = -fno-strict-aliasing$|  CFLAGS_COMMON   = -fno-strict-aliasing -fcommon|' \
  "$target_jdk_defs"

# The macOS JLI makefile lists the shared Solaris launcher
# implementation but only searches the share and macOS source
# directories. Retain the intended common launcher by adding its
# already-declared Solaris source directory to the C vpath.
target_jdk_jli=openjdk/jdk/make/java/jli/Makefile
test "$(grep -Fxc \
  'vpath %.c $(LAUNCHER_SHARE_SRC) $(LAUNCHER_PLATFORM_SRC)' \
  "$target_jdk_jli")" = 1
sed -i \
  's|^vpath %.c $(LAUNCHER_SHARE_SRC) $(LAUNCHER_PLATFORM_SRC)$|vpath %.c $(LAUNCHER_SHARE_SRC) $(LAUNCHER_PLATFORM_SRC) $(LAUNCHER_SOLARIS_PLATFORM_SRC)|' \
  "$target_jdk_jli"

# TARGET_OS_MAC also identifies Darwin in current Apple headers,
# but this bundled zlib branch describes classic Mac OS and
# replaces the real fdopen declaration with a NULL macro. Keep
# that compatibility branch for its historical targets only;
# Darwin uses the following __APPLE__ configuration.
target_jdk_zutil=openjdk/jdk/src/share/native/java/util/zip/zlib/zutil.h
test "$(grep -Fxc \
  '#if defined(MACOS) || defined(TARGET_OS_MAC)' \
  "$target_jdk_zutil")" = 1
sed -i \
  's@^#if defined(MACOS) || defined(TARGET_OS_MAC)$@#if (defined(MACOS) || defined(TARGET_OS_MAC)) \&\& !defined(__APPLE__)@' \
  "$target_jdk_zutil"

# The shared bootstrap compatibility pass removes sys/sysctl.h
# for modern Linux, where that header no longer exists. The
# final Darwin networking and management implementations call
# sysctl/sysctlbyname, use Darwin's socket limit constants, and
# use xsw_usage, so restore the canonical target declaration
# without changing the Linux BuildJDK source tree.
target_jdk_portconfig=openjdk/jdk/src/solaris/native/sun/net/portconfig.c
test "$(grep -Fxc \
  '/* removed: sys/sysctl.h */' \
  "$target_jdk_portconfig")" = 1
sed -i \
  's@^/\* removed: sys/sysctl.h \*/$@#include <sys/sysctl.h>@' \
  "$target_jdk_portconfig"

target_jdk_net_util=openjdk/jdk/src/solaris/native/java/net/net_util_md.c
test "$(grep -Fxc \
  '/* removed: sys/sysctl.h */' \
  "$target_jdk_net_util")" = 1
sed -i \
  's@^/\* removed: sys/sysctl.h \*/$@#include <sys/sysctl.h>@' \
  "$target_jdk_net_util"

target_jdk_management=openjdk/jdk/src/solaris/native/com/sun/management/UnixOperatingSystem_md.c
test "$(grep -Fxc \
  '/* removed: sys/sysctl.h */' \
  "$target_jdk_management")" = 1
sed -i \
  's@^/\* removed: sys/sysctl.h \*/$@#include <sys/sysctl.h>@' \
  "$target_jdk_management"

# The pinned macOS management implementation calls the public
# JVM_ActiveProcessorCount interface but omits the JDK's jvm.h.
# Include its canonical declaration rather than relying on the
# implicit-function behavior of the contemporary Apple compiler.
target_jdk_macos_management=openjdk/jdk/src/solaris/native/com/sun/management/MacosxOperatingSystem.c
test "$(grep -Fxc \
  '#include "com_sun_management_UnixOperatingSystem.h"' \
  "$target_jdk_macos_management")" = 1
test "$(grep -Fxc '#include "jvm.h"' \
  "$target_jdk_macos_management")" = 0
sed -i \
  's@^#include "com_sun_management_UnixOperatingSystem.h"$@#include "com_sun_management_UnixOperatingSystem.h"\n#include "jvm.h"@' \
  "$target_jdk_macos_management"

# Apple OpenJDK selected its native credential-cache bridge
# through the legacy Kerberos umbrella and framework. The
# source uses the public MIT krb5 and com_err APIs, so retain
# the complete bridge against the AOS target implementation.
target_jdk_native_ccache=openjdk/jdk/src/share/native/sun/security/krb5/nativeccache.c
test "$(grep -Fc '#import <Kerberos/Kerberos.h>' \
  "$target_jdk_native_ccache")" -eq 1
sed -i \
  's|#import <Kerberos/Kerberos.h>|#include <krb5.h>\n#include <com_err.h>\n#include <string.h>|' \
  "$target_jdk_native_ccache"
test "$(grep -Fc '#include <krb5.h>' \
  "$target_jdk_native_ccache")" -eq 1
test "$(grep -Fc '#include <com_err.h>' \
  "$target_jdk_native_ccache")" -eq 1
test "$(grep -Fc '#include <string.h>' \
  "$target_jdk_native_ccache")" -eq 1

target_jdk_krb5_make=openjdk/jdk/make/sun/security/krb5/Makefile
test "$(grep -Fxc 'LIBRARY = osxkrb5' \
  "$target_jdk_krb5_make")" -eq 1
test "$(grep -Fxc '  OTHER_LDLIBS = -framework Kerberos' \
  "$target_jdk_krb5_make")" -eq 1
sed -i \
  -e '/^LIBRARY = osxkrb5$/a OTHER_INCLUDES += -I'"$AOS_KRB5"'/include' \
  -e 's|^  OTHER_LDLIBS = -framework Kerberos$|  OTHER_LDLIBS = -L'"$AOS_KRB5"'/lib -lkrb5 -lk5crypto -lcom_err|' \
  "$target_jdk_krb5_make"
test "$(grep -Fxc 'OTHER_INCLUDES += -I'"$AOS_KRB5"'/include' \
  "$target_jdk_krb5_make")" -eq 1
test "$(grep -Fxc \
  '  OTHER_LDLIBS = -L'"$AOS_KRB5"'/lib -lkrb5 -lk5crypto -lcom_err' \
  "$target_jdk_krb5_make")" -eq 1

# This source predates Apple's AudioComponent API names used by
# later OpenJDK releases. Backport the source-equivalent API
# transition so the complete CoreAudio backend remains enabled
# against the canonical public AudioUnit interface.
target_jdk_macos_pcm=openjdk/jdk/src/macosx/native/com/sun/media/sound/PLATFORM_API_MacOSX_PCM.cpp
test "$(grep -Fc 'CloseComponent(' \
  "$target_jdk_macos_pcm")" = 3
test "$(grep -Fxc '    ComponentDescription desc;' \
  "$target_jdk_macos_pcm")" = 1
test "$(grep -Fxc '    Component comp = FindNextComponent(NULL, &desc);' \
  "$target_jdk_macos_pcm")" = 1
test "$(grep -Fxc '    err = OpenAComponent(comp, &unit);' \
  "$target_jdk_macos_pcm")" = 1
sed -i \
  -e 's/CloseComponent(/AudioComponentInstanceDispose(/g' \
  -e 's/^    ComponentDescription desc;$/    AudioComponentDescription desc;/' \
  -e 's/^    Component comp = FindNextComponent(NULL, &desc);$/    AudioComponent comp = AudioComponentFindNext(NULL, \&desc);/' \
  -e 's/^    err = OpenAComponent(comp, &unit);$/    err = AudioComponentInstanceNew(comp, \&unit);/' \
  "$target_jdk_macos_pcm"

# AudioObjectPropertyElement is unsigned in the public CoreAudio
# ABI. Backport the explicit conversion used by later OpenJDK
# releases so modern C++ narrowing checks preserve this per-channel
# control path rather than rejecting its aggregate initializer.
target_jdk_macos_ports=openjdk/jdk/src/macosx/native/com/sun/media/sound/PLATFORM_API_MacOSX_Ports.cpp
test "$(grep -Fxc \
  '                const AudioObjectPropertyAddress address = {kAudioObjectPropertyElementName, port->scope, ch};' \
  "$target_jdk_macos_ports")" = 1
sed -i \
  's/{kAudioObjectPropertyElementName, port->scope, ch};/{kAudioObjectPropertyElementName, port->scope, (unsigned)ch};/' \
  "$target_jdk_macos_ports"

# PlatformMidi allocates its queue with malloc/free but the
# pinned shared source omits their standard declaration. Add it
# only to the Darwin target tree; openjdk-boot remains the exact
# native source and already compiles under its legacy C mode.
target_jdk_platform_midi=openjdk/jdk/src/share/native/com/sun/media/sound/PlatformMidi.c
test "$(grep -Fxc '#include "PlatformMidi.h"' \
  "$target_jdk_platform_midi")" = 1
test "$(grep -Fxc '#include <stdlib.h>' \
  "$target_jdk_platform_midi")" = 0
sed -i \
  's@^#include "PlatformMidi.h"$@#include "PlatformMidi.h"\n#include <stdlib.h>@' \
  "$target_jdk_platform_midi"

# REFLECT_VOID_FUNCTION's generated functions are declared
# void, but its companion function-pointer typedef omitted the
# return type and relied on pre-C99 implicit int. Preserve the
# plugin entry points with their intended ABI under modern Clang.
target_jdk_awt_loader=openjdk/jdk/src/solaris/native/sun/awt/awt_LoadLibrary.c
test "$(grep -Fxc \
  'typedef name##_type arglist;                                            \' \
  "$target_jdk_awt_loader")" = 1
sed -i \
  's/^typedef name##_type arglist;/typedef void name##_type arglist;/' \
  "$target_jdk_awt_loader"
test "$(grep -Fxc \
  'typedef void name##_type arglist;                                            \' \
  "$target_jdk_awt_loader")" = 1

# Two generated Java sources record target socket and filesystem
# constants, but their C generators must execute on the Linux
# builder. Preprocess them with the Darwin compiler so every
# constant comes from the target SDK, then compile the expanded
# C with the sanitized native compiler. Disabling Clang-only
# annotation probes keeps the preprocessed translation unit
# consumable by the native GCC without changing target values.
target_jdk_nio=openjdk/jdk/make/java/nio/Makefile
test -f "$target_jdk_nio"
test "$(grep -Fc \
  '($(CD) $(TEMPDIR); $(NIO_CC) $(CPPFLAGS) $(LDDFLAGS) \' \
  "$target_jdk_nio")" = 1
test "$(grep -Fc \
  '$(NIO_CC) $(CPPFLAGS) -o $@ $(GENUC_SRC)' \
  "$target_jdk_nio")" = 1
sed -i \
  -e '1005c\
__AOS_NIO_RECIPE__$(CC) $(CPPFLAGS) $(NIO_TARGET_CPPFLAGS) -E -o $@.i $(GENUC_SRC)\
__AOS_NIO_RECIPE__$(NIO_NATIVE_CC) $@.i -o $@' \
  -e '969,970c\
__AOS_NIO_RECIPE__($(CD) $(TEMPDIR); $(CC) $(CPPFLAGS) $(NIO_TARGET_CPPFLAGS) -E \\\
__AOS_NIO_RECIPE__   -o genSocketOptionRegistry.i $(GENSOR_SRC) && \\\
__AOS_NIO_RECIPE__   $(NIO_NATIVE_CC) genSocketOptionRegistry.i \\\
__AOS_NIO_RECIPE__   -o genSocketOptionRegistry$(EXE_SUFFIX))' \
  -e '965a\
NIO_NATIVE_CC = __AOS_NIO_NATIVE_CC__\
NIO_TARGET_CPPFLAGS = -Wno-builtin-macro-redefined -include __AOS_NIO_MACROS__' \
  "$target_jdk_nio"
target_jdk_nio_macros=$PWD/openjdk/jdk/make/java/nio/aos-cross-generator.h
printf '%s\n' \
  '#undef __has_feature' \
  '#define __has_feature(x) 0' \
  '#undef __has_attribute' \
  '#define __has_attribute(x) 0' \
  '#undef __has_builtin' \
  '#define __has_builtin(x) 0' \
  > "$target_jdk_nio_macros"
sed -i \
  -e "s|__AOS_NIO_NATIVE_CC__|$PWD/openjdk-tools/native-cc|" \
  -e "s|__AOS_NIO_MACROS__|$target_jdk_nio_macros|" \
  "$target_jdk_nio"
test "$(grep -c '__AOS_NIO_RECIPE__' \
  "$target_jdk_nio")" = 6
sed -i \
  's/^[[:blank:]]*__AOS_NIO_RECIPE__/\t/' \
  "$target_jdk_nio"
! grep -Eq '__AOS_NIO_(NATIVE_CC|MACROS)__' "$target_jdk_nio"
! grep -Fq '__AOS_NIO_RECIPE__' "$target_jdk_nio"
test "$(grep -Fc \
  '$(NIO_NATIVE_CC) genSocketOptionRegistry.i' \
  "$target_jdk_nio")" = 1
test "$(grep -Fc \
  '$(NIO_NATIVE_CC) $@.i -o $@' \
  "$target_jdk_nio")" = 1

# The pinned macOS timezone implementation stores its GMT sign
# in a char but accidentally assigns string literals. Older
# Apple compilers accepted that invalid conversion; preserve the
# intended formatting with ordinary character constants.
target_jdk_timezone=openjdk/jdk/src/solaris/native/java/util/TimeZone_md.c
test "$(grep -Fxc '        sign = "+";' "$target_jdk_timezone")" = 1
test "$(grep -Fxc '        sign = "-";' "$target_jdk_timezone")" = 1
sed -i \
  -e "s|^        sign = \"+\";$|        sign = '+';|" \
  -e "s|^        sign = \"-\";$|        sign = '-';|" \
  "$target_jdk_timezone"

# The pinned BSD port adds GCC's -fpch-deps to the ordinary
# dependency flags. Clang supports the retained -MMD/-MP/-MF
# dependency generation, but rejects that GCC-only PCH option.
target_hotspot_gcc_make=openjdk/hotspot/make/bsd/makefiles/gcc.make
test -f "$target_hotspot_gcc_make"
test "$(grep -Fxc \
  'DEPFLAGS = -fpch-deps -MMD -MP -MF $(DEP_DIR)/$(@:%=%.d)' \
  "$target_hotspot_gcc_make")" = 1
sed -i \
  's|^DEPFLAGS = -fpch-deps -MMD -MP -MF |DEPFLAGS = -MMD -MP -MF |' \
  "$target_hotspot_gcc_make"

# HotSpot 24 predates C++11. Select its intended dialect and the
# XSI context API it consumes on the C++ compile path only. The
# launcher compiles C while reusing CXXFLAGS, so changing that
# variable would incorrectly pass a C++ dialect to Clang C.
target_hotspot_rules_make=openjdk/hotspot/make/bsd/makefiles/rules.make
test -f "$target_hotspot_rules_make"
test "$(grep -Fxc \
  'CXX_COMPILE      = $(CXX) $(CXXFLAGS) $(CFLAGS)' \
  "$target_hotspot_rules_make")" = 1
sed -i \
  's|^CXX_COMPILE      = $(CXX) $(CXXFLAGS) $(CFLAGS)$|CXX_COMPILE      = $(CXX) -std=gnu++98 -D_XOPEN_SOURCE $(CXXFLAGS) $(CFLAGS)|' \
  "$target_hotspot_rules_make"

# Modern Clang correctly rejects left-shifting a negative value
# in an enum constant. Preserve the all-ones masks by making the
# two pinned constant expressions explicitly unsigned.
target_hotspot_cache=openjdk/hotspot/src/share/vm/oops/cpCacheOop.hpp
test "$(grep -Fxc \
  '    option_bits_mask           = ~(((-1) << tos_state_shift) | (field_index_mask | parameter_size_mask))' \
  "$target_hotspot_cache")" = 1
sed -i \
  's|~(((-1) << tos_state_shift)|~(((-1u) << tos_state_shift)|' \
  "$target_hotspot_cache"

target_hotspot_dependencies=openjdk/hotspot/src/share/vm/code/dependencies.hpp
test "$(grep -Fxc \
  '    all_types           = ((1 << TYPE_LIMIT) - 1) & ((-1) << FIRST_TYPE),' \
  "$target_hotspot_dependencies")" = 1
sed -i \
  's|& ((-1) << FIRST_TYPE)|\& ((-1u) << FIRST_TYPE)|' \
  "$target_hotspot_dependencies"

# This port's JNI visibility test predates Clang, which reports
# GCC 4.2 compatibility macros even though it supports the
# visibility attribute used by HotSpot's exported JNI entry
# points. Recognize Clang explicitly so libjvm exports the
# invocation API consumed by the real gamma launcher.
target_hotspot_jni=openjdk/hotspot/src/cpu/x86/vm/jni_x86.h
test "$(grep -Fxc \
  '#if defined(__GNUC__) && (__GNUC__ > 4) || (__GNUC__ == 4) && (__GNUC_MINOR__ > 2)' \
  "$target_hotspot_jni")" = 1
sed -i \
  's@^#if defined(__GNUC__) && (__GNUC__ > 4) || (__GNUC__ == 4) && (__GNUC_MINOR__ > 2)$@#if defined(__clang__) || (defined(__GNUC__) \&\& ((__GNUC__ > 4) || ((__GNUC__ == 4) \&\& (__GNUC_MINOR__ > 2))))@' \
  "$target_hotspot_jni"

# The macOS universal-image rules assume a brace-expanding
# shell, while AOS intentionally executes package phases and
# recursive make recipes with POSIX dash. Spell out both source
# architectures so the built x86_64 SA library and the other
# exported HotSpot artifacts are actually consolidated.
target_hotspot_universal=openjdk/hotspot/make/bsd/makefiles/universal.gmk
test "$(grep -Ec '\{[^}]+,[^}]+\}' "$target_hotspot_universal")" = 8
sed -i \
  -e 's|$(EXPORT_PATH)/jre/lib/{i386,amd64}|$(EXPORT_PATH)/jre/lib/i386 $(EXPORT_PATH)/jre/lib/amd64|g' \
  -e 's|$(EXPORT_JRE_LIB_DIR)/{i386,amd64}/$(subst $(EXPORT_JRE_LIB_DIR)/,,$@)|$(EXPORT_JRE_LIB_DIR)/i386/$(subst $(EXPORT_JRE_LIB_DIR)/,,$@) $(EXPORT_JRE_LIB_DIR)/amd64/$(subst $(EXPORT_JRE_LIB_DIR)/,,$@)|g' \
  -e 's|$(JDK_IMAGE_DIR)/jre/lib/{i386,amd64}|$(JDK_IMAGE_DIR)/jre/lib/i386 $(JDK_IMAGE_DIR)/jre/lib/amd64|g' \
  -e 's|$(JDK_IMAGE_DIR)/jre/lib/{client,server}/libjsig.$(LIBRARY_SUFFIX)|$(JDK_IMAGE_DIR)/jre/lib/client/libjsig.$(LIBRARY_SUFFIX) $(JDK_IMAGE_DIR)/jre/lib/server/libjsig.$(LIBRARY_SUFFIX)|g' \
  -e 's|$(JDK_IMAGE_DIR)$(COPY_SUBDIR)/jre/lib/{i386,amd64}|$(JDK_IMAGE_DIR)$(COPY_SUBDIR)/jre/lib/i386 $(JDK_IMAGE_DIR)$(COPY_SUBDIR)/jre/lib/amd64|g' \
  -e 's|$(JDK_IMAGE_DIR)$(COPY_SUBDIR)/jre/lib/{client,server}/libjsig.$(LIBRARY_SUFFIX)|$(JDK_IMAGE_DIR)$(COPY_SUBDIR)/jre/lib/client/libjsig.$(LIBRARY_SUFFIX) $(JDK_IMAGE_DIR)$(COPY_SUBDIR)/jre/lib/server/libjsig.$(LIBRARY_SUFFIX)|g' \
  "$target_hotspot_universal"
test "$(grep -Ec '\{[^}]+,[^}]+\}' "$target_hotspot_universal")" = 0
