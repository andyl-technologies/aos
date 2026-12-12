# shellcheck shell=bash
# OpenJDK SDK, split Foundation headers, JRS, V8 signpost, and Objective-C
# runtime smoke checks.

cp "$JDK_SDK_SMOKE_SRC" jdk-sdk-smoke.m
"$CC" jdk-sdk-smoke.m \
  -framework Foundation \
  -framework AppKit \
  -framework ApplicationServices \
  -lobjc \
  -o "$c/bin/aos-darwin-jdk-sdk-smoke"

cp "$JDK10_SDK_SMOKE_SRC" jdk10-sdk-smoke.mm
"$CXX" jdk10-sdk-smoke.mm \
  -framework Foundation \
  -framework AppKit \
  -framework CoreGraphics \
  -framework CoreText \
  -framework OpenGL \
  -o "$cxx/bin/aos-darwin-jdk10-sdk-smoke"

cp "$JDK25_SDK_SMOKE_SRC" jdk25-sdk-smoke.m
"$CC" -mmacosx-version-min=10.12 jdk25-sdk-smoke.m \
  -framework Foundation \
  -framework AppKit \
  -framework ApplicationServices \
  -framework AudioToolbox \
  -framework AudioUnit \
  -framework CFNetwork \
  -framework CoreAudio \
  -framework CoreFoundation \
  -framework CoreGraphics \
  -framework CoreMIDI \
  -framework CoreText \
  -framework CoreVideo \
  -framework OpenGL \
  -framework QuartzCore \
  -framework Security \
  -lobjc \
  -o "$c/bin/aos-darwin-jdk25-sdk-smoke"
availability_symbols=$("$NM" -m "$c/bin/aos-darwin-jdk25-sdk-smoke")
case "$availability_symbols" in
  *'___isPlatformVersionAtLeast'*) ;;
  *)
    echo "compiler-rt platform availability helper was not linked" >&2
    exit 1
    ;;
esac
bundle_bind=$("$OBJDUMP" --macho --lazy-bind "$c/bin/aos-darwin-jdk25-sdk-smoke")
case "$bundle_bind" in
  *'CoreFoundation'*'_CFBundleGetVersionNumber'*) ;;
  *)
    echo "CFBundleGetVersionNumber did not bind to CoreFoundation" >&2
    exit 1
    ;;
esac

# Apple's split Foundation headers are valid entry points, not
# aliases that only work after the umbrella has established the
# base type order. Compile and link each one first in an otherwise
# independent translation unit to keep that include contract.
for split_header in NSDate NSString NSValue; do
  cat > "foundation-$split_header-smoke.m" <<EOF
#import <Foundation/$split_header.h>
#import <Foundation/Foundation.h>
int main(void) { return 0; }
EOF
  "$CC" "foundation-$split_header-smoke.m" \
    -framework Foundation \
    -lobjc \
    -o "$c/bin/aos-darwin-foundation-$split_header-smoke"
done

cp "$JRS_SDK_SMOKE_SRC" jrs-sdk-smoke.m
"$CC" jrs-sdk-smoke.m \
  -framework JavaRuntimeSupport \
  -framework AppKit \
  -framework ApplicationServices \
  -lobjc \
  -o "$c/bin/aos-darwin-jrs-sdk-smoke"

# Match V8's Darwin system-instrumentation surface exactly: the
# public macro must preserve its formatted payload and link the
# libSystem trace exports without a private framework dependency.
printf '%s\n' \
  '#include <os/signpost.h>' \
  'int main(void) {' \
  '  os_log_t provider = os_log_create("v8", "");' \
  '  bool enabled = os_log_type_enabled(provider, OS_LOG_TYPE_DEFAULT);' \
  '  os_signpost_event_emit(provider, OS_SIGNPOST_ID_EXCLUSIVE, "", "%s, cpu_duration: %d", "aos", 1);' \
  '  os_release(provider);' \
  '  return enabled && OS_SIGNPOST_ID_EXCLUSIVE == OS_SIGNPOST_ID_INVALID;' \
  '}' \
  > signpost-smoke.cc
"$CXX" signpost-smoke.cc \
  -o "$cxx/bin/aos-darwin-signpost-smoke"

printf '%s\n' \
  '#include <objc/runtime.h>' \
  'extern void *objc_autoreleasePoolPush(void);' \
  'extern void objc_autoreleasePoolPop(void *context);' \
  'extern void objc_enumerationMutation(id object);' \
  'static const void *aos_objc_runtime_symbols[] = {' \
  '  (const void *)&protocol_copyProtocolList,' \
  '  (const void *)&objc_copyProtocolList,' \
  '  (const void *)&class_getInstanceVariable,' \
  '  (const void *)&method_copyReturnType,' \
  '  (const void *)&method_copyArgumentType,' \
  '  (const void *)&method_setImplementation,' \
  '  (const void *)&class_copyProtocolList,' \
  '  (const void *)&objc_copyClassList,' \
  '  (const void *)&protocol_getName,' \
  '  (const void *)&ivar_getTypeEncoding,' \
  '  (const void *)&ivar_getOffset,' \
  '  (const void *)&ivar_getName,' \
  '  (const void *)&method_getTypeEncoding,' \
  '  (const void *)&protocol_addProtocol,' \
  '  (const void *)&protocol_addMethodDescription,' \
  '  (const void *)&objc_registerProtocol,' \
  '  (const void *)&class_respondsToSelector,' \
  '};' \
  '__attribute__((objc_root_class)) @interface AosRoot @end' \
  '@implementation AosRoot @end' \
  'int main(void) {' \
  '  void *pool = objc_autoreleasePoolPush();' \
  '  Class root = objc_getClass("AosRoot");' \
  '  int isMeta = class_isMetaClass(objc_getMetaClass("AosRoot"));' \
  '  if (root == Nil) objc_enumerationMutation(nil);' \
  '  objc_autoreleasePoolPop(pool);' \
  '  return root == 0 || isMeta < 0 || aos_objc_runtime_symbols[0] == 0;' \
  '}' \
  > objective-c-smoke.m
"$CC" objective-c-smoke.m -lobjc \
  -o "$c/bin/aos-darwin-objective-c-smoke"
