# shellcheck shell=bash
# C++ smoke, CMake/Ninja shared library and flat-namespace bundle checks,
# and final Mach-O architecture and runtime closure verification.

printf '%s\n' \
  'extern "C" int puts(const char *);' \
  '#include <string>' \
  'constexpr int answer = 42;' \
  'int main() {' \
  '  std::string message = "aos Darwin C++ smoke";' \
  '  return answer == 42 && puts(message.c_str()) >= 0 ? 0 : 1;' \
  '}' \
  > smoke.cc
"$CXX" -c smoke.cc -o smoke.o
"$CXX" smoke.o -o "$cxx/bin/aos-darwin-cxx-smoke"

test "$(sw_vers -productVersion)" = "11.0"
mkdir cmake-smoke
printf '%s\n' \
  'cmake_minimum_required(VERSION 3.20)' \
  'project(aos_darwin_cmake_smoke LANGUAGES C CXX)' \
  'add_library(aos-darwin-cmake-smoke SHARED ../smoke.c)' \
  'set_target_properties(aos-darwin-cmake-smoke PROPERTIES INSTALL_NAME_DIR "@rpath")' \
  'add_library(aos-darwin-cmake-cxx-smoke SHARED ../smoke.cc)' \
  'set_target_properties(aos-darwin-cmake-cxx-smoke PROPERTIES INSTALL_NAME_DIR "@rpath")' \
  'target_link_libraries(aos-darwin-cmake-cxx-smoke PRIVATE aos-darwin-cmake-smoke)' \
  'install(TARGETS aos-darwin-cmake-smoke aos-darwin-cmake-cxx-smoke LIBRARY DESTINATION lib)' \
  > cmake-smoke/CMakeLists.txt
# shellcheck disable=SC2086
cmake -S cmake-smoke -B cmake-build -G Ninja \
  -DCMAKE_INSTALL_PREFIX="$PWD/cmake-installed" $cmakeFlags
ninja -C cmake-build install
cp cmake-installed/lib/libaos-darwin-cmake-smoke.dylib \
  "$c/lib/libaos-darwin-cmake-smoke.dylib"
cp cmake-installed/lib/libaos-darwin-cmake-cxx-smoke.dylib \
  "$cxx/libaos-darwin-cmake-cxx-smoke.dylib"

printf '%s\n' \
  'extern "C" int aos_darwin_plugin(void) { return 0; }' \
  > plugin.cc
"$CXX" -c plugin.cc -o plugin.o
"$CXX" -bundle \
  -Wl,-flat_namespace \
  -Wl,-undefined,dynamic_lookup \
  -Wl,-rpath,"$c/lib" \
  plugin.o "$cxx/libaos-darwin-cmake-cxx-smoke.dylib" \
  -o "$cxx/aos-darwin-flat-namespace.bundle"

for executable in \
  "$c/bin/aos-darwin-applicationservices-reexports-smoke" \
  "$c/bin/aos-darwin-c-smoke" \
  "$c/bin/aos-darwin-carbon-smoke" \
  "$c/bin/aos-darwin-command-line-sdk-smoke" \
  "$c/bin/aos-darwin-corefoundation-stream-smoke" \
  "$c/bin/aos-darwin-coreservices-smoke" \
  "$c/bin/aos-darwin-cocoa-smoke" \
  "$c/bin/aos-darwin-framework-smoke" \
  "$c/bin/aos-darwin-foundation-appkit-smoke" \
  "$c/bin/aos-darwin-hypervisor-smoke" \
  "$c/bin/aos-darwin-iconv-smoke" \
  "$c/bin/aos-darwin-jdk-sdk-smoke" \
  "$c/bin/aos-darwin-jdk25-sdk-smoke" \
  "$c/bin/aos-darwin-foundation-NSDate-smoke" \
  "$c/bin/aos-darwin-foundation-NSString-smoke" \
  "$c/bin/aos-darwin-foundation-NSValue-smoke" \
  "$c/bin/aos-darwin-jrs-sdk-smoke" \
  "$c/bin/aos-darwin-iokit-smoke" \
  "$c/bin/aos-darwin-metal-smoke" \
  "$c/bin/aos-darwin-nis-smoke" \
  "$c/bin/aos-darwin-objective-c-smoke" \
  "$c/bin/aos-darwin-quartzcore-corevideo-smoke" \
  "$c/bin/aos-darwin-resolver-smoke" \
  "$c/bin/aos-darwin-security-smoke" \
  "$c/bin/aos-darwin-security-jdk-smoke" \
  "$c/lib/libaos-darwin-cmake-smoke.dylib" \
  "$cxx/libaos-darwin-cmake-cxx-smoke.dylib" \
  "$cxx/aos-darwin-flat-namespace.bundle" \
  "$cxx/bin/aos-darwin-audio-cxx-smoke" \
  "$cxx/bin/aos-darwin-jdk10-sdk-smoke" \
  "$cxx/bin/aos-darwin-cxx-smoke" \
  "$cxx/bin/aos-darwin-signpost-smoke"; do
  header=$("$OBJDUMP" --macho --private-header "$executable")
  if ! printf '%s\n' "$header" | grep -q "$EXPECTED_CPU"; then
    echo "unexpected Mach-O architecture in $executable: expected $EXPECTED_CPU" >&2
    printf '%s\n' "$header" >&2
    exit 1
  fi
  strings_output=$("$STRINGS" "$executable")
  case "$strings_output" in
    *'/build/'*)
      echo "build-directory debug path in $executable" >&2
      exit 1
      ;;
  esac
done

for library in "$DARWIN_RUNTIMES"/lib/*.dylib; do
  headers=$("$OBJDUMP" --macho --all-headers "$library")
  case "$headers" in
    *"$EXPECTED_CPU"*) ;;
    *)
      echo "unexpected Mach-O architecture in $library: expected $EXPECTED_CPU" >&2
      exit 1
      ;;
  esac
  case "$headers" in
    *"name $DARWIN_RUNTIMES/lib/"*) ;;
    *)
      echo "unstable install name in $library" >&2
      exit 1
      ;;
  esac
  case "$headers" in
    *'/build'*)
      echo "build-directory load command in $library" >&2
      exit 1
      ;;
  esac
  strings_output=$("$STRINGS" "$library")
  case "$strings_output" in
    *'/build/'*)
      echo "build-directory debug path in $library" >&2
      exit 1
      ;;
  esac
done

for archive in "$DARWIN_RUNTIMES"/lib/darwin/*.a; do
  headers=$("$OBJDUMP" --macho --universal-headers "$archive")
  case "$headers" in
    *'nfat_arch 1'*) ;;
    *)
      echo "compiler runtime archive is not single-architecture: $archive" >&2
      exit 1
      ;;
  esac
  case "$headers" in
    *"architecture $EXPECTED_DARWIN_ARCH"*) ;;
    *)
      echo "unexpected compiler runtime architecture in $archive" >&2
      exit 1
      ;;
  esac
done
