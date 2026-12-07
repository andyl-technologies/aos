# Pre-Bazel offline preparation sourced by pkgs/networking/envoy.nix.
# Sourced (not executed in a subshell) because PATH, CC/CXX, and cross-compile
# environment overrides must persist into the subsequent Bazel invocation.

# GCC 16 no longer supplies integer types through transitive headers.
yaml_emitter="$TMPDIR/repo-overrides/com_github_jbeder_yaml_cpp/src/emitterutils.cpp"
test -f "$yaml_emitter"
sed -i '1i#include <cstdint>' "$yaml_emitter"

# Both supported Linux targets are little-endian. The MaxMind
# CMake probe cannot link its test binary in this Bazel action.
maxmind_cmake="$TMPDIR/repo-overrides/com_github_maxmind_libmaxminddb/CMakeLists.txt"
test "$(grep -Fc 'TEST_BIG_ENDIAN(IS_BIG_ENDIAN)' "$maxmind_cmake")" = 1
sed -i 's/TEST_BIG_ENDIAN(IS_BIG_ENDIAN)/set(IS_BIG_ENDIAN 0)/' "$maxmind_cmake"

# POSIX headers define ssize_t even when this restricted
# CMake probe cannot link; retain the fallback for Windows.
nghttp2_cmake="$TMPDIR/repo-overrides/com_github_nghttp2_nghttp2/CMakeLists.txt"
test "$(grep -Fc 'if(SIZEOF_SSIZE_T STREQUAL "")' "$nghttp2_cmake")" = 1
sed -i 's/if(SIZEOF_SSIZE_T STREQUAL "")/if(WIN32 AND SIZEOF_SSIZE_T STREQUAL "")/' "$nghttp2_cmake"

# Protobuf 33.2 provides a source target for its compiler.
# Select it instead of the downloaded protoc archives.
protobuf_build="$TMPDIR/repo-overrides/com_google_protobuf/BUILD.bazel"
test "$(grep -Ec '@com_google_protobuf_protoc_[^"]+//:protoc' "$protobuf_build")" = 6
sed -i -E \
  's|"@com_google_protobuf_protoc_[^"]+//:protoc"|":compiled_protoc"|g' \
  "$protobuf_build"

# CEL's parser generator uses an AOS-built ANTLR JAR directly.
# A shell target avoids Bazel's separate prebuilt JavaBuilder.
cel_repo="$TMPDIR/repo-overrides/com_google_cel_cpp"
"$AOS_ENVOY_PATCH/bin/patch" -d "$cel_repo" -p1 < "$AOS_ENVOY_CEL_ANTLR_PATCH"

# Bootstrap a linker that flushes mapped outputs, including
# intermediates created during external Go linking.
go_sdk="$TMPDIR/repo-overrides/go_sdk"
rm -rf "$go_sdk/bin" "$go_sdk/pkg" "$go_sdk/src"
cp -a "$AOS_ENVOY_GO/bin" "$AOS_ENVOY_GO/pkg" "$AOS_ENVOY_GO/src" "$go_sdk/"
chmod -R u+w "$go_sdk"
find "$go_sdk/src" -type d -name testdata -prune -exec rm -rf {} +
find "$go_sdk/src" -type f -name '*.syso' -delete
printf '%s\n' "$AOS_ENVOY_GO_VERSION" > "$go_sdk/VERSION"
test "$(grep -Fc 'version = "1.24.6"' "$go_sdk/BUILD.bazel")" = 1
sed -i "s/version = \"1.24.6\"/version = \"$AOS_ENVOY_GO_VERSION\"/" \
  "$go_sdk/BUILD.bazel"

go_linker="$go_sdk/pkg/tool/linux_amd64/link"
test -x "$go_linker"
mv "$go_linker" "$go_linker.real"
printf '#!%s/bin/python3\n' "$AOS_ENVOY_PYTHON" > "$go_linker"
cat "$AOS_ENVOY_GO_LINK_MEMFD" >> "$go_linker"
chmod +x "$go_linker"
"$AOS_ENVOY_PATCH/bin/patch" -d "$go_sdk" -p1 < "$AOS_ENVOY_GO_LINK_SYNC_PATCH"
(
  cd "$go_sdk/src"
  export HOME="$TMPDIR/go-link-bootstrap-home"
  export GOROOT="$go_sdk"
  export GOTOOLCHAIN=local GO111MODULE=off GOTELEMETRY=off GOENV=off
  mkdir -p "$HOME"
  "$go_sdk/bin/go" build -trimpath -ldflags=-buildid= \
    -o "$go_linker.patched" cmd/link
)
"$AOS_ENVOY_BINUTILS/bin/readelf" -h "$go_linker.patched" >/dev/null
mv "$go_linker.patched" "$go_linker"
rm "$go_linker.real"

# CEL's descriptor embedder is an exec tool. Generate the
# same initializer with AOS Python so it runs on the builder.
cel_embed_repo="$TMPDIR/repo-overrides/com_google_cel_cpp/bazel"
cel_embed_rule="$cel_embed_repo/cel_cc_embed.bzl"
cel_embed_build="$cel_embed_repo/BUILD"
test "$(grep -Fc '$(location //bazel:cel_cc_embed)' "$cel_embed_rule")" = 1
test "$(grep -Fc 'tools = ["//bazel:cel_cc_embed"]' "$cel_embed_rule")" = 1
cp "$AOS_ENVOY_CEL_CC_EMBED" "$cel_embed_repo/cel-cc-embed.py"
sed -i \
  -e "s|\$(location //bazel:cel_cc_embed)|$AOS_ENVOY_PYTHON/bin/python3 \$(location //bazel:cel-cc-embed.py)|" \
  -e 's|tools = \["//bazel:cel_cc_embed"\]|tools = ["//bazel:cel-cc-embed.py"]|' \
  "$cel_embed_rule"
printf '\nexports_files(["cel-cc-embed.py"], visibility = ["//visibility:public"])\n' >> "$cel_embed_build"

for integer_header in envoy/common/random_generator.h \
    envoy/stream_info/stream_id_provider.h; do
  test -f "$integer_header"
  sed -i '/^#pragma once$/a\#include <cstdint>' "$integer_header"
done

# Restore Cargo.Bazel.lock if saved in FOD
if [ -f "$TMPDIR/output/external/Cargo.Bazel.lock" ]; then
  cp "$TMPDIR/output/external/Cargo.Bazel.lock" \
    source/extensions/dynamic_modules/sdk/rust/Cargo.Bazel.lock 2>/dev/null || true
fi

# Let the cc-wrapper provide glibc headers with -idirafter. Adding
# glibc as -isystem breaks libstdc++'s #include_next <stdlib.h>.
GLIBC=$(cat "$AOS_ENVOY_BOOTSTRAP_TOOLS/nix-support/orig-libc")
INTERP=$(cat "$AOS_ENVOY_BOOTSTRAP_TOOLS/nix-support/dynamic-linker")
# Fix library path and dynamic linker for linking
echo "build --linkopt=-L$GLIBC/lib" >> .bazelrc
echo "build --host_linkopt=-L$GLIBC/lib" >> .bazelrc
echo "build --linkopt=-Wl,-dynamic-linker,$INTERP" >> .bazelrc
echo "build --host_linkopt=-Wl,-dynamic-linker,$INTERP" >> .bazelrc
# Also set RPATH so linked binaries find glibc at runtime
echo "build --linkopt=-Wl,-rpath,$GLIBC/lib" >> .bazelrc
echo "build --host_linkopt=-Wl,-rpath,$GLIBC/lib" >> .bazelrc

# Patch shebangs in repo overrides (external deps have host shell paths)
find "$TMPDIR/repo-overrides" -type f \( -name '*.sh' -o -name '*.py' -o -name '*.pl' \
     -o -name 'configure' -o -name '*.bzl' -o -name 'BUILD' -o -name 'BUILD.*' \
     -o -name '*.tpl' -o -name '*.txt' \) 2>/dev/null | \
  while read f; do
    sed -i \
      -e "s|/usr/local/bin/bash|$AOS_ENVOY_BASH/bin/bash|g" \
      -e "s|/usr/bin/bash|$AOS_ENVOY_BASH/bin/bash|g" \
      -e "s|/bin/bash|$AOS_ENVOY_BASH/bin/bash|g" \
      -e "s|/usr/bin/env python3|$AOS_ENVOY_PYTHON/bin/python3|g" \
      -e "s|/usr/bin/env python|$AOS_ENVOY_PYTHON/bin/python3|g" \
      -e "s|/usr/bin/env bash|$AOS_ENVOY_BASH/bin/bash|g" \
      -e "s|/usr/bin/env perl|$AOS_ENVOY_PERL/bin/perl|g" \
      -e "s|/usr/bin/env|$AOS_ENVOY_COREUTILS/bin/env|g" \
      -e "s|/usr/bin/perl|$AOS_ENVOY_PERL/bin/perl|g" \
      "$f" 2>/dev/null || true
  done

# Patch #!/bin/sh shebangs (first line only to avoid false matches)
find "$TMPDIR/repo-overrides" -type f \( -name '*.sh' -o -name 'configure' \) 2>/dev/null | \
  while read f; do
    sed -i "1s|^#!/bin/sh|#!$AOS_ENVOY_BASH/bin/bash|" "$f" 2>/dev/null || true
  done

# Create this wrapper after the broad shebang rewrite so its
# already absolute AOS Bash path is not rewritten twice.
printf '%s\n' \
  "#!$AOS_ENVOY_BASH/bin/bash" \
  "exec $AOS_ENVOY_JDK/bin/java -cp $AOS_ENVOY_ANTLR4_TOOL/share/java/envoy-antlr4-tool.jar org.antlr.v4.Tool \"\$@\"" \
  > "$cel_repo/bazel/antlr4-tool.sh"
chmod +x "$cel_repo/bazel/antlr4-tool.sh"

if [ "$AOS_ENVOY_IS_DARWIN_CROSS" = "1" ]; then
  # LuaJIT uses small generators while producing its target library.
  # Keep target flags captured by its configure wrapper, but build and
  # link those generators with native GCC so Linux can execute them.
  luajit_build="$TMPDIR/repo-overrides/com_github_luajit_luajit/luajit_build.sh"
  luajit_make="$TMPDIR/repo-overrides/com_github_luajit_luajit/src/Makefile"
  test -f "$luajit_build"
  test -f "$luajit_make"
  test "$(grep -Fc 'EXTRA_MAKE_ARGS=()' "$luajit_build")" = 1
  test "$(grep -Fc '    export CFLAGS=""' "$luajit_build")" = 2
  test "$(grep -Fc '  TARGET_XCFLAGS+= -DLUA_ROOT=\"$(PREFIX)\"' "$luajit_make")" = 1
  test "$(grep -Fc '  TARGET_XCFLAGS+= -DLUA_LJDIR=\"$(INSTALL_LJLIBD)\"' "$luajit_make")" = 1
  sed -i '/^EXTRA_MAKE_ARGS=()$/a\
EXTRA_MAKE_ARGS+=("HOST_CC='"$AOS_ENVOY_BUILD_GCC"'/bin/gcc" "TARGET_SYS=Darwin")' "$luajit_build"
  sed -i '0,/^    export CFLAGS=""$/s//    export CFLAGS=""\
    export LDFLAGS=""/' "$luajit_build"

  # foreign_cc's PREFIX is a disposable staging directory, not the
  # installed Envoy runtime prefix. Keep LuaJIT's ordinary /usr/local
  # module search defaults instead of compiling the staging paths into
  # Envoy's embedded Lua runtime.
  sed -i '/^  TARGET_XCFLAGS+= -DLUA_ROOT=\\"$(PREFIX)\\"$/d' "$luajit_make"
  sed -i '/^  TARGET_XCFLAGS+= -DLUA_LJDIR=\\"$(INSTALL_LJLIBD)\\"$/d' "$luajit_make"
else
  # LuaJIT runs minilua during its build. Keep that helper native
  # and omit target linker flags from its host link command.
  luajit_build="$TMPDIR/repo-overrides/com_github_luajit_luajit/luajit_build.sh"
  test -f "$luajit_build"
  test "$(grep -Fc 'EXTRA_MAKE_ARGS=()' "$luajit_build")" = 1
  sed -i '/^EXTRA_MAKE_ARGS=()$/a\
EXTRA_MAKE_ARGS+=("HOST_CC='"$AOS_ENVOY_BUILD_CC"'/bin/cc" "HOST_ALDFLAGS=")' "$luajit_build"
fi

# Afero's generated Gazelle BUILD file is missing strict deps for
# util.go. Rehydrate the needed x/text packages from the cached Go
# module sources so the offline Bazel build can resolve them.
text_src=""
for candidate in "$TMPDIR/repo-overrides/bazel_gazelle_go_repository_cache/pkg/mod/golang.org/x/text@"*; do
  if [ -d "$candidate/transform" ] && [ -d "$candidate/runes" ] && [ -d "$candidate/unicode/norm" ]; then
    text_src="$candidate"
    break
  fi
done
if [ -n "$text_src" ]; then
  text_repo="$TMPDIR/repo-overrides/org_golang_x_text"
  mkdir -p "$text_repo"
  cp -a "$text_src/." "$text_repo/"
  chmod -R u+rwx "$text_repo"
  touch "$text_repo/WORKSPACE"
  cp "$AOS_ENVOY_GO_STUBS/x_text/root.BUILD.bazel" "$text_repo/BUILD.bazel"
  cp "$AOS_ENVOY_GO_STUBS/x_text/transform.BUILD.bazel" "$text_repo/transform/BUILD.bazel"
  cp "$AOS_ENVOY_GO_STUBS/x_text/runes.BUILD.bazel" "$text_repo/runes/BUILD.bazel"
  cp "$AOS_ENVOY_GO_STUBS/x_text/unicode_norm.BUILD.bazel" "$text_repo/unicode/norm/BUILD.bazel"
  echo "common --override_repository=org_golang_x_text=$text_repo" >> .bazelrc

  afero_build="$TMPDIR/repo-overrides/com_github_spf13_afero/BUILD.bazel"
  if [ -f "$afero_build" ] && ! grep -q '@org_golang_x_text//runes' "$afero_build"; then
    "$AOS_ENVOY_GAWK/bin/awk" '
      { print }
      $0 ~ /"\/\/mem",/ {
        print "        \"@org_golang_x_text//runes:go_default_library\","
        print "        \"@org_golang_x_text//transform:go_default_library\","
        print "        \"@org_golang_x_text//unicode/norm:go_default_library\","
      }
    ' "$afero_build" > "$afero_build.tmp"
    mv "$afero_build.tmp" "$afero_build"
  fi
fi

# protoc-gen-star only uses golang.org/x/tools/imports for
# imports.Process("", in, nil). Provide a small local implementation
# rather than pulling in the full x/tools graph and its missing x/mod
# repository during Envoy's offline build.
tools_repo="$TMPDIR/repo-overrides/org_golang_x_tools"
mkdir -p "$tools_repo/imports"
touch "$tools_repo/WORKSPACE"
cp "$AOS_ENVOY_GO_STUBS/x_tools/root.BUILD.bazel" "$tools_repo/BUILD.bazel"
cp "$AOS_ENVOY_GO_STUBS/x_tools/imports.BUILD.bazel" "$tools_repo/imports/BUILD.bazel"
cp "$AOS_ENVOY_GO_STUBS/x_tools/imports.go" "$tools_repo/imports/imports.go"
echo "common --override_repository=org_golang_x_tools=$tools_repo" >> .bazelrc

pgs_go_build="$TMPDIR/repo-overrides/com_github_lyft_protoc_gen_star_v2/lang/go/BUILD.bazel"
if [ -f "$pgs_go_build" ] && ! grep -q '@org_golang_x_tools//imports' "$pgs_go_build"; then
  "$AOS_ENVOY_GAWK/bin/awk" '
    $0 ~ /deps = \["\/\/:protoc-gen-star"\],/ {
      print "    deps = ["
      print "        \"//:protoc-gen-star\","
      print "        \"@org_golang_x_tools//imports:imports\","
      print "    ],"
      next
    }
    { print }
    $0 ~ /"\/\/:protoc-gen-star",/ {
      print "        \"@org_golang_x_tools//imports:imports\","
    }
  ' "$pgs_go_build" > "$pgs_go_build.tmp"
  mv "$pgs_go_build.tmp" "$pgs_go_build"
fi

# Create fake-bin with tools that GCC/Go need to find
mkdir -p "$TMPDIR/fake-bin"

# GCC's collect2 needs to find LLD inside Bazel's restricted
# PATH. Sync mapped linker output before it is unmapped.
(
  unset CFLAGS CXXFLAGS CPPFLAGS LDFLAGS NIX_CFLAGS_COMPILE NIX_LDFLAGS
  unset AOS_HARDENING_ENABLE
  unset C_INCLUDE_PATH LIBRARY_PATH PKG_CONFIG_PATH
  "$AOS_ENVOY_BUILD_CC/bin/cc" -shared -fPIC -fuse-ld=bfd \
    -o "$TMPDIR/linker-mmap-sync.so" \
    "$AOS_ENVOY_LINKER_MMAP_SYNC_C"
)
{
  printf '%s\n' "#!$AOS_ENVOY_BASH/bin/bash"
  printf '%s\n' 'export LD_PRELOAD="$TMPDIR/linker-mmap-sync.so${LD_PRELOAD:+:$LD_PRELOAD}"'
  printf '%s\n' "exec $AOS_ENVOY_LLVM/bin/ld.lld \"\$@\""
} > "$TMPDIR/fake-bin/ld.lld"
chmod +x "$TMPDIR/fake-bin/ld.lld"
ln -sf ld.lld "$TMPDIR/fake-bin/ld"
echo "build --linkopt=-B$TMPDIR/fake-bin" >> .bazelrc
echo "build --host_linkopt=-B$TMPDIR/fake-bin" >> .bazelrc
echo "build --action_env=COMPILER_PATH=$TMPDIR/fake-bin" >> .bazelrc

# Provide a fake git — bazel/get_workspace_status calls git for revision info
{
  printf '%s\n' "#!$AOS_ENVOY_BASH/bin/bash"
  printf '%s\n' '# Fake git for workspace status — return empty/dummy values'
  printf '%s\n' 'case "$*" in'
  printf '%s\n' '  *rev-parse*HEAD*) echo "0000000000000000000000000000000000000000" ;;'
  printf '%s\n' '  *rev-parse*) echo "unknown" ;;'
  printf '%s\n' "  *describe*) echo \"v$AOS_ENVOY_VERSION\" ;;"
  printf '%s\n' '  *status*) echo "" ;;'
  printf '%s\n' '  *diff*) exit 0 ;;'
  printf '%s\n' '  *log*) echo "" ;;'
  printf '%s\n' '  *) echo "" ;;'
  printf '%s\n' 'esac'
  printf '%s\n' 'exit 0'
} > "$TMPDIR/fake-bin/git"
chmod +x "$TMPDIR/fake-bin/git"
export PATH="$TMPDIR/fake-bin:$PATH"

if [ "$AOS_ENVOY_IS_DARWIN_CROSS" = "1" ]; then
  # mkBazelPackage supplies Linux compatibility link paths for ordinary
  # native builds. Retain them for host actions, but keep every ELF-only
  # option out of the Darwin target link.
  sed -i \
    -e "\|^build --linkopt=-L$AOS_BAZEL_RUST_LINK_LIBS$|d" \
    -e "\|^build --linkopt=-L$GLIBC/lib$|d" \
    -e "\|^build --linkopt=-Wl,-dynamic-linker,$INTERP$|d" \
    -e "\|^build --linkopt=-Wl,-rpath,$GLIBC/lib$|d" \
    -e "\|^build --linkopt=-B$TMPDIR/fake-bin$|d" \
    -e "\|^build --action_env=COMPILER_PATH=$TMPDIR/fake-bin$|d" \
    .bazelrc

  # Bazel discovers @local_config_cc before selecting the explicit
  # Darwin target crosstool.  Run that discovery with the native GCC
  # toolchain and without target SDK identity; otherwise it records the
  # Darwin SDK as the only builtin include root for Linux host actions.
  unset AOS_CROSS_COMPILING AOS_TARGET_ARCH AOS_TARGET_PLATFORM
  unset MACOSX_DEPLOYMENT_TARGET SDKROOT
  export CC="$AOS_ENVOY_BUILD_GCC/bin/gcc"
  export CXX="$AOS_ENVOY_BUILD_GCC/bin/g++"
  export AR="$AOS_ENVOY_BUILD_GCC/bin/ar"
  export LD="$AOS_ENVOY_BUILD_GCC/bin/ld"
  export NM="$AOS_ENVOY_BUILD_GCC/bin/nm"
  export OBJCOPY="$AOS_ENVOY_BUILD_GCC/bin/objcopy"
  export OBJDUMP="$AOS_ENVOY_BUILD_GCC/bin/objdump"
  export RANLIB="$AOS_ENVOY_BUILD_GCC/bin/ranlib"
  export STRIP="$AOS_ENVOY_BUILD_GCC/bin/strip"
  echo "build --action_env=CC=$PWD/aos-darwin-toolchain/compiler" >> .bazelrc
  echo "build --action_env=CXX=$PWD/aos-darwin-toolchain/compiler" >> .bazelrc
  echo "build --host_action_env=CC=$AOS_ENVOY_BUILD_GCC/bin/gcc" >> .bazelrc
  echo "build --host_action_env=CXX=$AOS_ENVOY_BUILD_GCC/bin/g++" >> .bazelrc
  echo "build --host_action_env=COMPILER_PATH=$TMPDIR/fake-bin" >> .bazelrc

  for leaked_flag in dynamic-linker noexecstack unresolved-symbols; do
    if grep '^build --linkopt=' .bazelrc | grep -q -- "$leaked_flag"; then
      echo "ELF-only $leaked_flag flag leaked into the Darwin target" >&2
      exit 1
    fi
  done
fi

if [ "$AOS_ENVOY_IS_LINUX_CROSS" = "1" ]; then
  # Generic Bazel setup emits link options for the native execution
  # runtime. The target compiler launcher supplies the matching target
  # interpreter, libraries, and RPATH instead.
  sed -i \
    -e "\|^build --linkopt=-L$AOS_BAZEL_RUST_LINK_LIBS$|d" \
    -e "\|^build --linkopt=-L$GLIBC/lib$|d" \
    -e "\|^build --linkopt=-Wl,-dynamic-linker,$INTERP$|d" \
    -e "\|^build --linkopt=-Wl,-rpath,$GLIBC/lib$|d" \
    -e "\|^build --linkopt=-B$TMPDIR/fake-bin$|d" \
    -e "\|^build --action_env=COMPILER_PATH=$TMPDIR/fake-bin$|d" \
    .bazelrc

  # local_config_cc owns native host actions. Target actions use the
  # explicit cross toolchain selected by bazelFlags.
  unset AOS_CROSS_COMPILING AOS_TARGET_ARCH AOS_TARGET_PLATFORM
  export CC="$AOS_ENVOY_BUILD_GCC/bin/gcc"
  export CXX="$AOS_ENVOY_BUILD_GCC/bin/g++"
  export AR="$AOS_ENVOY_BUILD_GCC/bin/ar"
  export LD="$AOS_ENVOY_BUILD_GCC/bin/ld"
  export NM="$AOS_ENVOY_BUILD_GCC/bin/nm"
  export OBJCOPY="$AOS_ENVOY_BUILD_GCC/bin/objcopy"
  export OBJDUMP="$AOS_ENVOY_BUILD_GCC/bin/objdump"
  export RANLIB="$AOS_ENVOY_BUILD_GCC/bin/ranlib"
  export STRIP="$AOS_ENVOY_BUILD_GCC/bin/strip"
  echo "build --action_env=CC=$PWD/aos-linux-cross-toolchain/compiler" >> .bazelrc
  echo "build --action_env=CXX=$PWD/aos-linux-cross-toolchain/compiler" >> .bazelrc
  echo "build --host_action_env=CC=$AOS_ENVOY_BUILD_GCC/bin/gcc" >> .bazelrc
  echo "build --host_action_env=CXX=$AOS_ENVOY_BUILD_GCC/bin/g++" >> .bazelrc
  echo "build --host_action_env=COMPILER_PATH=$TMPDIR/fake-bin" >> .bazelrc
fi
