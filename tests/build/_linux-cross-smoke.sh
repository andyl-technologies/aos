# Linux-hosted AArch64 cross-toolchain smoke check extracted from tests/build/linux-cross-smoke.nix.
# Embedded via builtins.readFile after cross toolchain and fixture store path exports.

mkdir -p "$out/bin"

printf '%s\n' \
  '#include <stdio.h>' \
  'int main(void) { return puts("aos Linux C cross smoke") < 0; }' \
  > smoke.c
"$CC" smoke.c -o "$out/bin/aos-linux-c-smoke"

printf '%s\n' \
  '#include <iostream>' \
  'int main() { std::cout << "aos Linux C++ cross smoke\\n"; return 0; }' \
  > smoke.cc
"$CXX" smoke.cc -o "$out/bin/aos-linux-cxx-smoke"
"$CC" -fuse-ld=gold smoke.c -o "$out/bin/aos-linux-gold-smoke"

for executable in \
  "$out/bin/aos-linux-c-smoke" \
  "$out/bin/aos-linux-cxx-smoke" \
  "$out/bin/aos-linux-gold-smoke"; do
  "$READELF" -h "$executable" | grep -Fq 'Machine:                           AArch64'
  "$READELF" -l "$executable" | grep -Fq "$DYNAMIC_LINKER"
done

"$LD_GOLD" --version | grep -Fq 'GNU gold'

"$READELF" -d "$out/bin/aos-linux-cxx-smoke" | grep -Fq 'Shared library: [libstdc++.so.6]'
"$READELF" -d "$out/bin/aos-linux-cxx-smoke" | grep -Fq "$COMPILER_RUNTIME_DIR"
for runtime_lib in "$COMPILER_RUNTIME_DIR/libstdc++.so.6" "$COMPILER_RUNTIME_DIR/libgcc_s.so.1"; do
  "$READELF" -d "$runtime_lib" | grep -Fq "Library runpath: [$TARGET_GLIBC_LIB:\$ORIGIN]"
done

for package in "$TARGET_BASH" "$TARGET_COREUTILS"; do
  grep -Fx "$TARGET_SYSTEM" "$package/nix-support/aos-target-platform"
done
for executable in "$TARGET_BASH/bin/bash" "$TARGET_COREUTILS/bin/coreutils"; do
  "$READELF" -h "$executable" | grep -Fq 'Machine:                           AArch64'
done

grep -Fx 'package fixup preserved' "$CUSTOM_FIXUP/custom-fixup"
shared_sections=$("$READELF" -S "$SHARED_FIXUP/bin/shared-fixup")
case "$shared_sections" in
  *.debug_info*)
    echo 'shared cross fixup retained debug sections' >&2
    exit 1
    ;;
esac
for archive in \
  "$DEFAULT_FIXUP/libdefault-fixup.a" \
  "$SHARED_FIXUP/libshared-fixup.a"; do
  archive_sections=$("$READELF" -S "$archive")
  case "$archive_sections" in
    *.debug_info*)
      echo "cross fixup retained debug sections in $archive" >&2
      exit 1
      ;;
  esac
  if grep -aFq "$CROSS_GCC" "$archive"; then
    echo "cross fixup retained compiler reference in $archive" >&2
    exit 1
  fi
done
