# OpenJDK requires its native BuildC compiler to match the target Clang
# toolchain. Wrap AOS Clang with the same hermetic glibc and GCC discovery that
# the native cc wrapper supplies to GCC.
set -eu
real_libc=$(cat "@bootstrapTools@/nix-support/orig-libc")
real_libc_dev=$(cat "@bootstrapTools@/nix-support/orig-libc-dev")
dynamic_linker=$(cat "@bootstrapTools@/nix-support/dynamic-linker")
gcc_dir=$(dirname "$("@gcc@/bin/gcc" -print-libgcc-file-name)")
compiler_flags=()
if [ "@compiler@" = clang++ ]; then
  compiler_flags=(@cxxExtraFlag@)
fi
linking=true
for arg in "$@"; do
  case "$arg" in
    -c|-E|-S|-fsyntax-only) linking=false ;;
  esac
done
link_flags=()
if $linking; then
  link_flags=(
    -L"$real_libc/lib"
    -Wl,-dynamic-linker="$dynamic_linker"
    -Wl,-rpath,"$real_libc/lib"
  )
fi
exec "@llvm@/bin/@compiler@" \
  --gcc-install-dir="$gcc_dir" \
  -idirafter "$real_libc_dev/include" \
  -B"$real_libc/lib" -B"$gcc_dir" \
  "${compiler_flags[@]}" "${link_flags[@]}" "$@"
