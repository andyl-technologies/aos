# Build-only verification for Linux-produced Darwin compiler and runtime tools.
# Embedded via builtins.readFile from tests/build/darwin-interpreters.nix after
# the target package store paths are assigned.

verify_output() {
  output=$1
  platform=$2
  test "$(cat "$output/nix-support/aos-target-platform")" = "$platform"
}

verify_macho() {
  executable=$1
  expected_cpu=$2
  header=$(llvm-objdump --macho --private-header "$executable")
  if ! printf '%s\n' "$header" | grep -q "$expected_cpu"; then
    echo "unexpected Mach-O architecture in $executable: expected $expected_cpu" >&2
    printf '%s\n' "$header" >&2
    exit 1
  fi
}

verify_output "$x86_llvm" x86_64-darwin
verify_output "$x86_nodejs" x86_64-darwin
verify_output "$x86_perl" x86_64-darwin
verify_output "$x86_python3" x86_64-darwin
verify_output "$x86_python3_3_12" x86_64-darwin
verify_macho "$x86_llvm/bin/clang" X86_64
verify_macho "$x86_nodejs/bin/node" X86_64
verify_macho "$x86_perl/bin/perl" X86_64
verify_macho "$x86_python3/bin/python3" X86_64
verify_macho "$x86_python3_3_12/bin/python3" X86_64

verify_output "$arm_llvm" aarch64-darwin
verify_output "$arm_nodejs" aarch64-darwin
verify_output "$arm_perl" aarch64-darwin
verify_output "$arm_python3" aarch64-darwin
verify_output "$arm_python3_3_12" aarch64-darwin
verify_macho "$arm_llvm/bin/clang" ARM64
verify_macho "$arm_nodejs/bin/node" ARM64
verify_macho "$arm_perl/bin/perl" ARM64
verify_macho "$arm_python3/bin/python3" ARM64
verify_macho "$arm_python3_3_12/bin/python3" ARM64

mkdir -p "$out"
printf 'PASS\n' > "$out/result"
