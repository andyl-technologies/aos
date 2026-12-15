# Build-only verification for Linux-produced Darwin Go and Rust toolchains.
# Embedded via builtins.readFile from tests/build/darwin-language-toolchains.nix
# after the toolchain and smoke-consumer store paths are assigned.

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

test "$(cat "$x86_go/nix-support/aos-target-platform")" = x86_64-darwin
test "$(cat "$arm_go/nix-support/aos-target-platform")" = aarch64-darwin
verify_macho "$x86_go/bin/go" X86_64
verify_macho "$x86_go/pkg/tool/darwin_amd64/compile" X86_64
verify_macho "$arm_go/bin/go" ARM64
verify_macho "$arm_go/pkg/tool/darwin_arm64/compile" ARM64

test "$(cat "$x86_rust/nix-support/aos-target-platform")" = x86_64-darwin
test "$(cat "$arm_rust/nix-support/aos-target-platform")" = aarch64-darwin
test "$(cat "$x86_rust_dev/nix-support/aos-target-platform")" = x86_64-darwin
test "$(cat "$arm_rust_dev/nix-support/aos-target-platform")" = aarch64-darwin
verify_macho "$x86_rust/bin/rustc" X86_64
verify_macho "$x86_rust/bin/cargo" X86_64
verify_macho "$arm_rust/bin/rustc" ARM64
verify_macho "$arm_rust/bin/cargo" ARM64
test -n "$(find "$x86_rust/lib/rustlib/x86_64-apple-darwin/lib" -name 'libstd-*.rlib' -print -quit)"
test -n "$(find "$arm_rust/lib/rustlib/aarch64-apple-darwin/lib" -name 'libstd-*.rlib' -print -quit)"
test -n "$(find "$x86_rust/lib/rustlib/wasm32-unknown-unknown/lib" -name 'libstd-*.rlib' -print -quit)"
test -n "$(find "$arm_rust/lib/rustlib/wasm32-unknown-unknown/lib" -name 'libstd-*.rlib' -print -quit)"

test "$(cat "$x86_cargo_smoke/nix-support/aos-target-platform")" = x86_64-darwin
test "$(cat "$arm_cargo_smoke/nix-support/aos-target-platform")" = aarch64-darwin
test "$(cat "$x86_go_smoke/nix-support/aos-target-platform")" = x86_64-darwin
test "$(cat "$arm_go_smoke/nix-support/aos-target-platform")" = aarch64-darwin
verify_macho "$x86_cargo_smoke/bin/aos-darwin-rust-smoke" X86_64
verify_macho "$arm_cargo_smoke/bin/aos-darwin-rust-smoke" ARM64
verify_macho "$x86_go_smoke/bin/aos-darwin-go-smoke" X86_64
verify_macho "$arm_go_smoke/bin/aos-darwin-go-smoke" ARM64

mkdir -p "$out"
printf 'PASS\n' > "$out/result"
