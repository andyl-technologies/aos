{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase2.shmemGeneratedHeader",
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-shmem-generated-header";
    version = "0";
    src = crucibleSrc;

    buildDeps = [
      pkgs.coreutils
      pkgs.diffutils
      pkgs.rust
      pkgs.sed
    ];

    phases = [
      {
        name = "unpack";
        script = ''
          cp -R "$src" source
          chmod -R u+w source
          cd source
        '';
      }
      {
        name = "configure";
        script = ''
          export CARGO_HOME="$TMPDIR/cargo"
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          mkdir -p "$CARGO_HOME" .cargo
          if [ -f "${cargoDeps}/.cargo/config.toml" ]; then
            sed "s|@vendor@|${cargoDeps}|g" "${cargoDeps}/.cargo/config.toml" \
              > .cargo/config.toml
          else
            printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "${cargoDeps}"\n\n' \
              > .cargo/config.toml
          fi
        '';
      }
      {
        name = "run-shmem-generated-header";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi

          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-shmem-generated-header-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-shmem \
            --test generated_abi_header \
            -- --test-threads=1

          cargo run \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-shmem-generated-header-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-shmem \
            --example crucible-shmem-abi-header \
            --quiet \
            > "$TMPDIR/crucible_shmem_abi.h.regenerated"

          diff -u \
            crates/crucible/crucible-qemu-shmem/include/crucible_shmem_abi.h \
            "$TMPDIR/crucible_shmem_abi.h.regenerated"

          cat > "$TMPDIR/crucible-shmem-header-probe.c" <<'EOF'
          #include "crucible_shmem_abi.h"

          int main(void) {
            return (int)(
              sizeof(crucible_shmem_region_header) +
              sizeof(crucible_shmem_node_slot) +
              sizeof(crucible_shmem_ring_header) +
              sizeof(crucible_shmem_frame_entry) +
              sizeof(crucible_shmem_coverage_entry) +
              offsetof(crucible_shmem_frame_entry, data)
            ) == 0;
          }
          EOF
          cc -std=c11 -Wall -Wextra -Werror \
            -I crates/crucible/crucible-qemu-shmem/include \
            -c "$TMPDIR/crucible-shmem-header-probe.c" \
            -o "$TMPDIR/crucible-shmem-header-probe.o"
        '';
      }
      {
        name = "write-result";
        script = ''
          set -eu
          mkdir -p "$out"
          cp crates/crucible/crucible-qemu-shmem/include/crucible_shmem_abi.h "$out/crucible_shmem_abi.h"
          cat > "$out/result" <<'RESULT'
          PASS
          check=${attrPath}
          gate=gate:abi-conformance
          generated_header=crucible_shmem_abi.h
          committed_header_diff=checked
          c_static_asserts=compiled
          RESULT
        '';
      }
    ];
  }
