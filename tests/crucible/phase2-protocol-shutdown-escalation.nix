{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase2.protocolShutdownEscalation",
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-protocol-shutdown-escalation";
    version = "0";
    src = crucibleSrc;

    runtimeDeps = [pkgs.sqlite];

    buildDeps = [
      pkgs.sqlite
      pkgs.coreutils
      pkgs.grep
      pkgs.qemu-crucible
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
        name = "run-protocol-shutdown-escalation";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          CRUCIBLE_QEMU_SHUTDOWN_TEST_BINARY="${pkgs.qemu-crucible}/bin/qemu-system-x86_64" \
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-protocol-shutdown-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-host \
            --test shutdown \
            -- --test-threads=1
        '';
      }
      {
        name = "write-result";
        script = ''
          set -eu
          mkdir -p "$out"
          cat > "$out/result" <<'RESULT'
          PASS
          check=${attrPath}
          gate=gate:control-responsive
          rust_test=crucible_qemu_host::shutdown
          real_qemu_proof=crucible_qemu_host::shutdown::unix_adapter_reaps_real_qemu_child_when_polite_channels_fail
          order=Quit,QMP-quit,SIGTERM,SIGKILL,reap
          no_leak=real-qemu-child-reaped
          RESULT
        '';
      }
    ];
  }
