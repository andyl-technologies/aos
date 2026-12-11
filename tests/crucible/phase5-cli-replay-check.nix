{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase5.cliReplayCheck",
  dependencies ? [],
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
  networkInitramfs = import ./phase2-qemu-live-network-io-guest.nix {inherit pkgs;};
in
  pkgs.mkDerivation {
    pname = "crucible-phase5-cli-replay-check";
    version = "0";
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    runtimeDeps = [pkgs.sqlite];
    src = crucibleSrc;

    buildDeps = [
      pkgs.coreutils
      pkgs.crucible
      pkgs.rust
      pkgs.sed

      pkgs.pkg-config
      pkgs.sqlite
    ];

    ATTR_PATH = attrPath;
    DEPENDENCY_COUNT = toString (builtins.length dependencies);
    DEPENDENCY_PATHS = builtins.concatStringsSep ":" dependencies;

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
        name = "run-cli-replay-check";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          cd crates
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-cli-replay-check-target" \
            -p crucible-cli \
            cli_replay \
            -- --test-threads=1
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-cli-replay-check-target" \
            -p crucible-cli \
            live_qemu_replay_contract \
            -- --test-threads=1
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-cli-replay-check-target" \
            -p crucible-cli \
            terminal_fingerprint_capture \
            -- --test-threads=1
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-cli-replay-check-target" \
            -p crucible-cli \
            --test gate_e2e_determinism \
            e2e_artifact_component_replays_across_modeled_machine_profiles \
            -- --test-threads=1
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-cli-replay-check-target" \
            -p crucible-cli \
            cli_help_surface_rejects_unimplemented_future_flags \
            -- --test-threads=1
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-cli-replay-check-target" \
            -p crucible-cli \
            cli_exit_machine_readable_replay_check_jsonl_reports_final_outcome \
            -- --test-threads=1
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-cli-replay-check-target" \
            -p crucible-cli \
            cli_exit_machine_readable_replay_to_savepoint_jsonl_reports_final_outcome \
            -- --test-threads=1

          artifact_dir="$TMPDIR/crucible-live-replay-artifacts"
          store_dir="$TMPDIR/crucible-live-replay-store"
          producer_log="$TMPDIR/crucible-live-replay-producer.jsonl"
          mkdir -p "$artifact_dir" "$store_dir"
          set +e
          CRUCIBLE_INITRD="${networkInitramfs}/initrd.img" \
            CRUCIBLE_RUN_STATE_ROOT="$TMPDIR/crucible-live-replay-producer-state" \
            "${pkgs.crucible}/bin/crucible" \
            --backend qemu \
            --seed 42 \
            --format jsonl \
            --trace "$producer_log" \
            --artifact-dir "$artifact_dir" \
            --store "$store_dir" \
            run \
            ../tests/crucible/fixtures/happy-path.scenario.toml \
            --max-quanta 1 \
            --save-on fail \
            > "$TMPDIR/crucible-live-replay-producer.out"
          producer_status=$?
          set -e
          test "$producer_status" -eq 2
          artifact=$(find "$artifact_dir" -type f -name 'repro-timeout-*.crucible' -print -quit)
          test -n "$artifact"
          # Trace files contain only the artifact-owned canonical log. The
          # CLI emits its self-referential final outcome to stdout after the
          # artifact digest is known, so it is deliberately absent here.
          cp "$producer_log" "$TMPDIR/crucible-live-replay-check.jsonl"

          CRUCIBLE_INITRD="${networkInitramfs}/initrd.img" \
            CRUCIBLE_RUN_STATE_ROOT="$TMPDIR/crucible-live-replay-ordinary-state" \
            "${pkgs.crucible}/bin/crucible" \
            --backend qemu \
            --format jsonl \
            --store "$store_dir" \
            replay "$artifact" \
            > "$TMPDIR/crucible-live-replay.out"
          CRUCIBLE_INITRD="${networkInitramfs}/initrd.img" \
            CRUCIBLE_RUN_STATE_ROOT="$TMPDIR/crucible-live-replay-check-state" \
            "${pkgs.crucible}/bin/crucible" \
            --backend qemu \
            --format jsonl \
            --store "$store_dir" \
            replay "$artifact" \
            --check "$TMPDIR/crucible-live-replay-check.jsonl" \
            > "$TMPDIR/crucible-live-replay-check.out"
          CRUCIBLE_INITRD="${networkInitramfs}/initrd.img" \
            CRUCIBLE_RUN_STATE_ROOT="$TMPDIR/crucible-live-replay-bisect-state" \
            "${pkgs.crucible}/bin/crucible" \
            --backend qemu \
            --format jsonl \
            --store "$store_dir" \
            replay "$artifact" \
            --bisect "$artifact" \
            > "$TMPDIR/crucible-live-replay-bisect.out"
          grep -q '"kind":"replay_reduction".*status=reexecuted' \
            "$TMPDIR/crucible-live-replay.out"
          grep -q '"kind":"replay_live_qemu".*validation=passed.*producer=campaign-run' \
            "$TMPDIR/crucible-live-replay.out"
          grep -q '"kind":"replay_check".*status=byte-identical' \
            "$TMPDIR/crucible-live-replay-check.out"
          grep -q '"kind":"replay_bisect".*status=byte-identical' \
            "$TMPDIR/crucible-live-replay-bisect.out"
        '';
      }
      {
        name = "write-result";
        script = ''
          set -eu
          mkdir -p "$out"
          cat > "$out/result" <<'RESULT'
          PASS
          check=$ATTR_PATH
          status=complete
          evidence_scope=replay-model-and-live-qemu-process-validation
          component=crucible-cli
          replay_check=byte-identical-canonical-log
          replay_to_schedule_prefix=typed-payload-backed
          replay_to_materialization=model-temporal-graph
          replay_machine_independent=mock-host-profile
          replay_process=live-qemu-ordinary,check,both-bisect-sides,to-savepoint-target-validation
          producer_contract_matrix=campaign-run,verify,search,fuzz
          dependencies=$DEPENDENCY_COUNT
          RESULT
        '';
      }
    ];
  }
