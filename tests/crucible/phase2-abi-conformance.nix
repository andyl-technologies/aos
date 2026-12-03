{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase2.abiConformance",
  dependencies ? [],
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-abi-conformance";
    version = "0";
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    runtimeDeps = [pkgs.sqlite];
    src = crucibleSrc;

    buildDeps =
      [
        pkgs.grep
        pkgs.rust
        pkgs.sed

        pkgs.pkg-config
        pkgs.sqlite
      ]
      ++ dependencies;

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
        name = "run-abi-conformance-gate";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi

          # Cargo treats a filter that selects zero tests as success. Each
          # ABI owner is therefore listed first, with both its exact current
          # cardinality and one canonical owner test checked before execution.
          require_test_set() {
            expected_count="$1"
            label="$2"
            exact_test="$3"
            shift 3

            list_file="$TMPDIR/abi-conformance-$label-tests.list"
            cargo test \
              --frozen \
              --offline \
              --target-dir "$TMPDIR/crucible-abi-conformance-target" \
              --manifest-path crates/Cargo.toml \
              "$@" \
              -- --list > "$list_file"

            actual_count=$(grep -c ': test$' "$list_file" || :)
            if [ "$actual_count" -ne "$expected_count" ]; then
              echo "$label registered $actual_count ABI tests; expected $expected_count" >&2
              cat "$list_file" >&2
              exit 1
            fi
            if ! grep -Fxq "$exact_test: test" "$list_file"; then
              echo "$label did not register canonical ABI test $exact_test" >&2
              cat "$list_file" >&2
              exit 1
            fi
          }

          require_test_set 4 harness \
            gate_abi_conformance_is_implemented_in_catalog_and_targets \
            -p crucible-test-support --test gate_abi_conformance
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-test-support \
            --test gate_abi_conformance \
            -- --test-threads=1
          require_test_set 5 shmem \
            gate_cases::gate_abi_conformance_checks_generated_header_and_golden_vectors \
            -p crucible-qemu-shmem --test gate_abi_conformance
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-shmem \
            --test gate_abi_conformance \
            -- --test-threads=1
          require_test_set 17 protocol \
            protocol_abi_conformance_runs_named_checks \
            -p crucible-qemu-protocol --test gate_abi_conformance
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-protocol \
            --test gate_abi_conformance \
            -- --test-threads=1
          require_test_set 7 protocol-golden \
            golden_vectors_match_canonical_codec_bytes \
            -p crucible-qemu-protocol --test golden_vectors
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-protocol \
            --test golden_vectors \
            -- --test-threads=1
          require_test_set 3 protocol-doorbell \
            doorbell_abi::tests::doorbell_abi_vectors_cover_x86_64_and_aarch64 \
            -p crucible-qemu-protocol doorbell_abi
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-protocol \
            doorbell_abi \
            -- --test-threads=1
          require_test_set 6 api \
            rpc_abi_conformance_runs_named_checks \
            -p crucible-control-api --test gate_abi_conformance
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-control-api \
            --test gate_abi_conformance \
            -- --test-threads=1
          require_test_set 8 plugin-io-wire \
            io_wire_fuzz::tests::io_wire_regression_corpus_exercises_block_and_9p_wire_cases \
            -p crucible-qemu-plugin --lib io_wire_fuzz
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-plugin \
            --lib io_wire_fuzz \
            -- --test-threads=1
          require_test_set 54 plugin-doorbell \
            whitebox_doorbell::tests::whitebox_registration_off_mode_installs_no_trap_and_preserves_black_box \
            -p crucible-qemu-plugin --lib whitebox_doorbell
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-plugin \
            --lib whitebox_doorbell \
            -- --test-threads=1
          require_test_set 2 plugin-owner \
            plugin_links_expected_protocol_and_shmem_abi_versions \
            -p crucible-qemu-plugin --test gate_abi_conformance
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-plugin \
            --test gate_abi_conformance \
            -- --test-threads=1
          require_test_set 5 guest \
            guest_cli_verbs_encode_shared_marker_payloads \
            -p crucible-guest --test gate_abi_conformance
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-guest \
            --test gate_abi_conformance \
            -- --test-threads=1
          require_test_set 2 engine \
            gate_abi_conformance_engine_aggregates_boundary_abi_owners \
            -p crucible-engine --features test-double --test gate_abi_conformance
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-engine \
            --features test-double \
            --test gate_abi_conformance \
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
          gate=gate:abi-conformance
          shmem_vectors=generated-header,layout-fixture,spsc-structure-aware,spsc-snapshot-byte-codec
          protocol_vectors=hello,hello-ack,setup-payload,setup-ack,quit
          rpc_vectors=hello-request,hello-response,attached,send-request,send-response,event-effect-applied
          plugin_io_wire_fuzz=phase2-protocol-codec-fuzz-run-qemu-plugin-io-wire-fuzz
          plugin_io_wire_fuzz_executed=true
          doorbell_abi_unit_targets_executed=true
          guest_abi_target_executed=true
          engine_abi_aggregate=true
          zero_test_guards=exact-count-and-canonical-owner
          version_bump_rule=shmem+protocol+rpc-golden-corpora
          rpc_exact_version_rejection=true
          reference_client_scope=implemented
          RESULT
        '';
      }
    ];
  }
