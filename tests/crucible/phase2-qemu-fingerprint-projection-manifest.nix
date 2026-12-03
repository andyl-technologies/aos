{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  # To audit a pin refresh, set BASELINE_MANIFESTS to this gate's successful
  # output from the prior revision and run:
  #
  # BASELINE_MANIFESTS=/nix/store/... nix-build --no-out-link --expr '
  #   let repo = import ./. {}; in import
  #   ./tests/crucible/phase2-qemu-fingerprint-projection-manifest.nix {
  #     inherit (repo) pkgs lib; refreshMode = true;
  #     baselineManifests = builtins.storePath
  #       (builtins.getEnv "BASELINE_MANIFESTS");
  #   }'
  #
  # Review manifest-inventory.tsv and manifest-row-diff.tsv before changing
  # the fail-closed pins used by the normal check attribute.
  refreshMode ? false,
  baselineManifests ? null,
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
in
  pkgs.mkDerivation {
    pname =
      "crucible-phase2-qemu-fingerprint-projection-manifest"
      + lib.optionalString refreshMode "-refresh";
    version = "0";
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    src = crucibleSrc;

    buildDeps = [
      pkgs.coreutils
      pkgs.glib
      pkgs.glib.dev
      pkgs.jq
      pkgs.pkg-config
      pkgs.rust
      pkgs.sed
      pkgs.sqlite
      qemuPackage
    ];
    runtimeDeps = [pkgs.sqlite];

    phases = [
      {
        name = "unpack";
        script = ''
          cp -R "$src" source
          chmod -R u+w source
        '';
      }
      {
        name = "configure-rust";
        script = ''
          export CARGO_HOME="$TMPDIR/cargo"
          export RUSTFLAGS="-C link-arg=-Wl,-rpath,${pkgs.sqlite}/lib"
          mkdir -p source/.cargo
          if [ -f "${cargoDeps}/.cargo/config.toml" ]; then
            sed "s|@vendor@|${cargoDeps}|g" "${cargoDeps}/.cargo/config.toml" \
              > source/.cargo/config.toml
          else
            printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "${cargoDeps}"\n\n' \
              > source/.cargo/config.toml
          fi
        '';
      }
      {
        name = "verify-launch-derived-catalog";
        script = ''
          cd source
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/fingerprint-projection-manifest-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-host \
            --lib \
            fingerprint_projection \
            -- --test-threads=1
          cd ..
        '';
      }
      {
        name = "build-fault-manifest-plugin";
        script = ''
          set -eu

          "$CC" -shared -fPIC -Wall -Wextra -Werror \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            $(pkg-config --cflags glib-2.0) \
            ${./phase2-qemu-fingerprint-projection-manifest.c} \
            -o fault-manifest-plugin.so \
            $(pkg-config --libs glib-2.0)
        '';
      }
      {
        name = "verify-exact-projection-manifests";
        script = ''
          set -eu
          mkdir -p "$out"

          refresh_mode=${
            if refreshMode
            then "true"
            else "false"
          }
          baseline_dir=${
            if baselineManifests == null
            then "''"
            else lib.escapeShellArg (toString baselineManifests)
          }
          printf '%b\n' \
            'profile\texpected_sections\tactual_sections\texpected_digest\tactual_digest' \
            > "$out/manifest-inventory.tsv"
          printf '%b\n' \
            'profile\trow_index\tchange\told_identity\tnew_identity\told_vmsd_version\tnew_vmsd_version\told_projection_version\tnew_projection_version\told_projection_schema\tnew_projection_schema' \
            > "$out/manifest-row-diff.tsv"

          query_manifest() {
            name="$1"
            expected_sections="$2"
            expected_digest="$3"
            qemu="$4"
            shift 4

            {
              printf '%s\n' '{"execute":"qmp_capabilities"}'
              printf '%s\n' \
                '{"execute":"query-crucible-fingerprint-projection-manifest"}'
              printf '%s\n' '{"execute":"quit"}'
            } | timeout -k 5 30 "$qemu" "$@" -S -qmp stdio \
              > "$out/$name.json" 2> "$out/$name.stderr"

            jq -e -s \
              --argjson sections "$expected_sections" \
              '
                [.[] | select(.return.digest?) | .return] as $manifests |
                ($manifests | length) == 1 and
                $manifests[0]["schema-version"] == 4 and
                $manifests[0].sections == $sections and
                ($manifests[0].rows | length) == $sections and
                all($manifests[0].rows[];
                  . as $row |
                  (keys | sort) == (["domain", "id", "instance",
                    "projection-schema", "projection-version",
                    "vmsd-name", "vmsd-version"] | sort) and
                  ($row["projection-version"] |
                    type == "number" and . >= 1) and
                  ($row.id | length) > 0 and
                  ($row["vmsd-name"] | length) > 0 and
                  ($row["projection-schema"] |
                    startswith("crucible.qemu.") and
                    endswith(".v" +
                      ($row["projection-version"] | tostring))))
              ' "$out/$name.json" > /dev/null || {
                cat "$out/$name.json" >&2
                cat "$out/$name.stderr" >&2
                return 1
              }

            jq -e -s '[.[] | select(.return.digest?) | .return][0]' \
              "$out/$name.json" > "$out/$name.manifest.json"
            actual_sections=$(jq -r '.sections' "$out/$name.manifest.json")
            actual_digest=$(jq -r '.digest' "$out/$name.manifest.json")
            printf '%s\t%s\t%s\t%s\t%s\n' \
              "$name" "$expected_sections" "$actual_sections" \
              "$expected_digest" "$actual_digest" \
              >> "$out/manifest-inventory.tsv"

            if [ "$refresh_mode" = false ] && \
              [ "$actual_digest" != "$expected_digest" ]; then
              echo "$name: projection manifest digest mismatch" >&2
              echo "expected: $expected_digest" >&2
              echo "actual:   $actual_digest" >&2
              return 1
            fi

            if [ -n "$baseline_dir" ]; then
              jq -r -n \
                --arg profile "$name" \
                --slurpfile old "$baseline_dir/$name.json" \
                --slurpfile new "$out/$name.manifest.json" '
                  def identity:
                    if . == null then "-"
                    else ([.domain, .id, .instance] | map(tostring) | join("/"))
                    end;
                  def value($name):
                    if . == null then "-" else (.[$name] | tostring) end;
                  ([$old[] | select(.return.digest?) | .return][0].rows) as $old_rows |
                  ($new[0].rows) as $new_rows |
                  range(0; ([$old_rows | length, $new_rows | length] | max)) as $index |
                  $old_rows[$index] as $old_row |
                  $new_rows[$index] as $new_row |
                  select($old_row != $new_row) |
                  [$profile, $index,
                    (if $old_row == null then "added"
                     elif $new_row == null then "removed"
                     else "changed"
                     end),
                    ($old_row | identity), ($new_row | identity),
                    ($old_row | value("vmsd-version")),
                    ($new_row | value("vmsd-version")),
                    ($old_row | value("projection-version")),
                    ($new_row | value("projection-version")),
                    ($old_row | value("projection-schema")),
                    ($new_row | value("projection-schema"))] | @tsv
                ' >> "$out/manifest-row-diff.tsv"
            fi
          }

          # Pin the exact current ordered registry for each admitted launch.
          # A schema or VMState change requires comparing live QMP rows before
          # refreshing these digests.
          # The input queue registers at sim machine-done: ordinary TCG omits
          # it, and sim profiles place it after the realized device rows.
          # The preemption section remains in QMP's registry outside sim;
          # its VMState needed predicate only controls serialized state.
          query_manifest q35-machine 39 \
            4a762908e2cfae3f778b921ca1b6444e7fe3e7db1da7de6e0f2769e211ec0968 \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel tcg -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1

          query_manifest aarch64-machine 18 \
            65cc5523b7f4160d484e5b57dc33249af107cdef0fef9d34f4483e76fb313d56 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt-9.2 -cpu cortex-a57 \
            -accel tcg -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1

          query_manifest q35-production-fault 41 \
            66322782be2bf2d8de2239c5d5a7f27a5e69edf3eaf06e9c34e1df7d5a89b5bf \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -plugin ./fault-manifest-plugin.so

          query_manifest q35-production-fault-smp4 50 \
            048510e5daf216790b66c628128b69c938d2bd4fafb8c1cd527770274e2f11cf \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed -smp 4 \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -plugin ./fault-manifest-plugin.so

          query_manifest aarch64-production-fault 20 \
            42af32fd54fe3616479cefa8ecfb5f21281be50ee476b70f07d2f7234210b1b1 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt-9.2 -cpu cortex-a57,pmu=off \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -plugin ./fault-manifest-plugin.so

          query_manifest aarch64-production-fault-smp4 26 \
            64b188540d0f45105a7aa691911364d34a36a295241d353542af71ec34d11d4d \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt-9.2 -cpu cortex-a57,pmu=off -smp 4 \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -plugin ./fault-manifest-plugin.so

          query_manifest q35-production-9p 42 \
            2a78d9f05c98ad9ea7d71f1c301ade1dfb457ed36f59ef17021dca4b9093dbd0 \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -fsdev synth,id=crucible-9p-fsdev0 \
            -device virtio-9p-pci,fsdev=crucible-9p-fsdev0,mount_tag=crucible,id=crucible-9p-device0,bus=pcie.0,addr=0x4 \
            -plugin ./fault-manifest-plugin.so

          query_manifest q35-production-network 42 \
            25d8ad844353cfb7dc13722f5855f1017268c4e23fab0accad68ee8db8e44943 \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -netdev hubport,id=crucible-netdev0,hubid=0 \
            -device virtio-net-pci,netdev=crucible-netdev0,id=crucible-net-device0,mac=52:54:00:12:34:56,bus=pcie.0,addr=0x5 \
            -plugin ./fault-manifest-plugin.so

          query_manifest q35-production-accelerator 42 \
            46dad09878119ddc3c0ef2c5c5c22683d36ec98779fc110fbe69840d2343a74c \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -device virtio-crucible-accelerator-pci,id=crucible-accelerator0,disable-legacy=on,bus=pcie.0,addr=0x6 \
            -plugin ./fault-manifest-plugin.so

          query_manifest q35-production-debug-channel 42 \
            5c7e3684502cf683d23654960e38eb56649ba7facb320092da164722f2048b6a \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -chardev null,id=crucible-debug-activation \
            -device virtio-serial-pci,id=crucible-debug-serial,bus=pcie.0,addr=0x7 \
            -device virtserialport,bus=crucible-debug-serial.0,chardev=crucible-debug-activation,name=org.aos.crucible.debug \
            -plugin ./fault-manifest-plugin.so

          query_manifest q35-production-shmem 43 \
            39a4aba06535c814dcb1100ce3fa753b5c31b47eae8039f55d79a5707fa290ed \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -blockdev driver=crucible-shmem,node-name=crucible-blk0,size=1048576 \
            -device virtio-blk-pci,drive=crucible-blk0,id=crucible-blk-device0,ioeventfd=off,bus=pcie.0,addr=0x3 \
            -plugin ./fault-manifest-plugin.so

          query_manifest aarch64-production-shmem 22 \
            3787f4d78737c636e25575252a0ffcea8b833b55e3113dcb5b0253fcb65c8b70 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt-9.2 -cpu cortex-a57,pmu=off \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -blockdev driver=crucible-shmem,node-name=crucible-blk0,size=1048576 \
            -device virtio-blk-pci,drive=crucible-blk0,id=crucible-blk-device0,ioeventfd=off,bus=pcie.0,addr=0x3 \
            -plugin ./fault-manifest-plugin.so

          query_manifest q35-production-root-block 42 \
            e861050e7b114d05b3f387adaed196b8a816d026920f3f8bad2466cc58a3a8ad \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -blockdev driver=null-co,node-name=crucible-root \
            -device virtio-blk-pci,drive=crucible-root,id=crucible-root-device,bus=pcie.0,addr=0x2 \
            -plugin ./fault-manifest-plugin.so

          query_manifest q35-production-console 42 \
            76c0e5fb4ee75b01a3d0f270d2080e74c78663c3b7597ead9c07b9555a131af0 \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none -serial null \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -plugin ./fault-manifest-plugin.so

          query_manifest aarch64-production-root-block 21 \
            2b0e3fb969796c0a46f38540156ca5e586bd31d8c8ec1a336eb20db04f484009 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt-9.2 -cpu cortex-a57,pmu=off \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -blockdev driver=null-co,node-name=crucible-root \
            -device virtio-blk-pci,drive=crucible-root,id=crucible-root-device,bus=pcie.0,addr=0x2 \
            -plugin ./fault-manifest-plugin.so

          query_manifest aarch64-production-9p 21 \
            040c0ee5809b626d4fb69bbf683c2619862f1b98f12a25210e4367788e084e91 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt-9.2 -cpu cortex-a57,pmu=off \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -fsdev synth,id=crucible-9p-fsdev0 \
            -device virtio-9p-pci,fsdev=crucible-9p-fsdev0,mount_tag=crucible,id=crucible-9p-device0,bus=pcie.0,addr=0x4 \
            -plugin ./fault-manifest-plugin.so

          query_manifest aarch64-production-network 21 \
            8107f15f521f54ff92f273f4620bf1a50a3b69f16d7c9d2e039d70816a131926 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt-9.2 -cpu cortex-a57,pmu=off \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -netdev hubport,id=crucible-netdev0,hubid=0 \
            -device virtio-net-pci,netdev=crucible-netdev0,id=crucible-net-device0,mac=52:54:00:12:34:56,bus=pcie.0,addr=0x5 \
            -plugin ./fault-manifest-plugin.so

          query_manifest aarch64-production-accelerator 21 \
            b81c34342cb95847147150303e5ae10668be8e4ca500fb76aa6bf6833beb0718 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt-9.2 -cpu cortex-a57,pmu=off \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -device virtio-crucible-accelerator-pci,id=crucible-accelerator0,disable-legacy=on,bus=pcie.0,addr=0x6 \
            -plugin ./fault-manifest-plugin.so

          query_manifest aarch64-production-debug-channel 21 \
            b86845a7a2a986c8614012af7e0fe51a2662e61605ca07e58f94eb3a30b80539 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt-9.2 -cpu cortex-a57,pmu=off \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -chardev null,id=crucible-debug-activation \
            -device virtio-serial-pci,id=crucible-debug-serial,bus=pcie.0,addr=0x7 \
            -device virtserialport,bus=crucible-debug-serial.0,chardev=crucible-debug-activation,name=org.aos.crucible.debug \
            -plugin ./fault-manifest-plugin.so

          query_manifest aarch64-production-console 20 \
            42af32fd54fe3616479cefa8ecfb5f21281be50ee476b70f07d2f7234210b1b1 \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt-9.2 -cpu cortex-a57,pmu=off \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none -serial null \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -plugin ./fault-manifest-plugin.so

          common_all_devices='-device virtio-rng-pci,bus=pcie.0,addr=0x1 -blockdev driver=null-co,node-name=crucible-root -device virtio-blk-pci,drive=crucible-root,id=crucible-root-device,bus=pcie.0,addr=0x2 -blockdev driver=crucible-shmem,node-name=crucible-blk0,size=1048576 -device virtio-blk-pci,drive=crucible-blk0,id=crucible-blk-device0,ioeventfd=off,bus=pcie.0,addr=0x3 -fsdev synth,id=crucible-9p-fsdev0 -device virtio-9p-pci,fsdev=crucible-9p-fsdev0,mount_tag=crucible,id=crucible-9p-device0,bus=pcie.0,addr=0x4 -netdev hubport,id=crucible-netdev0,hubid=0 -device virtio-net-pci,netdev=crucible-netdev0,id=crucible-net-device0,mac=52:54:00:12:34:56,bus=pcie.0,addr=0x5 -device virtio-crucible-accelerator-pci,id=crucible-accelerator0,disable-legacy=on,bus=pcie.0,addr=0x6 -chardev null,id=crucible-debug-activation -device virtio-serial-pci,id=crucible-debug-serial,bus=pcie.0,addr=0x7 -device virtserialport,bus=crucible-debug-serial.0,chardev=crucible-debug-activation,name=org.aos.crucible.debug'

          # Word splitting is deliberate: every token above is one canonical
          # QEMU argv element and contains no whitespace.
          query_manifest q35-production-all-combined 49 \
            fbd6c8faea945116aea0c72009b2ac6bb466a531c81d9f87c9e6c38ab8481e76 \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none -serial null \
            $common_all_devices -plugin ./fault-manifest-plugin.so

          query_manifest aarch64-production-all-combined 27 \
            63c16427399e5401e440bc3727f8e80abe0357b1e28392c3c550eaa757babd5a \
            ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt-9.2 -cpu cortex-a57,pmu=off \
            -accel sim,thread=single -icount shift=0,sleep=off \
            -nodefaults -no-user-config -display none \
            $common_all_devices -plugin ./fault-manifest-plugin.so

          jq -R -s -e '
            split("\n") | map(select(length > 0)) as $lines |
            ($lines | length) == 23 and
            ($lines[0] | split("\t")) ==
              ["profile", "expected_sections", "actual_sections",
                "expected_digest", "actual_digest"] and
            all($lines[1:][]; (split("\t") | length) == 5)
          ' "$out/manifest-inventory.tsv" > /dev/null
          jq -R -s -e '
            split("\n") | map(select(length > 0)) as $lines |
            ($lines | length) >= 1 and
            ($lines[0] | split("\t")) ==
              ["profile", "row_index", "change", "old_identity",
                "new_identity", "old_vmsd_version", "new_vmsd_version",
                "old_projection_version", "new_projection_version",
                "old_projection_schema", "new_projection_schema"] and
            all($lines[1:][]; (split("\t") | length) == 11)
          ' "$out/manifest-row-diff.tsv" > /dev/null

          if timeout -k 5 30 \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel tcg -nodefaults -no-user-config -display none \
            -device virtio-rng-pci,bus=pcie.0,addr=0x1 \
            -blockdev driver=null-co,node-name=collision-root \
            -device virtio-blk-pci,drive=collision-root,bus=pcie.0,addr=0x1 \
            -S -qmp stdio > "$out/q35-pci-collision.json" \
            2> "$out/q35-pci-collision.stderr"; then
            echo "QEMU admitted two devices at the same fixed PCI slot" >&2
            exit 1
          fi
          grep -F 'PCI: slot 1 function 0 not available' \
            "$out/q35-pci-collision.stderr" > /dev/null

          {
            printf '%s\n' '{"execute":"qmp_capabilities"}'
            printf '%s\n' \
              '{"execute":"query-crucible-fingerprint-projection-manifest"}'
            printf '%s\n' '{"execute":"quit"}'
          } | timeout -k 5 30 \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel tcg -nodefaults -no-user-config -display none \
            -S -qmp stdio > "$out/q35-missing-rng.json"
          jq -e -s '
            any(.[]; .return.sections? == 38 and
              .return.digest? ==
                "97590700dd2f867d33c4ac97d34611c151a868f5029125969958c46988aa557e")
          ' "$out/q35-missing-rng.json" > /dev/null

          {
            printf '%s\n' '{"execute":"qmp_capabilities"}'
            printf '%s\n' \
              '{"execute":"query-crucible-fingerprint-projection-manifest"}'
            printf '%s\n' '{"execute":"quit"}'
          } | timeout -k 5 30 \
            ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc-q35-9.2 -cpu qemu64,-rdrand,-rdseed \
            -accel tcg -no-user-config -display none \
            -S -qmp stdio > "$out/q35-default-devices.json"
          jq -e -s 'any(.[]; .error?)' \
            "$out/q35-default-devices.json" > /dev/null

          if [ "$refresh_mode" = true ]; then
            cat > "$out/result" <<'RESULT'
          REFRESH_EVIDENCE
          gate=diagnostic:qemu-fingerprint-projection-manifest-refresh
          manifest_inventory=manifest-inventory.tsv
          manifest_row_diff=manifest-row-diff.tsv
          RESULT
          else
            cat > "$out/result" <<'RESULT'
          PASS
          gate=gate:qemu-fingerprint-projection-manifest
          schema_version=4
          q35_machine_sections=39
          q35_machine_digest=4a762908e2cfae3f778b921ca1b6444e7fe3e7db1da7de6e0f2769e211ec0968
          aarch64_machine_sections=18
          aarch64_machine_digest=65cc5523b7f4160d484e5b57dc33249af107cdef0fef9d34f4483e76fb313d56
          q35_production_fault_sections=41
          q35_production_fault_digest=66322782be2bf2d8de2239c5d5a7f27a5e69edf3eaf06e9c34e1df7d5a89b5bf
          q35_production_fault_smp4_sections=50
          q35_production_fault_smp4_digest=048510e5daf216790b66c628128b69c938d2bd4fafb8c1cd527770274e2f11cf
          aarch64_production_fault_sections=20
          aarch64_production_fault_digest=42af32fd54fe3616479cefa8ecfb5f21281be50ee476b70f07d2f7234210b1b1
          aarch64_production_fault_smp4_sections=26
          aarch64_production_fault_smp4_digest=64b188540d0f45105a7aa691911364d34a36a295241d353542af71ec34d11d4d
          q35_production_9p_sections=42
          q35_production_network_sections=42
          q35_production_accelerator_sections=42
          q35_production_debug_channel_sections=42
          q35_production_shmem_sections=43
          aarch64_production_shmem_sections=22
          q35_production_root_block_sections=42
          q35_production_console_sections=42
          aarch64_production_root_block_sections=21
          aarch64_production_9p_sections=21
          aarch64_production_network_sections=21
          aarch64_production_accelerator_sections=21
          aarch64_production_debug_channel_sections=21
          q35_production_all_combined_sections=49
          q35_production_all_combined_digest=fbd6c8faea945116aea0c72009b2ac6bb466a531c81d9f87c9e6c38ab8481e76
          aarch64_production_all_combined_sections=27
          aarch64_production_all_combined_digest=63c16427399e5401e440bc3727f8e80abe0357b1e28392c3c550eaa757babd5a
          missing_expected_device_changes_manifest=true
          unexpected_unowned_device_fails_closed=true
          fixed_pci_address_collision_rejected=true
          launch_derived_manifest_catalog_tested=true
          integrated_fixed_configuration_runner=true
          RESULT
          fi
        '';
      }
    ];
  }
