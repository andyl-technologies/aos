# Pack the reproducible zstd-compressed initrd cpio archive and emit the
# initrd-stage-contract.json manifest. Invoked via $CONFIG_SHELL by
# _initrd-builder.nix.
set -euo pipefail

: "${AOS_FIND:?}" "${AOS_SORT:?}" "${AOS_JQ:?}" "${AOS_TARGET_SYSTEM:?}" \
  "${AOS_KERNEL_RELEASE:?}" "${AOS_DEPENDENCY_ROOTS_JSON:?}" \
  "${AOS_LOAD_MODULES_JSON:?}" "${AOS_MASKED_UNITS_JSON:?}" \
  "${AOS_HANDOFF_JSON:?}" "${AOS_DEPLOYMENT_BUNDLE:?}"

mkdir -p "$out"

echo "==> Packing cpio archive"
# Reproducible timestamps -- every entry epoch 1.
find root -exec touch -h -d '@1' '{}' +

# cpio -R +0:+0 forces uid/gid 0; --reproducible zeroes inodes and
# device numbers. Sort the file list so the archive order is
# deterministic across builds.
#
# zstd -19 is the strongest level whose decompression window
# (8 MiB, windowLog 23) is universally accepted by the kernel's
# CONFIG_RD_ZSTD initramfs decompressor -- the proven maximum used
# by dracut/mkinitcpio. (`--ultra -22` is ~1-3% smaller but uses a
# 128 MiB window; only adopt it with a boot test.) We run
# single-threaded on purpose: zstd is bit-reproducible only for a
# fixed thread count, and $NIX_BUILD_CORES varies between builders,
# so multithreading would break the deterministic-output guarantee
# that measured boot and the binary cache rely on. zstd writes no
# timestamps, so the stream is reproducible by default.
(
  cd root \
    && find . -print0 \
    | LC_ALL=C sort -z \
    | cpio --quiet -o -H newc -R +0:+0 --reproducible --null \
    | zstd -19 -q -c > "$out/initrd.img"
)

archive_size=$(stat -c %s "$out/initrd.img")
archive_sha256=$(sha256sum "$out/initrd.img" | cut -d ' ' -f1)
rendered_networks=$(
  "${AOS_FIND}" root/etc/systemd/network \
    -maxdepth 1 -type f -printf '%f\n' \
    | LC_ALL=C "${AOS_SORT}" \
    | "${AOS_JQ}" -Rsc 'split("\n") | map(select(length > 0))'
)

# Provider units are materialized after the pure option renderer, so
# inventory the actual unit directory that enters the archive.
rendered_units=$(
  "${AOS_FIND}" root/etc/systemd/system \
    -maxdepth 1 \( -type f -o -type l \) -printf '%f\n' \
    | LC_ALL=C "${AOS_SORT}" \
    | "${AOS_JQ}" -Rsc 'split("\n") | map(select(length > 0))'
)

"${AOS_JQ}" -cS -n \
  --arg schema aos.boot.initrd-stage-contract/v1 \
  --arg platform "$AOS_TARGET_SYSTEM" \
  --arg kernelRelease "$AOS_KERNEL_RELEASE" \
  --arg archiveSha256 "sha256:$archive_sha256" \
  --argjson archiveSize "$archive_size" \
  --argjson dependencyRoots "$AOS_DEPENDENCY_ROOTS_JSON" \
  --argjson renderedUnits "$rendered_units" \
  --argjson renderedNetworks "$rendered_networks" \
  --argjson loadModules "$AOS_LOAD_MODULES_JSON" \
  --argjson maskedUnits "$AOS_MASKED_UNITS_JSON" \
  --argjson handoff "$AOS_HANDOFF_JSON" \
  '($dependencyRoots
     | unique_by([.kind,.store_path,.available_stage])
     | sort_by([.kind,.store_path,.available_stage])) as $dependencies
   | {schema_version:$schema,stage:"initrd",platform:$platform,
      kernel_release:$kernelRelease,
      artifact:{path:"initrd.img",size_bytes:$archiveSize,sha256:$archiveSha256},
      dependency_roots:$dependencies,
      rendered_units:($renderedUnits
        | map(select(. as $unit | ($maskedUnits | index($unit)) == null))
        | sort | unique),
      rendered_networks:($renderedNetworks | sort | unique),
      load_modules:($loadModules | sort | unique),
      masked_units:($maskedUnits | sort | unique),
      handoff:{to_stage:"host",
        mechanism:$handoff.realization.mechanism,
        completion_target:$handoff.realization.completion_unit.unit_name,
        required_units:($handoff.realization.required_units
          | map(.unit_name) | sort | unique),
        preserved_mounts:($handoff.value.preserved_mounts
          | unique_by([.initrd_path,.host_path])
          | sort_by([.initrd_path,.host_path])),
        durable_state_roots:($handoff.value.durable_state_roots
          | unique_by([.initrd_path,.host_path])
          | sort_by([.initrd_path,.host_path])),
        transferable_handles:false,
        receiving_stage_reauthorizes:true,
        receiving_stage_reacquires:true}}' \
  > "$out/initrd-stage-contract.json.tmp"
contract_size=$(stat -c %s "$out/initrd-stage-contract.json.tmp")
[ "$contract_size" -gt 1 ]
truncate -s $((contract_size - 1)) "$out/initrd-stage-contract.json.tmp"
mv "$out/initrd-stage-contract.json.tmp" "$out/initrd-stage-contract.json"
ln -s "$AOS_DEPLOYMENT_BUNDLE" "$out/deployment"

echo "==> $archive_size bytes written to $out/initrd.img"
