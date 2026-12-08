# Assemble the public-only unsigned AOS image bundle and assembly recipe.
# Invoked via $CONFIG_SHELL by _image-builder.nix.
set -eu

: "${AOS_ROOTFS:?}" "${AOS_INITRD:?}" "${AOS_INITRD_DEPLOYMENT_BUNDLE:?}" \
  "${AOS_HOST_DEPLOYMENT_BUNDLE:?}" "${AOS_RECOVERY_ENABLED:?}" \
  "${AOS_KERNEL_BOOT_IMAGE:?}" "${AOS_KERNEL_CONFIG:?}" \
  "${AOS_BOOT_MANAGER_EXECUTABLE:?}" "${AOS_UKI_STUB_EXECUTABLE:?}" \
  "${AOS_UKI_OS_RELEASE:?}" "${AOS_DB_CERTIFICATE:?}" \
  "${AOS_MODULE_CERTIFICATE:?}" "${AOS_PCR_PUBLIC_KEY:?}" \
  "${AOS_ENROLLMENT_DIRECTORY:?}" "${AOS_MAX_ROOT_MIB:?}" \
  "${AOS_MAX_INITRD_MIB:?}" "${AOS_MAX_VERITY_MIB:?}" \
  "${AOS_KERNEL_PARAMS:?}" "${AOS_KERNEL_PARAMS_B:?}" \
  "${AOS_JQ:?}" "${AOS_RECIPE_TEMPLATE_JSON:?}"

mkdir -p "$out/inputs" "$out/trust" "$out/enrollment"
cp "${AOS_ROOTFS}/root.img" "$out/inputs/root.img"
cp "${AOS_ROOTFS}/root.verity" "$out/inputs/root.verity"
cp "${AOS_ROOTFS}/root.roothash" "$out/inputs/root.roothash"
cp "${AOS_INITRD}/initrd.img" "$out/inputs/initrd.img"
cp "${AOS_INITRD}/initrd-stage-contract.json" \
  "$out/inputs/initrd-stage-contract.json"

mkdir -p "$out/inputs/initrd-deployment" "$out/inputs/host-deployment"
for filename in transaction.json packages.json admission.json admission-sha256 evaluation.json; do
  cp -L "${AOS_INITRD_DEPLOYMENT_BUNDLE}/$filename" \
    "$out/inputs/initrd-deployment/$filename"
  cp -L "${AOS_HOST_DEPLOYMENT_BUNDLE}/$filename" \
    "$out/inputs/host-deployment/$filename"
done
cp -L "${AOS_HOST_DEPLOYMENT_BUNDLE}/installed.json" \
  "$out/inputs/host-deployment/installed.json"

if [ "$AOS_RECOVERY_ENABLED" = "1" ]; then
  : "${AOS_RECOVERY_INITRD_A:?}" "${AOS_RECOVERY_INITRD_B:?}" \
    "${AOS_RECOVERY_OS_RELEASE_A:?}" "${AOS_RECOVERY_OS_RELEASE_B:?}"
  cp "${AOS_RECOVERY_INITRD_A}/initrd.img" "$out/inputs/recovery-initrd-a.img"
  cp "${AOS_RECOVERY_INITRD_B}/initrd.img" "$out/inputs/recovery-initrd-b.img"
  cp "${AOS_RECOVERY_OS_RELEASE_A}/os-release" "$out/inputs/recovery-os-release-a"
  cp "${AOS_RECOVERY_OS_RELEASE_B}/os-release" "$out/inputs/recovery-os-release-b"
fi

cp "${AOS_KERNEL_BOOT_IMAGE}" "$out/inputs/vmlinuz"
# Qualification records the resolved build result, including defaults
# selected by olddefconfig, rather than the requested option fragment.
cp "${AOS_KERNEL_CONFIG}" "$out/inputs/kernel.config"
cp "${AOS_BOOT_MANAGER_EXECUTABLE}" "$out/inputs/systemd-boot.efi"
cp "${AOS_UKI_STUB_EXECUTABLE}" "$out/inputs/uki-stub.efi"
cp "${AOS_UKI_OS_RELEASE}/os-release" "$out/inputs/os-release"
cp "${AOS_DB_CERTIFICATE}" "$out/trust/secure-boot-db.crt"
cp "${AOS_MODULE_CERTIFICATE}" "$out/trust/module-signing.crt"
cp "${AOS_PCR_PUBLIC_KEY}" "$out/trust/pcr-public.pem"

for file in db.auth KEK.auth PK.auth; do
  cp "${AOS_ENROLLMENT_DIRECTORY}/$file" "$out/enrollment/$file"
done
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
  -cf "$out/inputs/firmware-enrollment.tar" -C "$out/enrollment" .
rm -rf "$out/enrollment"

root_bytes=$(stat -c %s "$out/inputs/root.img")
initrd_bytes=$(stat -c %s "$out/inputs/initrd.img")
recovery_a_bytes=$(stat -c %s "$out/inputs/recovery-initrd-a.img")
recovery_b_bytes=$(stat -c %s "$out/inputs/recovery-initrd-b.img")
verity_bytes=$(stat -c %s "$out/inputs/root.verity")

[ "$root_bytes" -le $((AOS_MAX_ROOT_MIB * 1048576)) ] || {
  echo "unsigned root exceeds its ${AOS_MAX_ROOT_MIB} MiB release budget" >&2
  exit 1
}
for bytes in "$initrd_bytes" "$recovery_a_bytes" "$recovery_b_bytes"; do
  [ "$bytes" -le $((AOS_MAX_INITRD_MIB * 1048576)) ] || {
    echo "unsigned initrd exceeds its ${AOS_MAX_INITRD_MIB} MiB release budget" >&2
    exit 1
  }
done
[ "$verity_bytes" -le $((AOS_MAX_VERITY_MIB * 1048576)) ] || {
  echo "verity tree exceeds its ${AOS_MAX_VERITY_MIB} MiB partition" >&2
  exit 1
}

# External finalization builds the UKIs from this recipe, so carry
# the same root hash token that aos-uki adds for locally built UKIs.
root_hash=$(cat "$out/inputs/root.roothash")
verity_uuid=$(cat "${AOS_ROOTFS}/root.verity-uuid")
kernel_params_a=$(printf '%s roothash=%s aos.verity-uuid=%s' "$AOS_KERNEL_PARAMS" "$root_hash" "$verity_uuid")
kernel_params_b=$(printf '%s roothash=%s aos.verity-uuid=%s' "$AOS_KERNEL_PARAMS_B" "$root_hash" "$verity_uuid")

"${AOS_JQ}" -cS -n \
  --argjson template "$AOS_RECIPE_TEMPLATE_JSON" \
  --arg kernelParams "$kernel_params_a" \
  --arg kernelParamsB "$kernel_params_b" \
  '$template | .command_lines.slot_a = $kernelParams | .command_lines.slot_b = $kernelParamsB' \
  > "$out/assembly-recipe.json.tmp"
recipe_size=$(stat -c %s "$out/assembly-recipe.json.tmp")
[ "$recipe_size" -gt 1 ]
truncate -s $((recipe_size - 1)) "$out/assembly-recipe.json.tmp"
mv "$out/assembly-recipe.json.tmp" "$out/assembly-recipe.json"
