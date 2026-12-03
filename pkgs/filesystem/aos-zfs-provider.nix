##! aos-zfs-provider - checked OpenZFS pool and dataset provider
{
  lib,
  buildPackages,
  mkAosBazelFirstPartyPackage,
  zfs,
  service-management,
  smartmontools,
  storage-interface,
  kernel-interface,
  kmod,
  aos-kernel-tunable-provider,
}: let
  version = "0.1.0";
in
  mkAosBazelFirstPartyPackage {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
      ];
      target = [];
      role = "public-package";
    };
    pname = "aos-zfs-provider";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-storage:zfs_package";
    extraRuntimeEnv = {
      "zfs.env" = "AOS_ZFS_VERSION=${zfs.version}";
    };
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-zfs-pool-provider";
      entryPoint = "bin/aos-zfs-pool-provider";
    };

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [zfs];

    module = ./_aos-zfs-provider;
    # ZFS recommends hardware monitoring; admit its contract without bundling smartd.
    moduleDeps = [service-management smartmontools storage-interface kernel-interface kmod aos-kernel-tunable-provider];

    postInstall = ''
      for provider in aos-zfs-pool-provider aos-zfs-dataset-provider aos-zfs-memory-policy aos-zfs-maintenance; do
        test -x "$out/bin/$provider"
        if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/$provider" \
            > "$TMPDIR/$provider.interpreter" 2>/dev/null; then
          printf '%s unexpectedly has ELF interpreter: ' "$provider"
          cat "$TMPDIR/$provider.interpreter"
          exit 1
        fi
      done
    '';

    meta = {
      description = "Checked OpenZFS pool and dataset provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-zfs-pool-provider";
    };
  }
