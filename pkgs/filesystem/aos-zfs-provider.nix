##! aos-zfs-provider - checked OpenZFS pool and dataset provider
{
  lib,
  buildPackages,
  mkAosBazelPackage,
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
  mkAosBazelPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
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
      test -x "$out/bin/aos-storage-activation"
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-storage-activation" \
          > "$TMPDIR/aos-storage-activation.interpreter" 2>/dev/null; then
        printf '%s unexpectedly has ELF interpreter: ' aos-storage-activation
        cat "$TMPDIR/aos-storage-activation.interpreter"
        exit 1
      fi
      for provider in aos-zfs-pool-provider aos-zfs-dataset-provider aos-zfs-memory-policy aos-zfs-maintenance; do
        ln -s aos-storage-activation "$out/bin/$provider"
        test -x "$out/bin/$provider"
      done
    '';

    meta = {
      description = "Checked OpenZFS pool and dataset provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-zfs-pool-provider";
    };
  }
