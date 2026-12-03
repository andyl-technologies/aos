##! aos-storage-provisioning-provider - checked one-time disk provisioning
{
  lib,
  stdenv,
  buildPackages,
  mkAosBazelFirstPartyPackage,
  systemd,
  util-linux,
  mdadm,
  e2fsprogs,
  xfsprogs,
  dosfstools,
  efibootmgr,
  gptfdisk,
  openssl,
  zstd,
  bash,
  coreutils,
  jq,
  aos,
  aos-metadata-provider,
  aos-nix-store-provider,
  service-management,
  storage-interface,
  aos-boot-storage,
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
    pname = "aos-storage-provisioning-provider";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-storage:storage_provisioning_package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-storage-provisioning-provider";
      entryPoint = "bin/aos-storage-provisioning-provider";
    };

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [systemd util-linux mdadm e2fsprogs xfsprogs dosfstools efibootmgr gptfdisk openssl zstd bash coreutils jq aos];

    module = ./_aos-storage-provisioning-provider;
    moduleDeps = [aos-metadata-provider aos-nix-store-provider service-management storage-interface aos-boot-storage];

    postInstall = ''
      # Repart invokes filesystem helpers by name. Its native caller clears the
      # environment, so this package owns both their search path and scratch root.
      cat > "$out/bin/aos-storage-repart" <<'EOF'
      #!${bash}/bin/bash
      export PATH="${util-linux}/bin:${util-linux}/sbin:${e2fsprogs}/sbin:${xfsprogs}/sbin:${dosfstools}/sbin"
      export TMPDIR="''${TMPDIR:-/run/aos/storage-provisioning}"
      exec "${systemd}/bin/systemd-repart" "$@"
      EOF
      chmod 0555 "$out/bin/aos-storage-repart"

      sed -e 's|@bash@|${bash}|g' \
          -e 's|@coreutils@|${coreutils}|g' \
          -e 's|@jq@|${jq}|g' \
          -e 's|@mdadm@|${mdadm}|g' \
          -e 's|@systemd@|${systemd}|g' \
          -e 's|@util-linux@|${util-linux}|g' \
          ${./_aos-storage-provisioning-provider/aos-storage-topology.sh} > "$out/bin/aos-storage-topology"
      chmod 0555 "$out/bin/aos-storage-topology"
      ${lib.optionalString (!stdenv.isCross) ''
        ${bash}/bin/bash ${./_aos-storage-provisioning-provider/check-repart-helpers.sh} \
          "$out/bin/aos-storage-repart" "$TMPDIR/repart-helper-check" "${coreutils}/bin/env" \
          "${util-linux}/sbin/sfdisk" "${jq}/bin/jq"
      ''}
      test -x "$out/bin/aos-storage-provisioning-provider"
      test -x "$out/bin/aos-storage-provisioning-marker-observer"
      test -x "$out/bin/aos-installer"
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-storage-provisioning-provider" \
          > "$TMPDIR/provider.interpreter" 2>/dev/null; then
        printf '%s unexpectedly has ELF interpreter: ' aos-storage-provisioning-provider
        cat "$TMPDIR/provider.interpreter"
        exit 1
      fi
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-storage-provisioning-marker-observer" \
          > "$TMPDIR/marker-observer.interpreter" 2>/dev/null; then
        printf '%s unexpectedly has ELF interpreter: ' aos-storage-provisioning-marker-observer
        cat "$TMPDIR/marker-observer.interpreter"
        exit 1
      fi
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-installer" \
          > "$TMPDIR/installer.interpreter" 2>/dev/null; then
        printf '%s unexpectedly has ELF interpreter: ' aos-installer
        cat "$TMPDIR/installer.interpreter"
        exit 1
      fi
    '';

    meta = {
      description = "Checked one-time storage provisioning provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-storage-provisioning-provider";
    };
  }
