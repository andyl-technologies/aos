##! Hermetic signed-image budget and initrd ELF e_machine architecture check.
##!
##! Finalizes a target architecture's `unsignedImageAssembly` using the
##! production `aos-image-finalizer` pipeline and `aos-release-signer` backed by
##! `pkgs.secure-boot-test-keys`, enforces every declared size budget on the
##! finalized signed artifacts (including CMS-signed kernel modules inside the
##! root, initrd, recovery initrds, UKIs, and compressed disk encodings), and
##! audits every ELF binary inside the finalized initrds for the target
##! architecture's `e_machine` value.
{
  lib,
  buildPackages,
  targetPackages,
  targetModules,
  systemModule,
  systemName,
  targetSystem,
  expectedElfMachine,
  expectedElfMachineName,
}: let
  # Use a single secure-boot-test-keys derivation for both the assembly's
  # embedded public certificates and the signer's private keys so cross builds
  # verify against the exact matching test hierarchy.
  testKeys = buildPackages.secure-boot-test-keys;

  systemSupport = import ../../lib/build/mk-system.nix {
    inherit lib;
    pkgs = targetPackages;
    modules = targetModules;
  };

  fixtureAuthorities = {lib, ...}: {
    aos.profiles.canonicalRelease = {
      enable = true;
      publicAuthorities = {
        secureBootCertificate = lib.mkForce "${testKeys}/db.crt";
        moduleSigningCertificate = lib.mkForce "${testKeys}/modsign.crt";
        pcrPolicyKey = lib.mkForce "${testKeys}/pcr.pem";
        firmwareEnrollment = lib.mkForce "${testKeys}";
      };
    };
  };

  evaluatedSystem = systemSupport.mkFixtureSystem {
    modules = [systemModule fixtureAuthorities];
    inherit systemName;
  };

  assembly = evaluatedSystem.config.system.build.unsignedImageAssembly;
  version = evaluatedSystem.config.aos.system.version;
  releaseId = "aos-signed-image-budget-${targetSystem}";
in
  assert assembly != null;
    buildPackages.mkDerivation {
      pname = "aos-${targetSystem}-signed-image-budget-check";
      inherit version;
      src = null;

      outputChecks = {};
      dontStrip = true;
      dontNukeRefs = true;

      buildDeps = [
        buildPackages.aos.testSupport
        buildPackages.aos-release-signer
        buildPackages.coreutils
        buildPackages.jq
        buildPackages.openssl
        buildPackages.python3
        buildPackages.sbsigntools
        buildPackages.zstd
      ];

      phases = [
        {
          name = "check";
          script = ''
            set -eu

            # aos-release-signer enforces 0600 on private key files and 0600/0644
            # on its JSON config. Copy the throwaway test keys out of the
            # world-readable Nix store into a private scratch directory.
            keys_dir="$TMPDIR/keys"
            mkdir -p "$keys_dir"
            chmod 0700 "$keys_dir"
            for name in db.key modsign.key pcr.key; do
              cp "${testKeys}/$name" "$keys_dir/$name"
              chmod 0600 "$keys_dir/$name"
            done

            signer_config="$TMPDIR/signer-config.json"
            ${buildPackages.jq}/bin/jq -n \
              --arg openssl "${buildPackages.openssl}/bin/openssl" \
              --arg sbsign "${buildPackages.sbsigntools}/bin/sbsign" \
              --arg dbKey "$keys_dir/db.key" \
              --arg dbCert "${testKeys}/db.crt" \
              --arg modKey "$keys_dir/modsign.key" \
              --arg modCert "${testKeys}/modsign.crt" \
              --arg pcrKey "$keys_dir/pcr.key" \
              --arg pcrPub "${testKeys}/pcr.pem" \
              '{
                schema_version: "aos.release.file-signer-config/v1",
                provider_revision: "test-signed-image-budget-signer-v1",
                registries: ["andyl/experimental"],
                tools: {
                  openssl: $openssl,
                  sbsign: $sbsign
                },
                keys: [
                  {
                    key_id: "test-secure-boot-db",
                    roles: ["secure-boot-db"],
                    verification_identity: "test-secure-boot-db",
                    material: {
                      kind: "rsa-x509",
                      private_key: $dbKey,
                      certificate: $dbCert
                    }
                  },
                  {
                    key_id: "test-kernel-module",
                    roles: ["kernel-module"],
                    verification_identity: "test-kernel-module",
                    material: {
                      kind: "rsa-x509",
                      private_key: $modKey,
                      certificate: $modCert
                    }
                  },
                  {
                    key_id: "test-pcr-policy",
                    roles: ["pcr-policy"],
                    verification_identity: "test-pcr-policy",
                    material: {
                      kind: "rsa-public-pem",
                      private_key: $pcrKey,
                      public_key: $pcrPub
                    }
                  }
                ]
              }' > "$signer_config"
            chmod 0600 "$signer_config"

            work_dir="$TMPDIR/finalize-work"
            budget_report="$TMPDIR/budget-report.json"
            elf_report="$TMPDIR/elf-audit.json"

            ${buildPackages.aos.testSupport}/bin/aos-release-fleet-fixture \
              finalize-test-assembly \
              "${assembly}" \
              "${releaseId}" \
              "${buildPackages.aos-release-signer}/bin/aos-release-signer" \
              "$signer_config" \
              "$work_dir" \
              "$budget_report"

            ${buildPackages.python3}/bin/python3 ${./_audit-initrd-elf-arch.py} \
              --expected-class 2 \
              --expected-data 1 \
              --expected-machine ${toString expectedElfMachine} \
              --expected-name ${lib.escapeShellArg expectedElfMachineName} \
              --zstd "${buildPackages.zstd}/bin/zstd" \
              --report "$elf_report" \
              --initrd "initrd=$work_dir/filesystem-stage/prepared/initrd.img" \
              --initrd "recovery-a=$work_dir/filesystem-stage/prepared/recovery-a.img" \
              --initrd "recovery-b=$work_dir/filesystem-stage/prepared/recovery-b.img"

            mkdir -p "$out"
            ${buildPackages.jq}/bin/jq -S -n \
              --slurpfile budgets "$budget_report" \
              --slurpfile elfAudit "$elf_report" \
              '{
                schema: "aos.signed-image-budget-and-elf-audit/v1",
                budgets: $budgets[0],
                initrdElfAudit: $elfAudit[0]
              }' > "$out/report.json"
          '';
        }
      ];

      meta.description = "Signed image size budget and initrd ELF architecture check for ${targetSystem}";
    }
