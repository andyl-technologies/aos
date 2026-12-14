##! modules/base/_secure-boot-artifacts.nix — Secure Boot artifact derivations
##!
##! Private helper imported by `modules/base/secure-boot.nix`. Constructs the
##! public authority copies, enrollment script, lockdown kernel variant, and
##! initrd PCR public-key artifact lazily so frozen evaluations never invoke
##! absent builders.
{
  pkgs,
  cfg,
  externalFinalization,
}: let
  copyPublicFile = name: source: destination:
    pkgs.mkDerivation {
      pname = "aos-public-${name}";
      version = "1";
      src = null;
      buildDeps = [pkgs.coreutils];
      runtimeDeps = [];
      propagatedDeps = [];
      phases = [
        {
          name = "install";
          script = ''
            mkdir -p "$out"
            cp ${source} "$out/${destination}"
            chmod 0444 "$out/${destination}"
          '';
        }
      ];
      meta.description = "Public-only ${name} authority";
    };

  dbCertificateSource = copyPublicFile "secure-boot-certificate" cfg.dbCert "certificate.pem";
  moduleCertificateSource = copyPublicFile "module-signing-certificate" cfg.lockdown.moduleSigningCert "certificate.pem";

  enrollmentSource = pkgs.mkDerivation {
    pname = "aos-public-firmware-enrollment";
    version = "1";
    src = null;
    buildDeps = [pkgs.coreutils];
    runtimeDeps = [];
    propagatedDeps = [];
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out"
          for file in db.auth KEK.auth PK.auth; do
            cp ${cfg.enrollAuthDir}/"$file" "$out/$file"
            chmod 0444 "$out/$file"
          done
        '';
      }
    ];
    meta.description = "Public-only UEFI authenticated-variable enrollment set";
  };

  enrollAuthDir =
    if cfg._effectiveEnrollAuthDir == null
    then "/nonexistent/aos-secure-boot-auth"
    else cfg._effectiveEnrollAuthDir;

  # Lockdown deployment kernel. The reproducible base kernel
  # deliberately omits lockdown + module signing (they require a
  # non-public key — pkgs/kernel/config/security.config). Here we build
  # a deployment variant via the kernel's extraConfig hook: lockdown LSM
  # (auto-engaged under SB via LOCK_DOWN_IN_EFI_SECURE_BOOT), enforced
  # module signing with the deployment key, and signed-kexec so the apm
  # kernel hot-reload path keeps working under lockdown. The store-path
  # in CONFIG_MODULE_SIG_KEY carries string context, so the key
  # derivation becomes a build input automatically.
  # pkgs.linuxWith (not pkgs.linux.override) — extraConfig is a linux.nix
  # function arg the inherited override can't reach (see pkgs/default.nix).
  lockdownKernel = pkgs.linuxWith ''
    CONFIG_SECURITY_LOCKDOWN_LSM=y
    CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y
    CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT=y
    CONFIG_MODULE_SIG=y
    CONFIG_MODULE_SIG_ALL=${
      if externalFinalization
      then "n"
      else "y"
    }
    CONFIG_MODULE_SIG_FORCE=y
    CONFIG_MODULE_SIG_SHA256=y
    ${
      if externalFinalization
      then ''
        CONFIG_MODULE_SIG_KEY=""
        CONFIG_SYSTEM_TRUSTED_KEYS="${toString cfg.lockdown._effectiveModuleSigningCert}"
      ''
      else ''
        CONFIG_MODULE_SIG_KEY="${toString cfg.lockdown.moduleSigningKey}"
      ''
    }
    CONFIG_KEXEC_FILE=y
    CONFIG_KEXEC_SIG=y
    CONFIG_KEXEC_SIG_FORCE=y
    CONFIG_KEXEC_BZIMAGE_VERIFY_SIG=y
  '';

  # Enrollment order is load-bearing: db and KEK first (still in Setup
  # Mode), then PK last — writing PK transitions to User Mode and SB
  # begins enforcing. efi-updatevar shells out to `mount -l` to locate
  # efivarfs, so util-linux must be on PATH; other paths are baked as
  # absolute store paths.
  enrollScriptSource = pkgs.writeShellScriptBin "aos-sb-enroll" ''
    set -eu
    export PATH=${pkgs.util-linux}/bin:${pkgs.coreutils}/bin:$PATH
    if [ ! -d /sys/firmware/efi/efivars ]; then
      echo "aos-sb-enroll: efivarfs not mounted — not a UEFI boot?" >&2
      exit 1
    fi
    uv=${pkgs.efitools}/bin/efi-updatevar
    "$uv" -f ${enrollAuthDir}/db.auth  db
    "$uv" -f ${enrollAuthDir}/KEK.auth KEK
    "$uv" -f ${enrollAuthDir}/PK.auth  PK
    echo "aos-sb-enroll: enrolled db, KEK, PK (now in User Mode)"
  '';

  # The PCR-policy public key must live inside the initrd: first-boot
  # sealing of /var reads it pre-switch-root. The initrd copies a fixed
  # package set, not the whole toplevel closure, so the measured-boot branch
  # retains a normal native artifact with a checked-in module. Re-evaluation
  # receives this same public-only artifact rather than a derivation builder.
  pcrKeyForInitrd = pkgs.mkDerivation {
    pname = "aos-pcr-pubkey";
    version = "1";
    module = ../../pkgs/boot/_aos-boot-storage/pcr-policy-key;
    moduleDeps = [pkgs.aos-boot-storage];
    src = null;
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out"
          cp ${toString cfg.measuredBoot.pcrPublicKey} "$out/pcr.pem"
        '';
      }
    ];
  };
in {
  inherit
    copyPublicFile
    dbCertificateSource
    moduleCertificateSource
    enrollmentSource
    lockdownKernel
    enrollScriptSource
    pcrKeyForInitrd
    ;
}
