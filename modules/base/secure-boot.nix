##! modules/base/secure-boot.nix — UEFI Secure Boot signing + enrollment
##!
##! Declares `aos.boot.secureBoot`. When enabled it does two things:
##!
##!  1. Exposes the db signing key/cert that the selected package image
##!     builder reads to sign its boot artifacts. Signing is OFF by default,
##!     so the base image stays
##!     byte-reproducible and carries no key — SB material is a
##!     deployment overlay.
##!
##!  2. Installs the guest-side enrollment path: efitools plus an
##!     `aos-sb-enroll` command that writes the db → KEK → PK
##!     authenticated variables through efivarfs. Setting PK takes the
##!     firmware out of Setup Mode into User (enforcing) mode. This is
##!     the same first-boot enrollment hook a bare-metal deployment uses;
##!     the secure-boot CI test drives it explicitly.
##!
##! The key/cert and the enrollment `.auth` blobs come from a key
##! hierarchy the deployment owns; the CI test points them at the
##! throwaway `pkgs.secure-boot-test-keys`.
{
  config,
  lib,
  pkgs,
  packageModulesAvailable ? false,
  ...
}: let
  cfg = config.aos.boot.secureBoot;
  externalFinalization = cfg.externalFinalization.enable;
  frozenArtifacts = config.aos.config.frozenArtifacts;
  configArtifacts = config.aos.config.artifacts;
  artifacts = import ./_secure-boot-artifacts.nix {
    inherit pkgs cfg externalFinalization;
  };
  unfrozenSource = name: source:
    if frozenArtifacts ? ${name}
    then null
    else source;
  enrollScript = configArtifacts.secure-boot-enroll;
  retainPcrPolicy = _: {
    packages = [artifacts.pcrKeyForInitrd];
    configuration = [];
  };
  hardenedProfile =
    (config.aos.profiles.canonicalRelease.enable or false)
    || (config.aos.security.level or null) == "hardened";
  secureBootPolicy = builtins.path {
    path = ./_secure-boot-enable.nix;
    name = "aos-secure-boot-enable.nix";
  };
  measuredBootPolicy = builtins.path {
    path = ./_measured-boot-enable.nix;
    name = "aos-measured-boot-enable.nix";
  };
  noSetupModePolicy = builtins.path {
    path = ./_measured-var-no-setup-mode.nix;
    name = "aos-measured-var-no-setup-mode.nix";
  };
in {
  imports = lib.optionals (!packageModulesAvailable) [../../pkgs/boot/_aos-boot-storage/measurement-options.nix];
  options.aos.boot.secureBoot = {
    externalFinalization = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Build an unsigned release assembly and require the release
          coordinator to obtain all private-key operations from external
          role-bound signers. No private signing key may enter the Nix store
          when this mode is enabled.
        '';
      };

      secureBootRole = lib.mkOption {
        type = lib.types.nonEmptyStr;
        default = "secure-boot-release";
        description = "External signer role authorized for PE/COFF artifacts.";
      };

      moduleRole = lib.mkOption {
        type = lib.types.nonEmptyStr;
        default = "kernel-module-release";
        description = "External signer role authorized for kernel modules.";
      };

      pcrRole = lib.mkOption {
        type = lib.types.nonEmptyStr;
        default = "pcr-policy-release";
        description = "External signer role authorized for PCR policies.";
      };
    };

    dbKey = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Path to the db private key (PEM) used to sign the UKI and
        sd-boot. In production this is a key reference held offline; the
        value must resolve at image-build time.
      '';
    };

    dbCert = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Path to the db certificate (PEM); required with dbKey.";
    };

    _effectiveDbCert = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      readOnly = true;
      internal = true;
      description = "Public-only Secure Boot certificate retained by the image.";
    };

    enrollAuthDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Directory containing the signed authenticated-variable blobs
        `db.auth`, `KEK.auth`, `PK.auth` that `aos-sb-enroll` writes via
        efivarfs. These are public material (no private keys); point a
        production deployment at a public-only directory.
      '';
    };

    _effectiveEnrollAuthDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      readOnly = true;
      internal = true;
      description = "Public-only firmware enrollment artifact retained by the image.";
    };

    lockdown = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Build and boot a lockdown deployment kernel: lockdown LSM +
          enforced module signing + signed kexec. Requires
          `aos.boot.secureBoot.enable` (lockdown is only meaningful once
          the firmware enforces SB; it auto-engages under SB via
          LOCK_DOWN_IN_EFI_SECURE_BOOT). Closes the gap a signed-but-not-
          locked kernel leaves open — loading unsigned modules,
          /dev/mem, kexec of an unsigned image.
        '';
      };

      mode = lib.mkOption {
        type = lib.types.enum ["integrity" "confidentiality"];
        default = "confidentiality";
        description = ''
          Lockdown mode passed on the kernel cmdline. `confidentiality`
          is stricter (also blocks reads that could leak kernel memory);
          `integrity` blocks only writes that could alter the running
          kernel. Under SB the LSM defaults to integrity; this can raise
          it.
        '';
      };

      moduleSigningKey = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Path to a combined PEM (private key + X.509 cert) for
          CONFIG_MODULE_SIG_KEY. A deployment-owned key, distinct from
          the UEFI db key. The kernel embeds the cert and signs its
          modules with this at build time.
        '';
      };

      moduleSigningCert = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Public X.509 certificate embedded in an external-finalization
          lockdown kernel. The release finalizer signs every shipped module
          with the corresponding external role before image assembly.
        '';
      };

      _effectiveModuleSigningCert = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        readOnly = true;
        internal = true;
        description = "Public-only module certificate retained by the image.";
      };
    };

    measuredBoot = {
      pcrPrivateKey = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Path to the PCR-policy private key (PEM). ukify signs the UKI's
          PCR policy with it at build time. A release-time offline key,
          distinct from the db key and the module-signing key.
        '';
      };
    };
  };

  config = lib.mkMerge [
    {
      # This command is image-fixed. Preserve its stage-1 store path in the
      # base library so a stage-2 evaluation never calls a builder that is
      # intentionally absent from the frozen package set.
      aos.config._artifactSources.secure-boot-enroll =
        unfrozenSource "secure-boot-enroll" artifacts.enrollScriptSource;
    }

    (lib.mkIf cfg.enable {
      aos.activation.stages.host.configuration = [secureBootPolicy];
      aos.activation.stages.initrd.configuration = [secureBootPolicy];
      aos.config._artifactSources = lib.mkIf externalFinalization {
        secure-boot-db-public =
          unfrozenSource "secure-boot-db-public" artifacts.dbCertificateSource;
        secure-boot-enrollment-public =
          unfrozenSource "secure-boot-enrollment-public" artifacts.enrollmentSource;
        module-signing-certificate-public =
          unfrozenSource "module-signing-certificate-public" artifacts.moduleCertificateSource;
      };
      aos.boot.secureBoot = {
        _effectiveDbCert =
          if externalFinalization
          then "${configArtifacts.secure-boot-db-public}/certificate.pem"
          else cfg.dbCert;
        _effectiveEnrollAuthDir =
          if externalFinalization
          then "${configArtifacts.secure-boot-enrollment-public}"
          else cfg.enrollAuthDir;
        lockdown._effectiveModuleSigningCert =
          if externalFinalization
          then "${configArtifacts.module-signing-certificate-public}/certificate.pem"
          else cfg.lockdown.moduleSigningCert;
      };
      assertions = [
        {
          assertion = cfg.dbCert != null;
          message = "aos.boot.secureBoot.enable requires dbCert.";
        }
        {
          assertion = externalFinalization || cfg.dbKey != null;
          message = "local Secure Boot finalization requires dbKey.";
        }
        {
          assertion = !externalFinalization || cfg.dbKey == null;
          message = "external Secure Boot finalization forbids dbKey in the Nix evaluation.";
        }
        {
          assertion =
            !externalFinalization
            || (cfg.lockdown.enable
              && cfg.measuredBoot.enable
              && config.aos.boot.recovery.enable
              && config.aos.security.verity.enable);
          message = "external image finalization requires lockdown, measured boot, recovery, and dm-verity.";
        }
        {
          assertion = cfg.enrollAuthDir != null;
          message = "aos.boot.secureBoot.enable requires enrollAuthDir (db/KEK/PK .auth).";
        }
      ];

      environment.systemPackages = [pkgs.efitools enrollScript];

      # Keep the public firmware db authority available to stage 2 through
      # /etc. The initrd recovery-retention check references cfg.dbCert
      # directly, which retains that immutable store object in the initrd
      # closure without creating a toplevel/initrd dependency cycle.
      environment.etc."aos/trust/secure-boot-db.crt".source = cfg._effectiveDbCert;

      # First-boot recovery seeding authenticates the ESP copy before it
      # records any retention evidence. The initrd copies an explicit package
      # closure, so the focused PE inspection and signature tools belong here.
      aos.boot.initrd.packageRoots = lib.mkIf config.aos.boot.recovery.enable [
        pkgs.pe-tools
        pkgs.sbsigntools
      ];
    })

    (lib.mkIf cfg.lockdown.enable {
      assertions = [
        {
          assertion = cfg.enable;
          message = "aos.boot.secureBoot.lockdown requires aos.boot.secureBoot.enable.";
        }
        {
          assertion = externalFinalization || cfg.lockdown.moduleSigningKey != null;
          message = "local lockdown builds require lockdown.moduleSigningKey.";
        }
        {
          assertion = !externalFinalization || cfg.lockdown.moduleSigningKey == null;
          message = "external lockdown finalization forbids lockdown.moduleSigningKey.";
        }
        {
          assertion = !externalFinalization || cfg.lockdown.moduleSigningCert != null;
          message = "external lockdown finalization requires lockdown.moduleSigningCert.";
        }
      ];

      # Select the package variant through the same kernel-provider input as
      # every other system. Its native module then projects the exact artifact
      # into the checked ability fixed point used by the initrd and image.
      aos.kernel.packageRoot = lib.mkForce artifacts.lockdownKernel;

      # Belt-and-suspenders cmdline: lockdown auto-engages under SB but
      # this pins the mode; module.sig_enforce reinforces MODULE_SIG_FORCE.
      aos.boot.kernelParams = [
        "lockdown=${cfg.lockdown.mode}"
        "module.sig_enforce=1"
      ];
    })

    (lib.mkIf cfg.measuredBoot.enable {
      aos.config._artifactSources.pcr-public-key = artifacts.pcrKeyForInitrd;
      aos.activation.stages.host.configurationBuilders = [retainPcrPolicy];
      aos.activation.stages.initrd.configurationBuilders = [retainPcrPolicy];
      aos.activation.stages.host.configuration = [measuredBootPolicy];
      aos.activation.stages.initrd.configuration =
        [measuredBootPolicy] ++ lib.optional hardenedProfile noSetupModePolicy;
      # Selection exposes the public path to image-only builders. Final stages
      # obtain the declaration solely from the selected native key module.
      aos.boot.secureBoot.measuredBoot._effectivePcrPublicKey = lib.mkIf (!packageModulesAvailable) "${artifacts.pcrKeyForInitrd}/pcr.pem";

      assertions = [
        {
          assertion = cfg.enable;
          message = "aos.boot.secureBoot.measuredBoot requires aos.boot.secureBoot.enable.";
        }
        {
          assertion = cfg.measuredBoot.pcrPublicKey != null;
          message = "aos.boot.secureBoot.measuredBoot requires pcrPublicKey.";
        }
        {
          assertion = externalFinalization || cfg.measuredBoot.pcrPrivateKey != null;
          message = "local measured-boot finalization requires pcrPrivateKey.";
        }
        {
          assertion = !externalFinalization || cfg.measuredBoot.pcrPrivateKey == null;
          message = "external measured-boot finalization forbids pcrPrivateKey.";
        }
      ];

      # Ship the PCR public key into the initrd for first-boot sealing.
      aos.boot.initrd.nonPackageRuntimeArtifacts = [
        (builtins.toString artifacts.pcrKeyForInitrd)
      ];
      environment.etc."aos/pcr-sign.pem".source = "${artifacts.pcrKeyForInitrd}/pcr.pem";
    })
  ];
}
