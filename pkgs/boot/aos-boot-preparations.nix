##! aos-boot-preparations - exact compiled initrd configuration commands
{
  lib,
  stdenv,
  mkDerivation,
  rust,
  aos,
  systemd,
  nix,
  service-management,
  aos-boot-storage,
  aos-boot-identity,
  aos-configuration-lower,
  bash,
  coreutils,
  erofs-utils,
  jq,
  sbsigntools,
  tpm2-tools,
  util-linux,
}: let
  # These entry points freeze the complete selected boot-tool closure with
  # env!, so the standalone target is deliberately compiled outside Cargo.
  source = ../../crates/boot/aos-boot-runtime/standalone;
  packageRuntime = aos.packageRuntime;
  rustTool =
    if stdenv.isCross
    then rust.passthru.buildTool
    else rust;
  rustcTargetFlags = lib.optionalString stdenv.isCross "--target ${stdenv.hostPlatform.config} -C linker=$CC ";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "aos-boot-preparations";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-boot-preparations";
      entryPoint = "bin/aos-boot-preparations";
    };

    version = "0.1.0";
    src = source;

    buildDeps = [rustTool];
    runtimeDeps = [
      nix
      systemd
      aos-boot-storage
      aos-boot-identity
      aos-configuration-lower
      packageRuntime
      bash
      coreutils
      erofs-utils
      jq
      sbsigntools
      tpm2-tools
      util-linux
    ];
    propagatedDeps = [];
    module = ./_aos-boot-preparations;
    moduleDeps = [service-management aos-boot-storage];

    phases = [
      {
        name = "build";
        script = ''
          export AOS_PACKAGE_RUNTIME=${packageRuntime}/bin/aos-package-runtime
          export AOS_BOOT_CONFIGURATION=${packageRuntime}/bin/aos-boot-configuration
          export AOS_CONFIGURATION_BOOT=${aos-configuration-lower}/bin/aos-configuration-boot

          ${rustTool}/bin/rustc ${rustcTargetFlags}--edition=2024 --crate-name aos_initrd_preparation ${source}/initrd_preparation.rs -o aos-boot-preparations
          ${lib.optionalString (!stdenv.isCross) ''
            ${rustTool}/bin/rustc --edition=2024 --crate-name aos_initrd_preparation --test ${source}/initrd_preparation.rs -o aos-boot-preparations-tests
            ./aos-boot-preparations-tests
          ''}
        '';
      }
      {
        name = "install";
        script = ''
          mkdir -p $out/bin
          cp aos-boot-preparations $out/bin/
          for source in ${./_aos-boot-preparations}/*.sh; do
            destination="$out/bin/$(basename "$source" .sh)"
            sed -e 's|@bash@|${bash}|g' \
              -e 's|@package_runtime@|${packageRuntime}|g' \
              -e 's|@boot_identity@|${aos-boot-identity}|g' \
              -e 's|@util_linux@|${util-linux}|g' \
              -e 's|@nix@|${nix}|g' \
              -e 's|@coreutils@|${coreutils}|g' \
              "$source" > "$destination"
            chmod 0555 "$destination"
          done
        '';
      }
    ];

    meta = {
      description = "Exact compiled initrd configuration preparations";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-boot-preparations";
    };
  }
