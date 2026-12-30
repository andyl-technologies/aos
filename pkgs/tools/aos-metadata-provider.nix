##! aos-metadata-provider - typed platform acquisition and provisioning policy
{
  lib,
  mkAosBazelPackage,
  gcc-libs,
  libssh2,
  nix,
  openssl,
  zlib,
  zstd,
}: let
  version = "0.1.0";
in
  mkAosBazelPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "aos-metadata-provider";
    packageName = "aos-platform-metadata";
    inherit version;
    packageLabel = "//crates/boot/aos-platform-metadata:package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-metadata-acquisition-provider";
      entryPoint = "bin/aos-metadata-acquisition-provider";
    };

    runtimeDeps = [gcc-libs openssl libssh2 zlib zstd nix];
    module = ./_aos-metadata-provider;

    postInstall = ''
      mkdir -p "$out/libexec"
      ln -s ${nix}/bin/nix-store "$out/libexec/nix-store"
      # Dispatch both metadata providers from one binary via a single-component
      # sibling symlink so the initrd does not carry two copies of the runtime.
      ln -sfn aos-metadata-acquisition-provider "$out/bin/aos-metadata-policy-provider"
      test -x "$out/bin/aos-metadata-acquisition-provider"
      test -x "$out/bin/aos-metadata-policy-provider"
    '';

    meta = {
      mainProgram = "aos-metadata-acquisition-provider";
      description = "Typed platform metadata acquisition and provisioning policy provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  }
