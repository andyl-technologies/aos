##! Shared builder for SELinux userspace components from the upstream selinux tarball.
##! Underscore prefix = not auto-discovered. Imported by SELinux leaf package definitions.
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: {
  pname,
  subdir ? pname,
  smokeTest,
  extraBuildDeps ? [],
  runtimeDeps ? [],
  propagatedDeps ? [],
  makeFlags ? [],
  buildFlags ? [],
  installFlags ? [],
  preInstall ? "",
  cflagsDeps ? [],
  checks ? null,
  meta,
}: let
  version = "3.11";
  joinFlags = flags: builtins.concatStringsSep " " flags;
  cflags = builtins.concatStringsSep " " (map (dep: "-I${dep}/include") cflagsDeps);
  ldflags = builtins.concatStringsSep " " (map (dep: "-L${dep}/lib") cflagsDeps);
  buildArgs =
    ["PREFIX=$out"]
    ++ makeFlags
    ++ buildFlags
    ++ lib.optionals (cflagsDeps != []) [
      ''CFLAGS="${cflags}"''
      ''LDFLAGS="${ldflags}"''
    ]
    ++ ["-j$NIX_BUILD_CORES"];
  installArgs = ["PREFIX=$out"] ++ makeFlags ++ installFlags;
in
  mkDerivation (
    {
      platformSupport = lib.packagePlatform.presets.linuxPublic;
      inherit pname version smokeTest runtimeDeps propagatedDeps;

      src = fetchurl {
        urls = [
          "https://github.com/SELinuxProject/selinux/releases/download/${version}/selinux-${version}.tar.gz"
        ];
        hash = "sha256-a21Hqw81/hwJvaDGKCHI2XoMvn9ulASzON973gGCxPQ=";
      };

      buildDeps = [gnumake] ++ extraBuildDeps;

      phases = [
        {
          name = "unpack";
          script = ''
            tar xf $src
            cd selinux-${version}/${subdir}
          '';
        }
        {
          name = "build";
          script = ''
            make ${joinFlags buildArgs}
          '';
        }
        {
          name = "install";
          script = ''
            ${lib.optionalString (preInstall != "") "${preInstall}\n"}make install ${joinFlags installArgs}
          '';
        }
      ];

      meta =
        {
          homepage = "https://github.com/SELinuxProject/selinux";
        }
        // meta;
    }
    // lib.optionalAttrs (checks != null) {inherit checks;}
  )
