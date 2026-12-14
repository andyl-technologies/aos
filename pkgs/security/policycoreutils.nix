##! policycoreutils — SELinux core policy utilities
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  pkg-config,
  gettext,
  libsepol,
  libselinux,
  libsemanage,
  libxcrypt,
  audit,
}: let
  mkSelinuxComponent = import ./_selinux-component.nix {
    inherit lib mkDerivation fetchurl gnumake;
  };
in
  mkSelinuxComponent {
    pname = "policycoreutils";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "The SELinux context system_u:system_r:init_t:s0.";
        operation = "Extract its user component through secon.";
        expected = "Secon prints system_u exactly.";
        argv = ["@out@/bin/secon" "-u" "system_u:system_r:init_t:s0"];
        stdout = "system_u\n";
        stderr = "";
      };
      badInput = {
        input = "A security context containing only one field.";
        operation = "Extract its user through secon.";
        expected = "Secon rejects the malformed context with status 1.";
        argv = ["@out@/bin/secon" "-u" "missing-fields"];
        stdout = "";
        stderr = "secon: Couldn't create context from: missing-fields\n";
      };
    };

    extraBuildDeps = [
      pkg-config
      gettext
    ];
    runtimeDeps = [
      libsepol
      libselinux
      libsemanage
      libxcrypt
      audit
    ];
    cflagsDeps = [
      libsepol
      libselinux
      libsemanage
      audit
      libxcrypt
    ];
    makeFlags = ["SBINDIR=$out/sbin"];
    preInstall = ''
      # Fix po/Makefile: replace hardcoded /usr/bin/install with install
      sed -i 's|/usr/bin/install|install|g' po/Makefile
    '';
    installFlags = [
      "ETCDIR=$out/etc"
      ''DESTDIR=""''
    ];

    meta = {
      description = "policycoreutils — SELinux core policy management utilities";
      license = "GPL-2.0-or-later";
    };
  }
