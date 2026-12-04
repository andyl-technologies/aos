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
  version = "3.11";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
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

    inherit version;

    src = fetchurl {
      urls = [
        "https://github.com/SELinuxProject/selinux/releases/download/${version}/selinux-${version}.tar.gz"
      ];
      hash = "sha256-a21Hqw81/hwJvaDGKCHI2XoMvn9ulASzON973gGCxPQ=";
    };

    buildDeps = [
      gnumake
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
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd selinux-${version}/policycoreutils
        '';
      }
      {
        name = "build";
        script = ''
          make PREFIX=$out SBINDIR=$out/sbin \
            CFLAGS="-I${libsepol}/include -I${libselinux}/include -I${libsemanage}/include -I${audit}/include -I${libxcrypt}/include" \
            LDFLAGS="-L${libsepol}/lib -L${libselinux}/lib -L${libsemanage}/lib -L${audit}/lib -L${libxcrypt}/lib" \
            -j$NIX_BUILD_CORES
        '';
      }
      {
        name = "install";
        script = ''
          # Fix po/Makefile: replace hardcoded /usr/bin/install with install
          sed -i 's|/usr/bin/install|install|g' po/Makefile
          make install PREFIX=$out SBINDIR=$out/sbin ETCDIR=$out/etc \
            DESTDIR=""
        '';
      }
    ];

    meta = {
      description = "policycoreutils — SELinux core policy management utilities";
      homepage = "https://github.com/SELinuxProject/selinux";
      license = "GPL-2.0-or-later";
    };
  }
