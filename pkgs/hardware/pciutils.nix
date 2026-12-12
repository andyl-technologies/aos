##! pciutils — PCI bus inspection and configuration tools
{
  lib,
  mkDerivation,
  fetchurl,
  stdenv,
  gnumake,
  pkg-config,
  hwdata,
  kmod,
  zlib,
}: let
  version = "3.15.0";
  # Upstream otherwise selects CPU-specific access methods using uname on
  # the builder, which enables x86 I/O instructions in an ARM cross build.
  targetMakeFlags = lib.optional (stdenv.isCross && stdenv.hostPlatform.isLinux) "HOST=${stdenv.hostPlatform.config}";
  mkMakePackage = import ../build-support/_make-package.nix {
    inherit lib mkDerivation gnumake stdenv;
  };
in
  mkMakePackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "pciutils";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A PCI configuration dump for an Intel 8086:1237 host bridge.";
        operation = "Parse the dump and render its numeric identity through lspci.";
        expected = "Lspci reports the exact bus address, class, device ID, and revision.";
        argv = ["@out@/bin/lspci" "-F" "pci.dump" "-n"];
        files = {
          "pci.dump" = "00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)\n00: 86 80 37 12 06 00 00 00 02 00 00 06 00 00 00 00\n";
        };
        stdout = "00:00.0 0600: 8086:1237 (rev 02)\n";
        stderr = "";
      };
      badInput = {
        input = "A PCI dump containing an unterminated record.";
        operation = "Parse the malformed dump through lspci.";
        expected = "Lspci rejects the dump with status 1.";
        argv = ["@out@/bin/lspci" "-F" "pci.dump" "-n"];
        files = {
          "pci.dump" = "unterminated";
        };
        stdout = "";
      };
    };

    # Keep the exact release until a broader upstream compatibility policy is verified.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/pciutils/pciutils/archive/refs/tags/v${version}.tar.gz"
      ];
      hash = "sha256-BvRnZCBXWZrPOWvBc0BFL6wzCPHgi+GeDDJYfkLXAXs=";
    };

    extraBuildDeps = [pkg-config];
    runtimeDeps = [kmod zlib];
    propagatedDeps = [zlib];

    sourceRoot = "pciutils-${version}";
    makeFlags =
      [
        ''CC="$CC"''
        ''AR="$AR"''
        ''RANLIB="$RANLIB"''
        ''PREFIX="$out"''
        ''LIBDIR="$out/lib"''
        "SHARED=yes"
        "DNS=yes"
        ''IDSDIR="$out/share"''
      ]
      ++ targetMakeFlags;
    installTargets = ["install" "install-lib"];
    postInstall = ''
      cp "${hwdata}/share/hwdata/pci.ids" "$out/share/pci.ids"
      rm -f "$out/sbin/update-pciids"
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-pciutils";
        tool = self;
        command = "lspci --version";
      };
    };

    meta = {
      description = "PCI bus inspection and configuration tools";
      homepage = "https://mj.ucw.cz/sw/pciutils/";
      license = "GPL-2.0-or-later";
      mainProgram = "lspci";
    };
  }
