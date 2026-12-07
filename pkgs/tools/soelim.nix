##! GNU soelim — roff source include preprocessor
{
  lib,
  mkDerivation,
  fetchurl,
  stdenv,
  buildPackages,
  bison,
  gnumake,
  m4,
  perl,
}: let
  version = "1.23.0";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "soelim";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A roff document that includes a second local source file.";
        operation = "Expand the .so request through GNU soelim.";
        expected = "Soelim replaces the include request with the referenced file's exact contents.";
        argv = ["@out@/bin/soelim" "document.roff"];
        files = {
          "answer.roff" = "answer=42\n";
          "document.roff" = ".so answer.roff\n";
        };
        stdout = "answer=42\n";
        stderr = "";
      };
      badInput = {
        input = "A roff include request naming a file that does not exist.";
        operation = "Resolve the missing include through GNU soelim.";
        expected = "Soelim rejects the unresolved include with a failure status.";
        argv = ["@out@/bin/soelim" "document.roff"];
        files = {
          "document.roff" = ".so missing.roff\n";
        };
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://ftp.gnu.org/gnu/groff/groff-${version}.tar.gz"
        "https://ftpmirror.gnu.org/groff/groff-${version}.tar.gz"
      ];
      hash = "sha256-a5dX9ZK3UYtJAutq9+VFcL3Mujeocf3bLTCuOGNRHBM=";
    };

    buildDeps =
      if stdenv.isCross
      then [buildPackages.bison buildPackages.gnumake buildPackages.m4 buildPackages.perl]
      else [bison gnumake m4 perl];
    runtimeDeps = [];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd groff-${version}
        '';
      }
      {
        name = "configure";
        script = ''
          ./configure --prefix=$out ${lib.optionalString stdenv.isCross ''
            --build=${stdenv.buildPlatform.config} \
            --host=${stdenv.hostPlatform.config}
          ''}
        '';
      }
      {
        name = "build";
        script = ''
          # The focused target omits this generated gnulib header from its
          # dependency edge even though libgnu consumes it.
          make lib/unitypes.h lib/uniwidth.h
          make -j$NIX_BUILD_CORES soelim
        '';
      }
      {
        name = "install";
        script = ''
          mkdir -p $out/bin
          install -m 755 soelim $out/bin/soelim
        '';
      }
    ];

    checks = {
      testing,
      self,
      ...
    }: {
      cli = testing.mkToolCheck {
        pname = "tool-soelim";
        tool = self;
        command = "soelim --version";
      };
    };

    meta = {
      description = "GNU roff source include preprocessor";
      homepage = "https://www.gnu.org/software/groff/";
      license = "GPL-3.0-or-later";
    };
  }
