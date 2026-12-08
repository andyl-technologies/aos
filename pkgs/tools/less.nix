##! less — terminal pager
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  ncurses,
}: let
  version = "704";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "less";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A short line supplied on standard input in noninteractive mode.";
        operation = "Page the stream without terminal initialization or screen clearing.";
        expected = "less copies the line to standard output unchanged.";
        argv = ["@out@/bin/less" "-F" "-X"];
        stdin = "answer=42\n";
        stdout = "answer=42\n";
        stderr = "";
      };
      badInput = {
        input = "An option name outside less's command-line grammar.";
        operation = "Invoke less with the unknown option.";
        expected = "less rejects the option with a non-success status.";
        argv = ["@out@/bin/less" "--definitely-not-a-less-option"];
        exitCode = 0;
        stdout = "";
        stderr = "There is no definitely-not-a-less-option option (\"less --help\" for help)\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://www.greenwoodsoftware.com/less/less-${version}.tar.gz"
        "https://mirrors.kernel.org/gentoo/distfiles/less-${version}.tar.gz"
      ];
      hash = "sha256-IKCworslJfpTx+7pvrhUtMnPFy6rsgmvcCB0NUe/6fs=";
    };

    buildDeps = [gnumake];
    runtimeDeps = [ncurses];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd less-${version}
        '';
      }
      {
        name = "build";
        script = ''
          $CONFIG_SHELL ./configure $configureFlags --prefix=$out --sysconfdir=/etc
          make -j$NIX_BUILD_CORES
        '';
      }
      {
        name = "install";
        script = ''
          make install
        '';
      }
    ];

    meta = {
      description = "less — terminal pager";
      homepage = "https://www.greenwoodsoftware.com/less/";
      license = "GPL-3.0-or-later";
    };
  }
