##! BibTeX — Bibliography processor used by documentation generators.
{
  lib,
  mkDerivation,
  fetchurl,
  buildPackages,
  stdenv,
  bash,
  zlib,
}: let
  mkMakePackage = import ../build-support/_make-package.nix {
    inherit lib mkDerivation stdenv;
    gnumake = buildPackages.gnumake;
  };
  sourceVersion = "20260301";
  referenceDatabase = ''
    @article{demo,
      author = {Ada Lovelace},
      title = {AOS bibliography}
    }
  '';
  bibliographyStyle = ''
    ENTRY { author title } {} {}
    FUNCTION {article} { author write$ newline$ title write$ newline$ }
    READ
    ITERATE {call.type$}
  '';
in
  mkMakePackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "bibtex";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "An auxiliary file, bibliography entry, and minimal BibTeX style.";
        operation = "Generate a bibliography using the installed BibTeX executable.";
        expected = "The bibliography contains the selected author's name and title.";
        files = {
          "references.aux" = ''
            \relax
            \citation{demo}
            \bibdata{references}
            \bibstyle{minimal}
          '';
          "references.bib" = referenceDatabase;
          "minimal.bst" = bibliographyStyle;
        };
        artifacts = [
          {
            path = "references.bbl";
            text = "Ada Lovelace\nAOS bibliography\n";
          }
        ];
        argv = ["@out@/bin/bibtex" "references"];
        stderr = "";
      };
      badInput = {
        input = "An auxiliary file naming a bibliography style that does not exist.";
        operation = "Run the installed BibTeX executable with the unavailable style.";
        expected = "BibTeX reports the missing style and fails.";
        files = {
          "invalid.aux" = ''
            \relax
            \citation{demo}
            \bibdata{references}
            \bibstyle{aos-missing-style}
          '';
          "references.bib" = referenceDatabase;
        };
        argv = ["@out@/bin/bibtex" "invalid"];
        exitCode = 2;
        stderr = "";
      };
    };
    version = "0.99e-texlive-${sourceVersion}";
    outputs = ["out" "tools"];
    src = fetchurl {
      urls = ["https://mirrors.ctan.org/systems/texlive/Source/texlive-${sourceVersion}-source.tar.xz"];
      hash = "1w70yn1gqq1jjb461rhn8l3zyfb1pbbrbpzv5xl0mf1zvmz85sij";
    };

    buildDeps =
      [buildPackages.perl buildPackages.flex buildPackages.bison buildPackages.pkg-config]
      ++ lib.optional stdenv.isCross buildPackages.bibtex.tools;
    runtimeDeps = [bash zlib];

    sourceRoot = "texlive-${sourceVersion}-source";
    postUnpack = ''
      for directory in build-aux texk/kpathsea texk/web2c; do
        AOS_RUNTIME_SHELL="${bash}/bin/bash" AOS_BUILD_SHELL="$CONFIG_SHELL" \
          "$CONFIG_SHELL" ${../../stdenv/runtime-scripts.sh} "$directory"
      done
    '';

    configurePhase = ''
      # WEB source translation executes on the build platform.
      export BUILDCC="''${BUILD_CC:-$CC}"
      mkdir build
      cd build
      # Select the WEB-to-C tools and their Kpathsea dependency. This
      # package installs BibTeX, not the unrelated typesetting engines.
      $CONFIG_SHELL ../configure $configureFlags --prefix="$out" \
        --disable-all-pkgs --enable-web2c --disable-native-texlive-build \
        --with-system-zlib --disable-missing --without-x \
        --disable-tex --disable-etex --disable-uptex --disable-euptex \
        --disable-aleph --disable-hitex --disable-pdftex --disable-luatex \
        --disable-luajittex --disable-luahbtex --disable-luajithbtex \
        --disable-mp --disable-pmp --disable-texprof --disable-upmp \
        --disable-xetex --disable-mf --disable-mflua --disable-mfluajit
    '';

    buildFlags = [''SHELL="$CONFIG_SHELL"''];
    postBuild = ''
      make -C texk/web2c -j"$NIX_BUILD_CORES" SHELL="$CONFIG_SHELL" bibtex tangle ctangle tie otangle
    '';

    checkPhase = ''
      (
        cd texk/web2c
        srcdir="$PWD/../../../texk/web2c" \
          "$CONFIG_SHELL" ../../../texk/web2c/bibtex.test
      )
    '';

    installPhase = ''
      make -C texk/kpathsea install SHELL="$CONFIG_SHELL"
      install -D -m755 texk/web2c/bibtex "$out/bin/bibtex"
      mkdir -p "$tools/bin" "$tools/share/licenses/bibtex"
      for tool in tangle ctangle tie otangle; do
        install -m755 "texk/web2c/$tool" "$tools/bin/$tool"
      done
      install -D -m644 ../texk/web2c/man/bibtex.man "$out/share/man/man1/bibtex.1"
      mkdir -p "$out/share/licenses/bibtex"
      cp ../texk/web2c/bibtex.web "$out/share/licenses/bibtex/"
      cp ../texk/kpathsea/COPYING.LESSERv2 "$out/share/licenses/bibtex/"
      cp ../texk/web2c/pdftexdir/COPYINGv2 "$out/share/licenses/bibtex/"
      cp -R "$out/share/licenses/bibtex/." "$tools/share/licenses/bibtex/"
      AOS_RUNTIME_SHELL="${bash}/bin/bash" AOS_BUILD_SHELL="$CONFIG_SHELL" \
        "$CONFIG_SHELL" ${../../stdenv/runtime-scripts.sh} "$out"
    '';

    meta = {
      description = "BibTeX bibliography processor with Kpathsea file lookup";
      homepage = "https://tug.org/bibtex/";
      license = "Knuth-CTAN AND GPL-2.0-or-later AND LGPL-2.1-or-later";
    };
  }
