##! fribidi — Unicode bidirectional text support for image rendering.
{
  mkDerivation,
  fetchurl,
  buildPackages,
  stdenv,
  lib,
}: let
  version = "1.0.16";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "fribidi";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A line containing left-to-right Latin and right-to-left Hebrew text.";
        operation = "Render the logical line in visual order with a left-to-right base direction.";
        expected = "The Hebrew run is reversed while the Latin run remains in order.";
        argv = ["@out@/bin/fribidi" "--ltr" "--nopad" "--charset" "UTF-8" "@work@/mixed.txt"];
        files = {
          "mixed.txt" = "abc אבג\n";
        };
        stdout = "abc גבא\n";
        stderr = "";
      };
      badInput = {
        input = "An unknown character set name.";
        operation = "Request visual ordering with an unsupported character set.";
        expected = "The command rejects the character set before processing input.";
        argv = ["@out@/bin/fribidi" "--charset" "AOS-INVALID" "@work@/plain.txt"];
        files = {
          "plain.txt" = "abc\n";
        };
        exitCode = 255;
        stdout = "";
      };
    };
    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";
    src = fetchurl {
      urls = ["https://github.com/fribidi/fribidi/releases/download/v${version}/fribidi-${version}.tar.xz"];
      hash = "0p50krd2mn244y5fqw5li9623qq9lf40wbxyj6g4fh2x4ddxw70v";
    };

    buildDeps = [buildPackages.meson buildPackages.ninja buildPackages.python3];
    runtimeDeps = [];

    phases =
      [
        {
          name = "unpack";
          script = ''
            tar xf "$src"
            cd fribidi-${version}
            # Meson runs the fixture runner during the native test suite.
            sed -i '1c#!${buildPackages.python3}/bin/python3' test/test-runner.py
          '';
        }
        {
          name = "configure";
          script = ''
            meson setup build $mesonFlags --prefix="$out" --libdir=lib --buildtype=release
          '';
        }
        {
          name = "build";
          script = ''
            # Ninja invokes Meson's Python helpers without its CLI wrapper.
            PYTHONPATH=${buildPackages.meson}/lib/python3/site-packages \
              ninja -C build -j"$NIX_BUILD_CORES"
          '';
        }
      ]
      ++ (
        if stdenv.isCross
        then []
        else [
          {
            name = "check";
            script = ''
              meson test -C build --print-errorlogs
            '';
          }
        ]
      )
      ++ [
        {
          name = "install";
          script = ''
            meson install -C build
            mkdir -p "$out/share/licenses/fribidi"
            cp COPYING "$out/share/licenses/fribidi/"
          '';
        }
      ];

    meta = {
      description = "Unicode bidirectional text library and command-line tools";
      homepage = "https://github.com/fribidi/fribidi";
      license = "LGPL-2.1-or-later";
    };
  }
