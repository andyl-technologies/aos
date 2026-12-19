##! Graph layout engines and rendering tools.
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  buildPackages,
  callPackage,
  stdenv,
  expat,
  zlib,
  libtool,
  cairo,
  pango,
  fontconfig,
  freetype,
  libpng,
  libwebp,
  harfbuzz,
}: let
  version = "16.1.0";
  glib = callPackage ../libs/_image-glib.nix {};
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "graphviz";
    smokeTest = lib.qualification.commandProbe {
      primary = {
        input = "A directed graph containing source and target nodes.";
        operation = "Render the graph to SVG with the installed dot engine.";
        expected = "The SVG contains both node labels.";
        files."probe.dot" = "digraph probe { source -> target }\n";
        artifacts = [];
        steps = [
          {
            argv = ["@out@/bin/dot" "-Tsvg" "probe.dot" "-o" "probe.svg"];
            exit_code = 0;
            stdout.exact = "";
            stderr.exact = "";
          }
          {
            argv = [
              "@python@"
              "-c"
              ''
                from pathlib import Path

                svg = Path("probe.svg").read_text()
                assert "<svg" in svg
                assert "<title>source</title>" in svg
                assert "<title>target</title>" in svg
                print("graphviz rendered directed graph")
              ''
            ];
            exit_code = 0;
            stdout.exact = "graphviz rendered directed graph\n";
            stderr.exact = "";
          }
        ];
      };
      badInput = {
        input = "A directed graph with a missing edge target.";
        operation = "Parse the invalid DOT source.";
        expected = "Dot rejects the syntax error.";
        files."broken.dot" = "digraph probe { source -> }\n";
        artifacts = [];
        steps = [
          {
            argv = ["@out@/bin/dot" "-Tsvg" "broken.dot" "-o" "broken.svg"];
            exit_code = 1;
            observes_rejection = true;
            stdout.exact = "";
          }
        ];
      };
    };
    inherit version;
    src = fetchurl {
      urls = ["https://gitlab.com/api/v4/projects/4207231/packages/generic/graphviz-releases/${version}/graphviz-${version}.tar.xz"];
      hash = "1hw32zvc47gzk9wq0h0gnxnx41b6cjmm7yyhpb1qs9p5ycc1frhg";
    };

    buildDeps = [buildPackages.pkg-config buildPackages.flex buildPackages.bison buildPackages.python3];
    runtimeDeps = [expat zlib libtool cairo pango fontconfig freetype libpng libwebp glib harfbuzz];

    dontDisableStatic = true;

    preConfigure =
      ''
        # Pango uses the image stack's GLib, including its development output.
        export PKG_CONFIG_PATH="${glib.dev}/lib/pkgconfig:$PKG_CONFIG_PATH"
        export LDFLAGS="-L${glib.dev}/lib${lib.optionalString stdenv.hostPlatform.isLinux " \${NIX_LDFLAGS:-}"} ''${LDFLAGS:-}"
      ''
      + lib.optionalString (stdenv.isCross && stdenv.hostPlatform.isDarwin) ''
        # Avoid libtool's unsupported `ld -r -keep_private_externs` fallback on ld64.lld.
        export lt_cv_apple_cc_single_mod=yes
        export lt_cv_ld_force_load=yes
      ''
      + lib.optionalString (stdenv.isCross && stdenv.hostPlatform.isLinux) ''
        # The cross linker does not search build-tree RUNPATH entries
        # when resolving indirect dependencies of Graphviz's shared libs.
        for library in cdt cgraph gvc pathplan xdot; do
          export LDFLAGS="$LDFLAGS -Wl,-rpath-link,$PWD/lib/$library/.libs"
        done
      '';

    makeFlags = [''SHELL="$CONFIG_SHELL"''];

    postInstall =
      ''
        mkdir -p "$out/share/licenses/graphviz"
        cp COPYING cpl1.0.txt "$out/share/licenses/graphviz/"
      ''
      + lib.optionalString (stdenv.isCross && stdenv.hostPlatform.isLinux) ''
        # Plugin registrations contain names and format capabilities, not
        # machine addresses. Reuse the matching native Linux inventory
        # only when both builds install exactly the same plugin libraries.
        find "$out/lib/graphviz" -name 'libgvplugin_*.so.8' -printf '%f\n' | sort > target-plugins
        find ${buildPackages.graphviz}/lib/graphviz -name 'libgvplugin_*.so.8' -printf '%f\n' | sort > native-plugins
        cmp target-plugins native-plugins
        cp ${buildPackages.graphviz}/lib/graphviz/config8 "$out/lib/graphviz/config8"
      ''
      + lib.optionalString (!stdenv.isCross) ''
        "$out/bin/dot" -c
        printf '%s\n' 'digraph { source -> staging }' > smoke.dot
        "$out/bin/dot" -Tsvg smoke.dot -o smoke.svg
        grep -q '<svg' smoke.svg
        grep -q 'source' smoke.svg
        grep -q 'staging' smoke.svg
        # Loading installed plugins exercises their runtime library paths.
        "$out/bin/dot" -Tpng:cairo smoke.dot -o smoke.png
        "$out/bin/dot" -Twebp smoke.dot -o smoke.webp
        test -s smoke.png
        test -s smoke.webp
      '';

    meta = {
      description = "Graph layout engines and rendering tools";
      homepage = "https://graphviz.org/";
      license = "EPL-2.0";
    };
  }
