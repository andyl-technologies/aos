##! SVG rendering library, conversion utility, and language bindings.
{
  mkMesonPackage,
  callPackage,
  buildPackages,
  stdenv,
  lib,
  gobject-introspection,
  rust,
  cairo,
  dav1d,
  freetype,
  fontconfig,
  gdk-pixbuf,
  harfbuzz,
  libxml2,
  pango,
  util-linux,
  shared-mime-info,
  glycin-image-rs,
}: let
  sources = callPackage ./_librsvg-sources.nix {};
  glib = callPackage ./_image-glib.nix {};
  mkCargoBuildLinker = import ../build-support/_builders/_cargo-build-linker.nix;
  mkCrossIntrospection = import ../build-support/_builders/_cross-introspection.nix;
  rustTool =
    if stdenv.isCross
    then rust.passthru.buildTool
    else buildPackages.rust;
  glycinDataDirPrefix =
    if stdenv.hostPlatform.isLinux
    then "${glycin-image-rs}/share:"
    else "";
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "librsvg";
    smokeTest = lib.qualification.commandProbe {
      primary = {
        input = "A two-by-two red SVG rectangle.";
        operation = "Render it to PNG and export its drawing as SVG.";
        expected = "The raster has the expected dimensions and the drawing stays red.";
        files."red.svg" = ''
          <svg xmlns="http://www.w3.org/2000/svg" width="2" height="2">
            <rect width="2" height="2" fill="#ff0000"/>
          </svg>
        '';
        artifacts = [];
        steps = [
          {
            argv = ["@out@/bin/rsvg-convert" "-f" "png" "-o" "red.png" "red.svg"];
            exit_code = 0;
            stdout.exact = "";
            stderr.exact = "";
          }
          {
            argv = ["@out@/bin/rsvg-convert" "-f" "svg" "-o" "rendered.svg" "red.svg"];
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
                import struct
                import xml.etree.ElementTree as xml

                header = Path("red.png").read_bytes()[:24]
                assert header[:8] == b"\x89PNG\r\n\x1a\n"
                assert struct.unpack(">II", header[16:24]) == (2, 2)

                drawing = xml.parse("rendered.svg").getroot()
                assert drawing.attrib["width"] == "2"
                assert drawing.attrib["height"] == "2"
                assert any(
                    node.attrib.get("fill") == "rgb(100%, 0%, 0%)"
                    for node in drawing.iter()
                )
                print("librsvg red rectangle rendering passed")
              ''
            ];
            exit_code = 0;
            stdout.exact = "librsvg red rectangle rendering passed\n";
            stderr.exact = "";
          }
        ];
      };
      badInput = {
        input = "An SVG document with an unclosed rect element.";
        operation = "Attempt to render it.";
        expected = "The converter rejects the malformed XML.";
        files."bad.svg" = "<svg><rect>\n";
        artifacts = [];
        steps = [
          {
            argv = ["@out@/bin/rsvg-convert" "-f" "png" "-o" "bad.png" "bad.svg"];
            exit_code = 1;
            observes_rejection = true;
            stdout.exact = "";
          }
        ];
      };
    };
    inherit (sources) src;
    # Micro versions >=90 are beta releases, outside the stable release streams.
    # https://gnome.pages.gitlab.gnome.org/librsvg/devel-docs/supported_versions.html
    version = "=${sources.version}";
    passthru.evidenceSources = [sources.src sources.cargoDeps];

    extraBuildDeps = [
      buildPackages.cargo-c
      rustTool
      buildPackages.gobject-introspection
      buildPackages.vala
      buildPackages.gi-docgen
      buildPackages.docutils
    ];
    # rsvg-convert links Fontconfig directly; relying on Pango's transitive
    # dependency lets the reference scrubber erase its runtime search path.
    runtimeDeps =
      [glib cairo dav1d freetype fontconfig gdk-pixbuf harfbuzz libxml2 pango]
      ++ (
        if stdenv.hostPlatform.isLinux
        then [util-linux]
        else []
      );
    # GLib's split development output owns the gobject/gio pkg-config files.
    propagatedDeps =
      [glib glib.dev cairo gdk-pixbuf dav1d freetype harfbuzz libxml2 pango]
      ++ (
        if stdenv.hostPlatform.isLinux
        then [util-linux]
        else []
      );

    postUnpack = ''
      mkdir -p .cargo
      sed 's|@vendor@|${sources.cargoDeps}|g' ${sources.cargoDeps}/.cargo/config.toml > .cargo/config.toml
      find meson -type f -name '*.py' -exec \
        sed -i '1s|^#!.*python.*$|#!${buildPackages.python3}/bin/python3|' {} +
    '';

    preConfigure =
      ''
        export CARGO_NET_OFFLINE=true
        export CARGO_BUILD_JOBS="$NIX_BUILD_CORES"
        export PKG_CONFIG_PATH="${glib.dev}/lib/pkgconfig:$PKG_CONFIG_PATH"
        export LDFLAGS="-L${glib.dev}/lib${lib.optionalString stdenv.hostPlatform.isLinux " \${NIX_LDFLAGS:-}"} ''${LDFLAGS:-}"
        export RUSTFLAGS="-C linker=$CC -L native=${glib.dev}/lib"
        export XDG_DATA_DIRS="${glycinDataDirPrefix}${shared-mime-info}/share:${glib}/share:${gdk-pixbuf}/share:${buildPackages.gobject-introspection}/share:${buildPackages.vala}/share"
      ''
      + lib.optionalString stdenv.isCross (
        mkCargoBuildLinker {inherit lib stdenv buildPackages;}
        + ''
          export PKG_CONFIG_ALLOW_CROSS=1
        ''
        + lib.optionalString stdenv.hostPlatform.isLinux (
          ''
            # VAPI generation executes vapigen on the builder; it does not
            # link a target library or require a target-hosted generator.
            sed -i "s/dependency('vapigen',/dependency('vapigen', native: true,/" meson.build
          ''
          + mkCrossIntrospection {inherit buildPackages stdenv gobject-introspection;}
        )
      );

    mesonFlags =
      [
        "-Dintrospection=${
          if stdenv.isCross && stdenv.hostPlatform.isDarwin
          then "disabled"
          else "enabled"
        }"
        "-Dpixbuf=enabled"
        "-Ddocs=${
          if stdenv.isCross && stdenv.hostPlatform.isDarwin
          then "disabled"
          else "enabled"
        }"
        "-Dvala=${
          if stdenv.isCross && stdenv.hostPlatform.isDarwin
          then "disabled"
          else "enabled"
        }"
        "-Davif=enabled"
        "-Drsvg-convert=enabled"
        "-Dtests=true"
      ]
      ++ lib.optional stdenv.isCross "-Dtriplet=${stdenv.hostPlatform.config}";
    doCheck = true;

    postInstall =
      ''
        mkdir -p "$out/share/licenses/librsvg"
        cp COPYING* "$out/share/licenses/librsvg/"
      ''
      + lib.optionalString (!(stdenv.isCross && stdenv.hostPlatform.isDarwin)) ''
        test -s "$out/share/man/man1/rsvg-convert.1"
        test -s "$out/share/gir-1.0/Rsvg-2.0.gir"
        test -s "$out/lib/girepository-1.0/Rsvg-2.0.typelib"
        test -s "$out/share/vala/vapi/librsvg-2.0.vapi"
        test -s "$out/share/doc/Rsvg-2.0/index.html"
      '';

    meta = {
      description = "SVG rendering library and command-line conversion utility";
      homepage = "https://gitlab.gnome.org/GNOME/librsvg";
      license = "LGPL-2.1-or-later";
      mainProgram = "rsvg-convert";
    };
  }
