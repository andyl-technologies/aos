{
  lib,
  mkMesonPackage,
  fetchurl,
  callPackage,
  util-linux,
  zlib,
  stdenv,
  buildPackages,
  gobject-introspection,
}: let
  version = "1.10.8";
  majorMinor = "1.10";
  glib = callPackage ./_image-glib.nix {};
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "json-glib";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A JSON object mapping answer to the number 42.";
        operation = "Parse and validate the document through json-glib-validate.";
        expected = "JSON-GLib accepts the complete document.";
        argv = ["@out@/bin/json-glib-validate" "answer.json"];
        files = {
          "answer.json" = "{\"answer\":42}\n";
        };
        stdout = "";
      };
      badInput = {
        input = "A JSON object with an unquoted member name and no closing brace.";
        operation = "Parse and validate the malformed document through json-glib-validate.";
        expected = "JSON-GLib rejects the syntax with status 1.";
        argv = ["@out@/bin/json-glib-validate" "invalid.json"];
        files = {
          "invalid.json" = "{answer:42\n";
        };
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://download.gnome.org/sources/json-glib/${majorMinor}/json-glib-${version}.tar.xz"
      ];
      hash = "sha256-VcXBQaVkJFuPj752mGY8h6RaczPCosVvBvgRq3OyEt0=";
    };

    extraBuildDeps = [
      buildPackages.glib.tools
      buildPackages.gobject-introspection
      buildPackages.gi-docgen
      buildPackages.docutils
      buildPackages.gettext
    ];
    # glib's gio-2.0.pc has `Requires.private: zlib, mount` (libmount, from
    # util-linux); pkg-config 0.29 resolves private deps too, so those must
    # be reachable or `dependency('gio-2.0')` fails. glib lists util-linux
    # only in runtimeDeps (not propagated), so name them here directly.
    runtimeDeps = [glib zlib] ++ lib.optional (!stdenv.hostPlatform.isDarwin) util-linux;
    propagatedDeps = [glib zlib] ++ lib.optional (!stdenv.hostPlatform.isDarwin) util-linux;

    preConfigure = ''
      export PKG_CONFIG_PATH="${glib.dev}/lib/pkgconfig:$PKG_CONFIG_PATH"
      export XDG_DATA_DIRS="${glib}/share:${buildPackages.gobject-introspection}/share"
      export LDFLAGS="-L${glib.dev}/lib $NIX_LDFLAGS ''${LDFLAGS:-}"
      ${lib.optionalString stdenv.isCross ''
        # Use native scanner programs while describing target GI libraries.
        mkdir -p .aos-introspection
        cat > .aos-introspection/ldd-target <<'EOF'
        #!${buildPackages.bash}/bin/bash
        exec ${stdenv.glibc}/lib/${stdenv.hostPlatform.dynamicLinker} --list "$@"
        EOF
        cat > .aos-introspection/g-ir-scanner <<EOF
        #!${buildPackages.bash}/bin/bash
        exec ${buildPackages.gobject-introspection}/bin/g-ir-scanner --use-ldd-wrapper="$PWD/.aos-introspection/ldd-target" "\$@"
        EOF
        chmod +x .aos-introspection/ldd-target .aos-introspection/g-ir-scanner
        cp ${gobject-introspection}/lib/pkgconfig/gobject-introspection-1.0.pc .aos-introspection/
        sed -i \
          -e "s|^g_ir_scanner=.*|g_ir_scanner=$PWD/.aos-introspection/g-ir-scanner|" \
          -e 's|^g_ir_compiler=.*|g_ir_compiler=${buildPackages.gobject-introspection}/bin/g-ir-compiler|' \
          .aos-introspection/gobject-introspection-1.0.pc
        export PKG_CONFIG_PATH="$PWD/.aos-introspection:$PKG_CONFIG_PATH"
      ''}
    '';
    mesonFlags = [
      "--wrap-mode=nofallback"
      "-Dintrospection=enabled"
      "-Ddocumentation=enabled"
      "-Dman=true"
      "-Dtests=true"
      "-Dconformance=true"
      "-Dnls=enabled"
    ];
    doCheck = true;

    meta = {
      description = "GLib-based JSON parsing and generation library";
      homepage = "https://gitlab.gnome.org/GNOME/json-glib";
      license = "LGPL-2.1-or-later";
    };
  }
