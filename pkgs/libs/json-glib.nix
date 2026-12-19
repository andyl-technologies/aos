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
  mkCrossIntrospection = import ../build-support/_builders/_cross-introspection.nix;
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

    preConfigure =
      ''
        export PKG_CONFIG_PATH="${glib.dev}/lib/pkgconfig:$PKG_CONFIG_PATH"
        export XDG_DATA_DIRS="${glib}/share:${buildPackages.gobject-introspection}/share"
        export LDFLAGS="-L${glib.dev}/lib${lib.optionalString stdenv.hostPlatform.isLinux " \${NIX_LDFLAGS:-}"} ''${LDFLAGS:-}"
      ''
      + lib.optionalString (stdenv.isCross && stdenv.hostPlatform.isLinux) (mkCrossIntrospection {inherit buildPackages stdenv gobject-introspection;});
    mesonFlags = [
      "--wrap-mode=nofallback"
      "-Dintrospection=${
        if stdenv.isCross && stdenv.hostPlatform.isDarwin
        then "disabled"
        else "enabled"
      }"
      "-Ddocumentation=${
        if stdenv.isCross && stdenv.hostPlatform.isDarwin
        then "disabled"
        else "enabled"
      }"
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
