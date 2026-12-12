##! duktape — Embeddable JavaScript engine
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  stdenv,
}: let
  version = "2.7.0";
  mkMakePackage = import ../build-support/_make-package.nix {
    inherit lib mkDerivation gnumake stdenv;
  };
in
  mkMakePackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "duktape";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-lduktape" "-lm"];
      compileStderr = "";
      primary = {
        input = "A JavaScript expression reducing an integer array.";
        operation = "Evaluate the expression with Duktape and verify its numeric result.";
        expected = "The public API returns the expected value and the consumer prints the fixed success line.";
        source = "#include <stdio.h>\n#include <duktape.h>\n\nint main(void) {\n    duk_context *context = duk_create_heap_default();\n    if (context == NULL) {\n        return 2;\n    }\n    if (duk_peval_string(context, \"[19, 23].reduce(function(a, b) { return a + b; }, 0)\") != 0\n        || duk_get_int(context, -1) != 42) {\n        duk_destroy_heap(context);\n        return 3;\n    }\n    duk_destroy_heap(context);\n    return puts(\"duktape api passed\") == EOF;\n}\n";
        output = "primary-consumer";
        stdout = "duktape api passed\n";
      };
      badInput = {
        input = "A JavaScript function declaration with an incomplete parameter list.";
        operation = "Evaluate the malformed source with protected Duktape evaluation.";
        expected = "The public API reports rejection and the consumer exits with the fixed rejection status and diagnostic.";
        source = "#include <stdio.h>\n#include <duktape.h>\n\nint main(void) {\n    duk_context *context = duk_create_heap_default();\n    if (context == NULL) {\n        return 2;\n    }\n    int status = duk_peval_string(context, \"function broken( {\");\n    duk_destroy_heap(context);\n    if (status == 0) {\n        return 3;\n    }\n    fputs(\"duktape rejected invalid input\\n\", stderr);\n    return 7;\n}\n";
        output = "bad-input-consumer";
        stderr = "duktape rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = ["https://duktape.org/duktape-${version}.tar.xz"];
      hash = "sha256-kPjS+otVZ8aJmDDd7ywD88J5YLEayiIvoXqnrGE8KJA=";
    };

    runtimeDeps = [];
    propagatedDeps = [];

    sourceRoot = "duktape-${version}";
    postPatch =
      ''
        # Shared objects must declare their math dependency themselves;
        # downstream consumers should only need to link libduktape.
        sed -i 's|$(DUKTAPE_SRCDIR)/duktape.c$|$(DUKTAPE_SRCDIR)/duktape.c -lm|' \
          Makefile.sharedlibrary
      ''
      + lib.optionalString stdenv.hostPlatform.isDarwin ''
        # Upstream detects the build host with uname, which is Linux here.
        sed -i \
          -e 's|-Wl,$(LD_SONAME_ARG),libduktape\.|-Wl,$(LD_SONAME_ARG),$(INSTALL_PREFIX)$(LIBDIR)/libduktape.|g' \
          -e 's|-Wl,$(LD_SONAME_ARG),libduktaped\.|-Wl,$(LD_SONAME_ARG),$(INSTALL_PREFIX)$(LIBDIR)/libduktaped.|g' \
          Makefile.sharedlibrary
      '';
    preBuild = ''
      make -j"$NIX_BUILD_CORES" -f Makefile.cmdline
    '';
    makeFlags =
      ["-f Makefile.sharedlibrary"]
      ++ lib.optional stdenv.hostPlatform.isDarwin "DETECTED_OS=Darwin";
    buildFlags = lib.optional stdenv.hostPlatform.isDarwin ''INSTALL_PREFIX="$out"'';
    preInstall = ''
      install -Dm755 duk "$out/bin/duk"
    '';
    installFlags = [''INSTALL_PREFIX="$out"''];
    postInstall = ''
      sed -i "s|^prefix=/usr/local$|prefix=$out|" \
        "$out/lib/pkgconfig/duktape.pc"
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      link = testing.mkLinkCheck {
        pname = "lib-duktape";
        library = self;
        libs = ["-lduktape"];
        testSource = ''
          #include <duktape.h>

          int main(void) {
              duk_context *context = duk_create_heap_default();
              if (context == NULL) {
                  return 1;
              }
              duk_destroy_heap(context);
              return 0;
          }
        '';
      };
      tool = testing.mkToolCheck {
        pname = "tool-duktape";
        tool = self;
        command = "duk -e 'print(6 * 7);'";
        expectedOutput = "42";
      };
    };

    meta = {
      description = "Embeddable JavaScript engine focused on portability";
      homepage = "https://duktape.org/";
      license = "MIT";
      mainProgram = "duk";
    };
  }
