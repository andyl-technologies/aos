##! libaio — Linux-native asynchronous I/O facility
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "0.3.113";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "libaio";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-laio"];
      primary = {
        input = "A request for one empty Linux asynchronous-I/O context.";
        operation = "Create and destroy the context through io_setup and io_destroy.";
        expected = "The kernel-backed context is created and released successfully.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"libaio primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"libaio rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <libaio.h>\nint main(void) {\n    io_context_t context = 0;\n    if (io_setup(1, &context) != 0 || context == 0) return 2;\n    return io_destroy(context) == 0 ? pass() : 3;\n}\n\n";
        stdout = "libaio primary passed\n";
      };
      badInput = {
        input = "A request for an asynchronous-I/O context with zero events.";
        operation = "Submit the invalid capacity through io_setup.";
        expected = "libaio returns EINVAL without creating a context.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"libaio primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"libaio rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <errno.h>\n#include <libaio.h>\nint main(void) {\n    io_context_t context = 0;\n    int status = io_setup(0, &context);\n    if (status != -EINVAL || context != 0) return 2;\n    return reject();\n}\n\n";
        stderr = "libaio rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://pagure.io/libaio/archive/libaio-${version}/libaio-libaio-${version}.tar.gz"
      ];
      hash = "sha256-cWxwWXAyRzROsGa1TsvDyiE08BAzBxkubCt9q1+VKKs=";
    };

    buildDeps = [gnumake];
    runtimeDeps = [];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd libaio-libaio-${version}
        '';
      }
      {
        name = "build";
        script = ''
          make -j$NIX_BUILD_CORES prefix=$out libdir=$out/lib
        '';
      }
      {
        name = "install";
        script = ''
          make install prefix=$out libdir=$out/lib
        '';
      }
    ];

    meta = {
      description = "Linux-native asynchronous I/O facility";
      homepage = "https://pagure.io/libaio";
      license = "LGPL-2.1-or-later";
    };
  }
