##! popt — command-line option parsing library
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
}: let
  version = "1.19";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "popt";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-lpopt"];
      primary = {
        input = "A --count=42 command-line option.";
        operation = "Parse the option through poptGetNextOpt.";
        expected = "The parser stores integer value 42 and reaches end of options.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"popt primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"popt rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <popt.h>\nint main(void) {\n    int count = 0; const char *arguments[] = {\"probe\", \"--count=42\", NULL};\n    struct poptOption options[] = {{\"count\", 'c', POPT_ARG_INT, &count, 0, \"count\", \"N\"}, POPT_TABLEEND};\n    poptContext context = poptGetContext(NULL, 2, arguments, options, 0);\n    int status = poptGetNextOpt(context); poptFreeContext(context);\n    return status == -1 && count == 42 ? pass() : 2;\n}\n\n";
        stdout = "popt primary passed\n";
      };
      badInput = {
        input = "A --count value that is not an integer.";
        operation = "Parse the malformed integer option through popt.";
        expected = "The parser returns POPT_ERROR_BADNUMBER.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"popt primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"popt rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <popt.h>\nint main(void) {\n    int count = 0; const char *arguments[] = {\"probe\", \"--count=not-a-number\", NULL};\n    struct poptOption options[] = {{\"count\", 'c', POPT_ARG_INT, &count, 0, \"count\", \"N\"}, POPT_TABLEEND};\n    poptContext context = poptGetContext(NULL, 2, arguments, options, 0);\n    int status = poptGetNextOpt(context); poptFreeContext(context);\n    if (status != POPT_ERROR_BADNUMBER) return 2;\n    return reject();\n}\n\n";
        stderr = "popt rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://ftp.osuosl.org/pub/rpm/popt/releases/popt-1.x/popt-${version}.tar.gz"
      ];
      hash = "sha256-wlpIOPyOTByKrLi9Yg7bMISj1jv4mH/a08onWMYyQPk=";
    };

    runtimeDeps = [];
    propagatedDeps = [];

    configureFlags = ["--enable-shared"];

    meta = {
      description = "popt — command-line option parsing library";
      homepage = "https://github.com/rpm-software-management/popt";
      license = "MIT";
    };
  }
