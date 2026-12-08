##! editline — Small line editing library (troglobit editline)
{
  lib,
  mkAutotoolsPackage,
  mkGithubUpstream,
  ncurses,
}: let
  upstream = mkGithubUpstream {
    unitId = "editline-2";
    family = "editline";
    stream = "2";
    owner = "pkgs/libs/editline.nix";
    version = "2.1.0";
    upstreamId = "2.1.0";
    repository = "troglobit/editline";
    provider = "github-releases";
    tagPrefix = "";
    major = 2;
    source = {
      authority = "github.com";
      path = [
        "troglobit"
        "editline"
        "releases"
        "download"
        {
          parts = [
            {
              componentField = {
                component = "main";
                field = "comparisonVersion";
              };
            }
          ];
        }
        {
          parts = [
            {literal = "editline-";}
            {
              componentField = {
                component = "main";
                field = "comparisonVersion";
              };
            }
            {literal = ".tar.gz";}
          ];
        }
      ];
      hash = "sha256-GJ4XklPAky0VzpT1Pozeegw4OD858R87ktQM0Yg5Z48=";
    };
  };
  inherit (upstream) version;
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "editline";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-leditline"];
      compileStderr = "";
      primary = {
        input = "Two fixed history entries and a writable history path.";
        operation = "Add the entries and serialize them through editline's history API.";
        expected = "The public API returns the expected value and the consumer prints the fixed success line.";
        source = "#include <stdio.h>\n#include <string.h>\n#include <editline.h>\n\nint main(void) {\n    char buffer[128] = {0};\n    rl_initialize();\n    add_history(\"alpha\");\n    add_history(\"beta\");\n    if (write_history(\"history.txt\") != 0) {\n        rl_uninitialize();\n        return 2;\n    }\n    FILE *history = fopen(\"history.txt\", \"r\");\n    if (history == NULL) {\n        rl_uninitialize();\n        return 3;\n    }\n    size_t length = fread(buffer, 1, sizeof(buffer) - 1, history);\n    fclose(history);\n    rl_uninitialize();\n    buffer[length] = '\\0';\n    if (strstr(buffer, \"alpha\") == NULL || strstr(buffer, \"beta\") == NULL) {\n        return 4;\n    }\n    return puts(\"editline api passed\") == EOF;\n}\n";
        output = "primary";
        stdout = "editline api passed\n";
      };
      badInput = {
        input = "A history-file path that does not exist.";
        operation = "Read the missing history file through editline's history API.";
        expected = "The public API rejects the malformed boundary and the consumer returns the fixed rejection status.";
        source = "#include <stdio.h>\n#include <editline.h>\n\nint main(void) {\n    rl_initialize();\n    int status = read_history(\"absent-history.txt\");\n    rl_uninitialize();\n    if (status == 0) {\n        return 2;\n    }\n    fputs(\"editline rejected invalid input\\n\", stderr);\n    return 7;\n}\n";
        output = "bad-input";
        stderr = "editline rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = upstream.components.main.sources.source;
    update = upstream.update;

    runtimeDeps = [ncurses];
    propagatedDeps = [];

    configureFlags = ["--enable-shared"];

    meta = {
      description = "editline — small line editing library";
      homepage = "https://github.com/troglobit/editline";
      license = "ISC";
    };
  }
