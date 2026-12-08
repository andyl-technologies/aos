##! gdbm — GNU database manager
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  gettext,
  patch,
  readline,
  ncurses,
  stdenv,
}: let
  version = "1.26";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "gdbm";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-lgdbm"];
      compileStderr = "";
      primary = {
        input = "A key and value to persist in a new GDBM database.";
        operation = "Store the record, fetch it, and compare the returned bytes.";
        expected = "The API returns the expected value and the consumer prints the fixed success line.";
        source = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <gdbm.h>\n\nint main(void) {\n    GDBM_FILE database = gdbm_open(\"probe.gdbm\", 0, GDBM_NEWDB, 0600, NULL);\n    datum key = {.dptr = \"answer\", .dsize = 6};\n    datum value = {.dptr = \"42\", .dsize = 2};\n    if (database == NULL || gdbm_store(database, key, value, GDBM_INSERT) != 0) {\n        return 2;\n    }\n    datum fetched = gdbm_fetch(database, key);\n    int failed = fetched.dptr == NULL || fetched.dsize != 2 || memcmp(fetched.dptr, \"42\", 2) != 0;\n    free(fetched.dptr);\n    gdbm_close(database);\n    if (failed) {\n        return 3;\n    }\n    return puts(\"gdbm api passed\") == EOF;\n}\n";
        output = "primary-consumer";
        stdout = "gdbm api passed\n";
      };
      badInput = {
        input = "A request to open a nonexistent database read-only.";
        operation = "Open the missing path with GDBM_READER.";
        expected = "The API reports rejection and the consumer emits the fixed diagnostic and rejection status.";
        source = "#include <stdio.h>\n#include <gdbm.h>\n\nint main(void) {\n    GDBM_FILE database = gdbm_open(\"missing.gdbm\", 0, GDBM_READER, 0, NULL);\n    if (database != NULL) {\n        gdbm_close(database);\n        return 2;\n    }\n    fputs(\"gdbm rejected invalid input\\n\", stderr);\n    return 7;\n}\n";
        output = "bad-input-consumer";
        stderr = "gdbm rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = ["https://ftp.gnu.org/gnu/gdbm/gdbm-${version}.tar.gz"];
      hash = "sha256-aiRQShTeSnRBA9y5Nr6Xbfb76IzP8mBl5UwcR5RvSl4=";
    };

    buildDeps = [gnumake gettext] ++ lib.optionals stdenv.hostPlatform.isLinux [patch];

    # Strict flexible-array checks reject the lexer's one-element tail buffers.
    # Patch both the lexer input and its generated C without weakening hardening.
    patches = lib.optionals stdenv.hostPlatform.isLinux [./gdbm-patches/flexible-lexer-buffers.patch];

    # Linux gdbmtool links ncurses directly in addition to readline.
    runtimeDeps = [readline] ++ lib.optionals stdenv.hostPlatform.isLinux [ncurses];
    propagatedDeps = [readline];
    configureFlags = builtins.concatStringsSep " " [
      "--enable-libgdbm-compat"
      "--enable-nls"
      "--enable-memory-mapped-io"
    ];

    checks = {
      testing,
      self,
      ...
    }: {
      link = testing.mkLinkCheck {
        pname = "link-gdbm";
        library = self;
        libs = ["-lgdbm"];
        testSource = ''
          #include <gdbm.h>

          int main(void) {
              return gdbm_version == 0;
          }
        '';
      };
      tool = testing.mkToolCheck {
        pname = "tool-gdbm";
        tool = self;
        command = "gdbmtool --version";
      };

      tool-store = testing.mkToolCheck {
        pname = "tool-gdbm-store";
        tool = self;
        command = ''
          gdbmtool -N -n /tmp/tool.gdbm store 'key with spaces' 'value with spaces' &&
          gdbmtool -N -r /tmp/tool.gdbm fetch 'key with spaces'
        '';
        expectedOutput = "value with spaces";
      };
    };

    meta = {
      description = "GNU library for extensible hash databases";
      homepage = "https://www.gnu.org/software/gdbm/";
      license = "GPL-3.0-or-later";
      mainProgram = "gdbmtool";
    };
  }
