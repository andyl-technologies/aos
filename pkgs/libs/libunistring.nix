##! libunistring — Unicode string processing library
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  pkg-config,
}: let
  version = "1.4.2";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "libunistring";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-lunistring"];
      primary = {
        input = "A valid UTF-8 sequence containing a two-byte umlaut.";
        operation = "Validate the complete byte sequence through u8_check.";
        expected = "libunistring returns a null error pointer for valid UTF-8.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"libunistring primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"libunistring rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <unistr.h>\nint main(void) {\n    const uint8_t input[] = {'b', 0xc3, 0xbc, 'c', 'h', 'e', 'r'};\n    return u8_check(input, sizeof(input)) == NULL ? pass() : 2;\n}\n\n";
        stdout = "libunistring primary passed\n";
      };
      badInput = {
        input = "A truncated two-byte UTF-8 sequence.";
        operation = "Validate the malformed sequence through u8_check.";
        expected = "libunistring returns a pointer to the invalid byte.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"libunistring primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"libunistring rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <unistr.h>\nint main(void) {\n    const uint8_t input[] = {'a', 0xc3};\n    if (u8_check(input, sizeof(input)) == NULL) return 2;\n    return reject();\n}\n\n";
        stderr = "libunistring rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://ftp.gnu.org/gnu/libunistring/libunistring-${version}.tar.gz"
      ];
      hash = "sha256-6CZksXAGTmIzGWISayWdRS1Tsie7SpOrIAQNhG/sAdg=";
    };

    buildDeps = [gnumake pkg-config];
    runtimeDeps = [];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf "$src"
          cd libunistring-${version}
        '';
      }
      {
        name = "configure";
        script = ''
          ./configure \
            $configureFlags \
            --prefix="$out" \
            --enable-shared \
            --enable-static
        '';
      }
      {
        name = "build";
        script = ''make -j"$NIX_BUILD_CORES"'';
      }
      {
        name = "install";
        script = ''make install'';
      }
    ];

    checks = {
      testing,
      self,
      ...
    }: {
      link = testing.mkLinkCheck {
        pname = "lib-libunistring";
        library = self;
        libs = ["-lunistring"];
        testSource = ''
          #include <unistr.h>
          #include <stdio.h>

          int main(void) {
              const uint8_t input[] = "AOS";
              printf("%zu\n", u8_strlen(input));
              return u8_strlen(input) == 3 ? 0 : 1;
          }
        '';
      };
    };

    meta = {
      description = "Unicode string processing library";
      homepage = "https://www.gnu.org/software/libunistring/";
      license = "LGPL-3.0-or-later";
    };
  }
