##! zlib-ng — zlib data compression library for the next generation systems
{
  lib,
  mkCmakePackage,
  mkGithubUpstream,
  buildPackages,
  stdenv,
}: let
  upstream = mkGithubUpstream {
    unitId = "zlib-ng-2";
    family = "zlib-ng";
    stream = "2";
    owner = "pkgs/compression/zlib-ng.nix";
    version = "2.3.3";
    upstreamId = "2.3.3";
    repository = "zlib-ng/zlib-ng";
    provider = "github-releases";
    major = 2;
    source = {
      authority = "github.com";
      path = [
        "zlib-ng"
        "zlib-ng"
        "archive"
        "refs"
        "tags"
        {
          parts = [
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
      hash = "sha256-+cZaqchS64JVtjb9nwfOHEBvBh7Bmi59UIsxjKDJB9E=";
    };
  };
  inherit (upstream) version;
in
  mkCmakePackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "zlib-ng";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-lz-ng"];
      compileStderr = "";
      primary = {
        input = "A fixed byte string to compress and recover through the native zlib-ng API.";
        operation = "Compile and run a consumer that compresses and decompresses the input with zng_compress and zng_uncompress.";
        expected = "The recovered bytes equal the original bytes and the consumer prints the fixed success line.";
        source = ''
          #include <stdint.h>
          #include <stdio.h>
          #include <string.h>
          #include <zlib-ng.h>

          int main(void) {
              const char input[] = "AOS package qualification";
              uint8_t compressed[128];
              uint8_t recovered[sizeof(input)];
              size_t compressed_size = sizeof(compressed);
              size_t recovered_size = sizeof(recovered);

              if (zng_compress(compressed, &compressed_size,
                               (const uint8_t *)input, sizeof(input)) != Z_OK) {
                  return 2;
              }
              if (zng_uncompress(recovered, &recovered_size,
                                 compressed, compressed_size) != Z_OK) {
                  return 3;
              }
              if (recovered_size != sizeof(input)
                  || memcmp(recovered, input, sizeof(input)) != 0) {
                  return 4;
              }

              return puts("zlib-ng round trip passed") == EOF;
          }
        '';
        sourceFile = "round-trip.c";
        output = "zlib-ng-round-trip";
        stdout = "zlib-ng round trip passed\n";
      };
      badInput = {
        input = "A byte sequence that is not a valid zlib-ng stream.";
        operation = "Compile and run a consumer that passes the invalid stream to zng_uncompress.";
        expected = "The native API returns Z_DATA_ERROR and the consumer exits with the fixed rejection status and diagnostic.";
        source = ''
          #include <stdint.h>
          #include <stdio.h>
          #include <zlib-ng.h>

          int main(void) {
              const uint8_t invalid[] = "not a zlib-ng stream";
              uint8_t output[128];
              size_t output_size = sizeof(output);
              int32_t result = zng_uncompress(output, &output_size, invalid, sizeof(invalid));

              if (result != Z_DATA_ERROR) {
                  return 2;
              }

              fputs("zlib-ng rejected invalid stream\n", stderr);
              return 7;
          }
        '';
        sourceFile = "reject-invalid.c";
        output = "zlib-ng-reject-invalid";
        stderr = "zlib-ng rejected invalid stream\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = upstream.components.main.sources.source;
    update = upstream.update;

    runtimeDeps = [];
    propagatedDeps = [];

    # Leave BUILD_SHARED_LIBS undefined so upstream CMake builds and installs
    # both libz-ng.so and libz-ng.a alongside zlib-ng.pc.
    cmakeGenerator = "Ninja";
    cmakeFlags =
      lib.optional (stdenv.isCross && stdenv.hostPlatform.isDarwin)
      "-DCMAKE_INSTALL_NAME_TOOL=${buildPackages.llvm}/bin/llvm-install-name-tool"
      ++ [
        "-DZLIB_COMPAT=OFF"
        "-DWITH_NATIVE_INSTRUCTIONS=OFF"
        "-DWITH_RUNTIME_CPU_DETECTION=ON"
        "-DBUILD_TESTING=ON"
        "-DWITH_GTEST=OFF"
        "-DWITH_FUZZERS=OFF"
        "-DWITH_BENCHMARKS=OFF"
      ];
    doCheck = true;

    checks = {
      testing,
      self,
      ...
    }: {
      link = testing.mkLinkCheck {
        pname = "lib-zlib-ng";
        library = self;
        libs = ["-lz-ng"];
        testSource = ''
          #include <stdio.h>
          #include <zlib-ng.h>

          int main(void) {
              printf("zlib-ng version: %s\n", zlibng_version());
              return 0;
          }
        '';
      };

      compress = testing.mkLinkCheck {
        pname = "lib-zlib-ng-compress";
        library = self;
        libs = ["-lz-ng"];
        testSource = ''
          #include <stdint.h>
          #include <stdio.h>
          #include <string.h>
          #include <zlib-ng.h>

          int main(void) {
              const char *src = "hello zlib-ng compression test data";
              size_t src_len = strlen(src);
              size_t dst_len = zng_compressBound(src_len);
              uint8_t dst[4096];

              if (dst_len > sizeof(dst)) return 1;
              if (zng_compress(dst, &dst_len, (const uint8_t *)src, src_len) != Z_OK) return 1;

              char result[256];
              size_t res_len = sizeof(result);
              if (zng_uncompress((uint8_t *)result, &res_len, dst, dst_len) != Z_OK) return 1;
              if (res_len != src_len || memcmp(result, src, src_len) != 0) return 1;

              printf("zlib-ng compress/uncompress round-trip: PASS\n");
              return 0;
          }
        '';
      };

      soname = testing.mkSONAMECheck {
        pkg = self;
        libs = ["libz-ng.so"];
      };

      symbols = testing.mkSymbolCheck {
        pkg = self;
        libName = "libz-ng.so";
        symbols = [
          "zng_compress"
          "zng_uncompress"
          "zng_deflate"
          "zng_inflate"
          "zlibng_version"
        ];
      };

      version-consistency = testing.mkVersionCheck {
        pkg = self;
        name = "zlib-ng";
        headerCode = ''
          #include <zlib-ng.h>
        '';
        runtimeCode = ''
          const char *header_ver = ZLIBNG_VERSION;
          const char *runtime_ver = zlibng_version();
        '';
        libs = ["-lz-ng"];
      };
    };

    meta = {
      description = "zlib-ng — zlib data compression library for the next generation systems";
      homepage = "https://github.com/zlib-ng/zlib-ng";
      license = "Zlib";
    };
  }
