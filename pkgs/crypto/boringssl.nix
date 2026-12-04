##! BoringSSL — Google TLS implementation for private static linking
{
  lib,
  mkDerivation,
  fetchurl,
  cmake,
  ninja,
  perl,
  buildPackages,
  stdenv,
}: let
  version = "0.20260803.0";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "boringssl";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-lcrypto" "-lpthread"];
      compileStderr = "";
      primary = {
        input = "The Base64 text NDI=, which encodes the ASCII bytes 42.";
        operation = "Decode the text with EVP_DecodeBlock and verify the decoded prefix.";
        expected = "The API returns the expected value and the consumer prints the fixed success line.";
        source = "#include <stdio.h>\n#include <string.h>\n#include <openssl/evp.h>\n\nint main(void) {\n    unsigned char output[8] = {0};\n    int length = EVP_DecodeBlock(output, (const unsigned char *)\"NDI=\", 4);\n    if (length != 3 || memcmp(output, \"42\", 2) != 0) {\n        return 2;\n    }\n    return puts(\"boringssl api passed\") == EOF;\n}\n";
        output = "primary-consumer";
        stdout = "boringssl api passed\n";
      };
      badInput = {
        input = "A Base64 string containing characters outside the alphabet.";
        operation = "Decode the malformed text with EVP_DecodeBlock.";
        expected = "The API reports rejection and the consumer emits the fixed diagnostic and rejection status.";
        source = "#include <stdio.h>\n#include <openssl/evp.h>\n\nint main(void) {\n    unsigned char output[8] = {0};\n    if (EVP_DecodeBlock(output, (const unsigned char *)\"%%%?\", 4) != -1) {\n        return 2;\n    }\n    fputs(\"boringssl rejected invalid input\\n\", stderr);\n    return 7;\n}\n";
        output = "bad-input-consumer";
        stderr = "boringssl rejected invalid input\n";
      };
    };

    # BoringSSL does not promise a stable API or ABI.
    # https://boringssl.googlesource.com/boringssl/+/HEAD/PORTING.md
    version = "=${version}";
    cacheCCompilers = true;

    src = fetchurl {
      urls = ["https://github.com/google/boringssl/archive/refs/tags/${version}.tar.gz"];
      hash = "sha256-WFyReC/AZRum8jdrZyrNwwQ3cF2KULSWfCDmKT4xiWk=";
    };

    buildDeps =
      [cmake ninja perl]
      ++ (
        if stdenv.hostPlatform.isDarwin
        then [buildPackages.llvm]
        else []
      );
    runtimeDeps = [];
    propagatedDeps = [];
    # CMake cannot discover this Darwin tool from the Linux-hosted wrapper.
    cmakeFlags =
      if stdenv.hostPlatform.isDarwin
      then "-DCMAKE_INSTALL_NAME_TOOL=${buildPackages.llvm}/bin/llvm-install-name-tool"
      else "";

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf "$src"
          cd boringssl-${version}
        '';
      }
      {
        name = "configure";
        script = ''
          cmake -S . -B build -G Ninja \
            $cmakeFlags \
            -DCMAKE_BUILD_TYPE=Release \
            -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
            -DCMAKE_CXX_FLAGS=${
            if stdenv.hostPlatform.isDarwin
            then "-Wno-error=uninitialized"
            else "-Wno-error=maybe-uninitialized"
          } \
            -DBUILD_SHARED_LIBS=OFF
        '';
      }
      {
        name = "build";
        script = ''ninja -C build -j"$NIX_BUILD_CORES" crypto ssl bssl'';
      }
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin" "$out/include" "$out/lib"
          cp build/bssl "$out/bin/"
          cp build/libcrypto.a build/libssl.a "$out/lib/"
          cp -R include/openssl "$out/include/"
        '';
      }
    ];

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-boringssl";
        tool = self;
        command = "bssl ciphers DEFAULT >/dev/null";
      };
    };

    meta = {
      description = "TLS implementation for private static linking";
      homepage = "https://boringssl.googlesource.com/boringssl/";
      license = "Apache-2.0 AND ISC AND MIT AND BSD-3-Clause";
      mainProgram = "bssl";
    };
  }
