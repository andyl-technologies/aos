##! libtirpc — Transport Independent RPC library
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  pkg-config,
  stdenv,
}: let
  version = "1.3.7";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "libtirpc";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = [
        "-I@out@/include"
        "-L@out@/lib"
        "-Wl,-rpath,@out@/lib"
        "-I@out@/include/tirpc"
        "-ltirpc"
      ];
      primary = {
        input = "The unsigned integer 42 encoded into an in-memory XDR stream.";
        operation = "Encode and decode the value through xdrmem_create and xdr_u_int32_t.";
        expected = "The decoded integer equals the original value.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"libtirpc primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"libtirpc rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <stdint.h>\n#include <rpc/xdr.h>\nint main(void) {\n    char buffer[16] = {0}; uint32_t input = 42, output = 0; XDR stream;\n    xdrmem_create(&stream, buffer, sizeof(buffer), XDR_ENCODE);\n    if (!xdr_u_int32_t(&stream, &input)) return 2;\n    unsigned int used = xdr_getpos(&stream); xdr_destroy(&stream);\n    xdrmem_create(&stream, buffer, used, XDR_DECODE);\n    int ok = xdr_u_int32_t(&stream, &output) && output == input; xdr_destroy(&stream);\n    return ok ? pass() : 3;\n}\n\n";
        stdout = "libtirpc primary passed\n";
      };
      badInput = {
        input = "An XDR buffer shorter than one encoded 32-bit integer.";
        operation = "Decode the truncated stream through xdr_u_int32_t.";
        expected = "libtirpc reports decoding failure.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"libtirpc primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"libtirpc rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <stdint.h>\n#include <rpc/xdr.h>\nint main(void) {\n    char buffer[3] = {0}; uint32_t output = 0; XDR stream;\n    xdrmem_create(&stream, buffer, sizeof(buffer), XDR_DECODE);\n    int accepted = xdr_u_int32_t(&stream, &output); xdr_destroy(&stream);\n    if (accepted) return 2;\n    return reject();\n}\n\n";
        stderr = "libtirpc rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://sourceforge.net/projects/libtirpc/files/libtirpc/${version}/libtirpc-${version}.tar.bz2"
      ];
      hash = "sha256-tH06wZ01SeVKBdABmmxABnTacWEjhYz9ttO91wpmxwI=";
    };

    buildDeps = [
      gnumake
      pkg-config
    ];
    runtimeDeps = [];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd libtirpc-${version}
        '';
      }
      {
        name = "configure";
        script =
          if stdenv.hostPlatform.isDarwin
          then ''
            CPPFLAGS="-D__APPLE_USE_RFC_3542" ./configure \
              $configureFlags \
              --prefix=$out \
              --disable-gssapi
            sed -i 's/-Wl,--no-undefined//g' src/Makefile
          ''
          else ''
            ./configure \
              $configureFlags \
              --prefix=$out \
              --disable-gssapi
          '';
      }
      {
        name = "build";
        script = ''
          make -j$NIX_BUILD_CORES
        '';
      }
      {
        name = "install";
        script = ''
          make install
        '';
      }
    ];

    meta = {
      description = "libtirpc — Transport Independent RPC library";
      homepage = "https://sourceforge.net/projects/libtirpc/";
      license = "BSD-3-Clause";
    };
  }
