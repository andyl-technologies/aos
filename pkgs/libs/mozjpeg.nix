##! mozjpeg — JPEG encoder and decoder used by source-built Sharp/libvips.
{
  lib,
  mkCmakePackage,
  fetchurl,
  buildPackages,
  stdenv,
  libpng,
  zlib,
}: let
  revision = "08265790774cd0714832c9e675522acbe5581437";
  version = "5.0.0-unstable-0826579";
  src = fetchurl {
    urls = ["https://github.com/mozilla/mozjpeg/archive/${revision}.tar.gz"];
    hash = "sha256-toAWe9XZr+vdV2oS+MSdLJBmo7ku+WorLF94KbhgD+U=";
  };
  fdctFix = fetchurl {
    urls = ["https://github.com/mozilla/mozjpeg/commit/f90668e0e4fb79c81e1f24a0ccc0e2090af761bf.patch"];
    hash = "sha256-pl+Hyt86YFLkTWMUyQb24okTUvgmRrim8Lj88sGJHnw=";
  };
in
  mkCmakePackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "mozjpeg";
    smokeTest = lib.qualification.commandProbe {
      primary = {
        input = "A two-by-two red PPM bitmap.";
        operation = "Encode it as JPEG and decode it back to PPM.";
        expected = "All decoded pixels remain predominantly red.";
        files."probe.ppm" = "P3\n2 2\n255\n255 0 0 255 0 0\n255 0 0 255 0 0\n";
        artifacts = [];
        steps = [
          {
            argv = ["@out@/bin/cjpeg" "-quality" "95" "-outfile" "probe.jpg" "probe.ppm"];
            exit_code = 0;
            stdout.exact = "";
            stderr.exact = "";
          }
          {
            argv = ["@out@/bin/djpeg" "-outfile" "decoded.ppm" "probe.jpg"];
            exit_code = 0;
            stdout.exact = "";
            stderr.exact = "";
          }
          {
            argv = [
              "@python@"
              "-c"
              ''
                from pathlib import Path

                header, dimensions, max_value, pixels = Path("decoded.ppm").read_bytes().split(b"\n", 3)
                assert (header, dimensions, max_value) == (b"P6", b"2 2", b"255")
                assert len(pixels) == 12
                for offset in range(0, len(pixels), 3):
                    red, green, blue = pixels[offset:offset + 3]
                    assert red >= 240 and green <= 16 and blue <= 16
                print("mozjpeg image round trip passed")
              ''
            ];
            exit_code = 0;
            stdout.exact = "mozjpeg image round trip passed\n";
            stderr.exact = "";
          }
        ];
      };
      badInput = {
        input = "Bytes that do not contain a JPEG image.";
        operation = "Attempt to decode them with djpeg.";
        expected = "The decoder rejects the invalid image.";
        files."broken.jpg" = "not JPEG\n";
        artifacts = [];
        steps = [
          {
            argv = ["@out@/bin/djpeg" "-outfile" "broken.ppm" "broken.jpg"];
            exit_code = 1;
            observes_rejection = true;
            stdout.exact = "";
          }
        ];
      };
    };
    inherit src;
    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    extraBuildDeps =
      [buildPackages.nasm buildPackages.patch]
      ++ lib.optional stdenv.hostPlatform.isDarwin buildPackages.llvm;
    runtimeDeps = [libpng zlib];
    propagatedDeps = [libpng zlib];
    passthru.evidenceSources = [src fdctFix ./_mozjpeg/standard-profile-tests.patch];

    # Match Sharp's upstream correction for SIMD transform overflow and keep
    # standard-profile fixture checksum assertions.
    patches = [fdctFix ./_mozjpeg/standard-profile-tests.patch];
    # Enabling NASM makes CMake redetect Darwin binutils during configuration.
    cmakeFlags =
      lib.optional stdenv.hostPlatform.isDarwin
      "-DCMAKE_INSTALL_NAME_TOOL=${buildPackages.llvm}/bin/llvm-install-name-tool"
      ++ [
        "-DCMAKE_POSITION_INDEPENDENT_CODE=ON"
        "-DWITH_JPEG8=ON"
        "-DREQUIRE_SIMD=ON"
        "-DCMAKE_PREFIX_PATH=${libpng};${zlib}"
      ];
    doCheck = true;
    ctestFlags = ["--parallel" "\"$NIX_BUILD_CORES\""];
    postInstall = ''
      mkdir -p "$out/share/licenses/mozjpeg"
      cp LICENSE.md README.ijg "$out/share/licenses/mozjpeg/"
    '';

    meta = {
      description = "JPEG compression library with PNG input, SIMD, and TurboJPEG support";
      homepage = "https://github.com/mozilla/mozjpeg";
      license = "BSD-3-Clause AND IJG AND Zlib";
    };
  }
