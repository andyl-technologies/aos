##! leangz — Lean build-artifact compressor and the leantar archive tool
{
  lib,
  mkCargoPackage,
  fetchCargoDeps,
  fetchurl,
  pkg-config,
  zstd,
}: let
  # Lean 4 pins this leantar release for Lake's artifact cache archives.
  version = "0.1.20";
  src = fetchurl {
    urls = ["https://github.com/digama0/leangz/archive/refs/tags/v${version}.tar.gz"];
    hash = "sha256-RrG3rqaQWs4vBggxQ73I54JkNRfGLRl1HYkzYg/USBY=";
  };
  cargoDeps = fetchCargoDeps {
    inherit src;
    hash = "sha256-nJZHOK0hRyyV1vqlQBU3YvOeLvRNWnitjnQf4DQprzM=";
  };
in
  mkCargoPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "leangz";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "No archive input.";
        operation = "Print the leantar version.";
        expected = "leantar reports its packaged release.";
        argv = ["@out@/bin/leantar" "--version"];
        stdout = "leantar ${version}\n";
        stderr = "";
      };
      badInput = {
        input = "A text file named as an ltar archive.";
        operation = "Extract the malformed archive.";
        expected = "leantar rejects a file that is not an ltar archive.";
        files."invalid.ltar" = "not an ltar archive\n";
        argv = [
          "@python@"
          "-c"
          "import sys\nimport subprocess\nresult = subprocess.run([\"@out@/bin/leantar\", \"-x\", \"invalid.ltar\"], capture_output=True, text=True)\nassert result.returncode != 0, result\n\nsys.stderr.write(\"leantar rejected invalid input\\n\")\nraise SystemExit(7)\n"
        ];
        exitCode = 7;
        stdout = "";
        stderr = "leantar rejected invalid input\n";
      };
    };

    # The archive format is versioned independently; keep the exact release
    # Lean was qualified against.
    version = "=${version}";
    inherit src cargoDeps;

    buildDeps = [pkg-config];
    runtimeDeps = [zstd];

    # Link the AOS zstd shared library instead of the copy vendored in zstd-sys.
    # zstd-sys passes `.statik(true)` to pkg-config, which selects non-PIC
    # libzstd.a on aarch64 when present in libdir; expose a shared-only view.
    cargoEnv = {
      ZSTD_SYS_USE_PKG_CONFIG = "1";
    };
    preBuild = ''
      mkdir -p "$TMPDIR/zstd-shared/lib" "$TMPDIR/zstd-shared/pkgconfig"
      ln -s ${zstd}/lib/libzstd.so* "$TMPDIR/zstd-shared/lib/"
      sed "s|^libdir=.*|libdir=$TMPDIR/zstd-shared/lib|" \
        ${zstd}/lib/pkgconfig/libzstd.pc > "$TMPDIR/zstd-shared/pkgconfig/libzstd.pc"
      export PKG_CONFIG_PATH="$TMPDIR/zstd-shared/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    '';

    meta = {
      description = "Compression tools for Lean build artifacts, including leantar";
      homepage = "https://github.com/digama0/leangz";
      license = "Apache-2.0";
      mainProgram = "leantar";
    };
  }
