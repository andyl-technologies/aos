##! gem5 — Full-system architecture simulation source-build foundation
{
  mkDerivation,
  fetchurl,
  stdenv,
  buildPackages,
  python3-3_12,
  scons,
  pkg-config,
  protobuf,
  abseil-cpp,
  zlib,
  hdf5,
  capstone,
  gperftools,
  gcc-libs,
  patch,
  grep,
  findutils,
  sed,
  libpng,
  valgrind,
  m4,
} @ arguments: let
  native = import ./_gem5/native-base.nix (builtins.removeAttrs arguments ["mkDerivation"]);
in
  mkDerivation (native
    // {
      phases = [
        (builtins.elemAt native.phases 0)
        (builtins.elemAt native.phases 1)
        (builtins.elemAt native.phases 2)
        {
          name = "check";
          script = ''
            # Verify the GCC-16 lifetime dead-store fix on the real pipeline TimeBuffer.
            c++ -std=c++17 -O3 -flto -fno-strict-aliasing \
              -Isrc -Ibuild/ALL ${./_gem5/time-buffer-check.cc} \
              -o time-buffer-check
            ./time-buffer-check

            build/ALL/gem5.opt --build-info
            build/ALL/gem5.opt --outdir=package-check --dump-config=config.ini \
              configs/learning_gem5/part2/hello_goodbye.py
            test -s package-check/config.ini
            test -s package-check/stats.txt
          '';
        }
        (builtins.elemAt native.phases 3)
      ];
    })
