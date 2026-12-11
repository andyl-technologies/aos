# tests/build/bootstrap-seed.nix — Audit the compiler-bootstrap seed
#
# This gate reconstructs the committed binary from both maintained source
# forms, exercises the parser and file contract, injects syscall failures, and
# pins the immediate products that inherit trust from the seed.
{pkgs}: let
  seed = ../../stdenv/bootstrap/seeds/hex0;
  canonicalSource = ../../stdenv/bootstrap/seeds/hex0-i386.hex0;
  assemblySource = ../../stdenv/bootstrap/seeds/hex0-i386.S;
  kaemSource = ../../stdenv/bootstrap/seeds/kaem-nix.hex0;
  mkdirSource = ../../stdenv/bootstrap/seeds/mkdir.hex0;
  lnSource = ../../stdenv/bootstrap/seeds/ln.hex0;
  expectedSeedHash = "b7f8a8558f76c744b90c7e20b5e1edc6c89b57ba5edd3e727a256fcae2ea68ab";
in
  pkgs.mkDerivation {
    pname = "aos-bootstrap-seed-check";
    version = "1";
    src = null;

    buildDeps = [
      pkgs.binutils
      pkgs.coreutils
      pkgs.diffutils
      pkgs.grep
      pkgs.strace
    ];

    outputChecks = {};
    dontStrip = true;
    dontNukeRefs = true;

    phases = [
      {
        name = "check";
        script =
          ''
            SEED="${seed}"
            CANONICAL_SOURCE="${canonicalSource}"
            ASSEMBLY_SOURCE="${assemblySource}"
            KAEM_SOURCE="${kaemSource}"
            MKDIR_SOURCE="${mkdirSource}"
            LN_SOURCE="${lnSource}"
            EXPECTED_SEED_HASH="${expectedSeedHash}"
            REFERENCE_DECODER_SRC="${./bootstrap-seed-reference.c}"
            HIGH_FD_SRC="${./bootstrap-seed-high-fd.c}"
          ''
          + builtins.readFile ./_bootstrap-seed.bash;
      }
    ];

    meta = {
      description = "Audit the AOS compiler-bootstrap seed";
      license = "Apache-2.0";
      build = {
        os = "linux";
        cpu = "x86_64";
      };
      execute = {
        os = "linux";
        cpu = "x86_64";
      };
    };
  }
