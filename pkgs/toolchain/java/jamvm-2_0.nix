##! jamvm-2_0 — JamVM 2.0.0 Java Virtual Machine with Classpath 0.99
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  stdenv,
  buildPackages,
  classpath-0_99,
  libffi,
  zlib,
}: let
  mkJamvm = import ./_jamvm.nix {
    inherit lib mkAutotoolsPackage fetchurl stdenv buildPackages libffi zlib;
  };
in
  mkJamvm {
    pname = "jamvm-2_0";
    version = "2.0.0";
    hash = "sha256-dkKOlt8K6d2WTHp8dMHpqDfi8xLDnpo1f6gXj37/gNo=";
    aarch64PatchHash = "sha256-mvn8e9E7P7qfjtoLNcQpafOaU9VOCFaEHwnFKFz6lqw=";
    classpath = classpath-0_99;

    extraDarwinPostPatch = ''
      # The inlining interpreter uses GNU statement expressions only
      # to group handler bodies. Clang rejects indirect branches into
      # those expressions, but accepts the equivalent compound blocks.
      # Keep the inlining engine enabled and preserve every handler.
      test "$(grep -o '({' src/interp/engine/interp-inlining.h | wc -l)" -eq 15
      test "$(grep -o '});' src/interp/engine/interp-inlining.h | wc -l)" -eq 15
      sed -i -e 's/({/{/g' -e 's/});/}/g' \
        src/interp/engine/interp-inlining.h
      ! grep -q -e '({' -e '});' src/interp/engine/interp-inlining.h
    '';

    description = "JamVM 2.0.0 — Java Virtual Machine with Classpath 0.99";
  }
