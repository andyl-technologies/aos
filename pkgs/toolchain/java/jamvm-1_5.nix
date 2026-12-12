##! jamvm-1_5 — JamVM 1.5.1 pure-C Java Virtual Machine
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  patch,
  stdenv,
  buildPackages,
  classpath-0_93,
  libffi,
  zlib,
}: let
  mkJamvm = import ./_jamvm.nix {
    inherit lib mkAutotoolsPackage fetchurl stdenv buildPackages libffi zlib;
  };
  isLinuxAarch64 = stdenv.hostPlatform.isLinux && stdenv.hostPlatform.isAarch64;
in
  mkJamvm {
    pname = "jamvm-1_5";
    version = "1.5.1";
    hash = "sha256-ZjiVvWnK86H9pq9e6oJj2Qpf01yo9MMuIhCsQQeIkBo=";
    aarch64PatchHash = "sha256-jI6HCWLDoBJ5P6RLitlXiq3CxS5OBIwEoeO8PxPudpc=";
    classpath = classpath-0_93;
    extraBuildDeps = [patch];
    # The AArch64 interpreter reuses operand slots through integer and floating
    # pointers; its compiler must preserve those aliased accesses.
    noStrictAliasingOnAarch64 = true;

    extraLinuxPostPatch = ''
      # The x86_64 JNI bridge must extend narrow native return values;
      # unused register bits otherwise turn false booleans into true.
      patch -p1 < ${./jamvm-1_5-jni-returns.patch}
    '';

    checks = {
      self,
      pkgs,
      ...
    }:
      lib.optionalAttrs (stdenv.hostPlatform.isLinux && stdenv.hostPlatform.isx86_64) {
        jni-returns = pkgs.mkDerivation {
          pname = "jamvm-jni-narrow-returns";
          version = "1";
          src = null;
          buildDeps = [self pkgs.jikes];
          phases = [
            {
              name = "check";
              script = ''
                cp ${./tests/JniReturns.java} JniReturns.java
                ${pkgs.jikes}/bin/jikes \
                  -bootclasspath ${classpath-0_93}/share/classpath/glibj.zip \
                  JniReturns.java
                "$CC" -shared -fPIC ${./tests/jni-returns.S} -o libjni-returns.so

                mkdir -p "$out"
                ${self}/bin/jamvm -cp "$PWD" JniReturns "$PWD/libjni-returns.so" \
                  > "$out/result"
                grep -Fxq 'JNI narrow returns passed' "$out/result"
              '';
            }
          ];
        };
      }
      // lib.optionalAttrs isLinuxAarch64 {
        float-conversions = pkgs.mkDerivation {
          pname = "jamvm-floating-conversions";
          version = "1";
          src = null;
          buildDeps = [self buildPackages.jikes];
          phases = [
            {
              name = "check";
              script = ''
                cp ${./tests/FloatConversions.java} FloatConversions.java
                ${buildPackages.jikes}/bin/jikes \
                  -bootclasspath ${classpath-0_93}/share/classpath/glibj.zip \
                  FloatConversions.java

                mkdir -p "$out"
                ${self}/bin/jamvm -cp "$PWD" FloatConversions > "$out/result"
                grep -Fxq 'Floating conversions passed' "$out/result"
              '';
            }
          ];
        };
      };

    description = "JamVM 1.5.1 — compact pure-C Java Virtual Machine";
  }
