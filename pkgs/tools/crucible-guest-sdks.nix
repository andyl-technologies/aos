##! crucible-guest-sdks — Python, Go, C, and POSIX sh SDKs for Crucible guest workloads
{
  lib,
  stdenv,
  mkDerivation,
  crucible-guest,
}: let
  version = "0.1.0";
  sdkSource = builtins.path {
    path = ../../crates/crucible/crucible-guest/sdk;
    name = "crucible-guest-sdks-src";
    filter = path: _type: let
      base = baseNameOf path;
    in
      base != "__pycache__" && !lib.hasSuffix ".pyc" base;
  };
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "crucible-guest-sdks";
    inherit version;
    src = sdkSource;
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged Python Crucible guest SDK in outside-Crucible fallback mode.";
        operation = "Register and query a typed u64 selectable with CRUCIBLE_GUEST_DISABLE=1.";
        expected = "The SDK validates the declaration and returns the declared default value.";
        script = ''
          import sys
          sys.path.insert(0, "@out@/lib/python3/site-packages")
          from crucible_guest import CrucibleClient, U64Spec
          with CrucibleClient(env={"CRUCIBLE_GUEST_DISABLE": "1"}) as client:
              retries = client.register(U64Spec("retry.limit", minimum=1, maximum=9, default=3, step=2, unit="quanta"))
              client.setup_complete()
              assert retries.choose("probe/1") == 3
          print("crucible-guest-sdks operation passed")
        '';
        stdout = "crucible-guest-sdks operation passed\n";
      };
      badInput = {
        input = "An invalid off-step u64 selectable declaration passed to the Python guest SDK.";
        operation = "Attempt to register a default value that violates the declared step.";
        expected = "The SDK raises ValidationError before emitting any registration.";
        script = ''
          import sys
          sys.path.insert(0, "@out@/lib/python3/site-packages")
          from crucible_guest import CrucibleClient, ValidationError
          client = CrucibleClient(env={"CRUCIBLE_GUEST_DISABLE": "1"})
          try:
              client.register_u64("bad.step", minimum=1, maximum=9, default=4, step=2)
          except ValidationError:
              sys.stderr.write("crucible-guest-sdks rejected invalid input\n")
              raise SystemExit(7)
          raise AssertionError("expected ValidationError")
        '';
        stderr = "crucible-guest-sdks rejected invalid input\n";
      };
    };

    buildDeps = [];
    runtimeDeps = [crucible-guest];

    phases =
      [
        {
          name = "unpack";
          script = ''
            cp -r "$src" src
            chmod -R u+w src
            cd src
          '';
        }
        {
          name = "build";
          script = ''
            mkdir -p build
            "$CC" -std=c11 -O2 -fPIC -Wall -Wextra -Werror -Wpedantic \
              -I c -c c/crucible_guest.c -o build/crucible_guest.o
            "$AR" rcs build/libcrucible_guest.a build/crucible_guest.o
          '';
        }
      ]
      ++ (
        if stdenv.isCross
        then []
        else [
          {
            name = "check";
            script = ''
              "$CC" -std=c11 -Wall -Wextra -Werror -Wpedantic \
                -I c c/test_crucible_guest.c build/libcrucible_guest.a \
                -o build/test_crucible_guest
              ./build/test_crucible_guest
              "$CONFIG_SHELL" sh/test_crucible_guest.sh
            '';
          }
        ]
      )
      ++ [
        {
          name = "install";
          script = ''
            mkdir -p \
              "$out/include" \
              "$out/lib/pkgconfig" \
              "$out/lib/python3/site-packages" \
              "$out/lib/crucible-guest" \
              "$out/share/crucible-guest-sdks/c" \
              "$out/share/crucible-guest-sdks/python" \
              "$out/share/crucible-guest-sdks/go" \
              "$out/share/crucible-guest-sdks/sh"

            cp c/crucible_guest.h "$out/include/crucible_guest.h"
            cp build/libcrucible_guest.a "$out/lib/libcrucible_guest.a"
            cp c/crucible_guest.h "$out/share/crucible-guest-sdks/c/crucible_guest.h"
            cp c/crucible_guest.c "$out/share/crucible-guest-sdks/c/crucible_guest.c"

            cat > "$out/lib/pkgconfig/crucible-guest.pc" <<EOF
            prefix=$out
            exec_prefix=\''${prefix}
            libdir=\''${exec_prefix}/lib
            includedir=\''${prefix}/include

            Name: crucible-guest
            Description: Zero-dependency C99/C11 SDK for Crucible guest workloads
            Version: ${version}
            Libs: -L\''${libdir} -lcrucible_guest
            Cflags: -I\''${includedir}
            EOF

            cp python/crucible_guest.py "$out/lib/python3/site-packages/crucible_guest.py"
            cp python/crucible_guest.py "$out/share/crucible-guest-sdks/python/crucible_guest.py"

            cp go/go.mod "$out/share/crucible-guest-sdks/go/go.mod"
            cp go/crucibleguest.go "$out/share/crucible-guest-sdks/go/crucibleguest.go"

            cp sh/crucible-guest.sh "$out/lib/crucible-guest/crucible-guest.sh"
            cp sh/crucible-guest.sh "$out/share/crucible-guest-sdks/sh/crucible-guest.sh"
          '';
        }
      ];

    meta = {
      description = "Zero-dependency Python, Go, C, and POSIX sh guest SDKs for Crucible";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  }
