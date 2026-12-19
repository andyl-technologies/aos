##! crucible-model — Crucible Lean 4 formal model and oracle executable
{
  lib,
  mkDerivation,
  stdenv,
  buildPackages,
  lean4,
  gmp,
  libuv,
  openssl,
  zlib,
}: let
  version = "0.1.0";

  # Exclude Lake's local build state so source hashes stay reproducible.
  formalSource = builtins.path {
    path = ../../../formal/crucible;
    name = "crucible-formal-source";
    filter = path: _type: baseNameOf path != ".lake";
  };
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "crucible-model";
    inherit version;
    src = formalSource;

    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged crucible-model executable and its bundled conformance vectors.";
        operation = "Replay all bundled conformance vectors offline.";
        expected = "Every vector replays with zero failures.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/crucible-model\", \"replay\", \"@out@/share/crucible/formal/vectors\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"0 failures\" in result.stdout, (result.returncode, result.stdout, result.stderr)\nprint(\"crucible-model operation passed\")\n";
        stdout = "crucible-model operation passed\n";
      };
      badInput = {
        input = "A crucible-model invocation containing an unsupported option.";
        operation = "Reject the invalid invocation before reading any model input.";
        expected = "The command exits non-zero and prints usage to stderr.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/crucible-model\", \"--aos-invalid-option\"], capture_output=True, text=True)\nassert result.returncode != 0, (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"crucible-model rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "crucible-model rejected invalid input\n";
      };
    };

    buildDeps = [lean4];
    runtimeDeps = [gmp libuv openssl zlib];
    propagatedDeps = [];

    phases = [
      {
        name = "build";
        script = ''
          cp -R "$src" project
          chmod -R u+w project
          cd project

          # Lake stores per-user state under HOME. The project declares zero
          # external dependencies, so this build never contacts the network.
          export HOME="$TMPDIR/home"
          mkdir -p "$HOME"

          ${
            if stdenv.isCross
            then ''
              # Elaborate with the native Lean compiler while compiling and
              # linking the generated C against the target Lean sysroot and
              # cross toolchain. Lake embeds build-platform GMP/libuv/OpenSSL
              # paths in its built-in link flags, so remap them to target libs.
              cross_sysroot="$TMPDIR/lean-cross-sysroot"
              mkdir -p "$cross_sysroot"
              ln -s ${buildPackages.lean4}/bin "$cross_sysroot/bin"
              ln -s ${lean4}/include "$cross_sysroot/include"
              ln -s ${lean4}/lib "$cross_sysroot/lib"
              ln -s ${lean4}/share "$cross_sysroot/share"

              cat > "$TMPDIR/lean-cross-cc" <<EOF
              #!${buildPackages.bash}/bin/bash
              set -eu
              args=()
              for arg in "\$@"; do
                case "\$arg" in
                  @*)
                    rsp="\''${arg#@}"
                    if [ -f "\$rsp" ]; then
                      sed -i \
                        -e 's|${buildPackages.gmp}|${gmp}|g' \
                        -e 's|${buildPackages.libuv}|${libuv}|g' \
                        -e 's|${buildPackages.openssl}|${openssl}|g' \
                        "\$rsp"
                    fi
                    args+=("\$arg")
                    ;;
                  *)
                    arg="\''${arg//${buildPackages.gmp}/${gmp}}"
                    arg="\''${arg//${buildPackages.libuv}/${libuv}}"
                    arg="\''${arg//${buildPackages.openssl}/${openssl}}"
                    args+=("\$arg")
                    ;;
                esac
              done
              exec "$CC" "\''${args[@]}"
              EOF
              chmod +x "$TMPDIR/lean-cross-cc"

              if ! LAKE_OVERRIDE_LEAN=1 LEAN_SYSROOT="$cross_sysroot" \
                LEAN_CC="$TMPDIR/lean-cross-cc" LEAN_AR="$AR" \
                env -u LD_LIBRARY_PATH "$cross_sysroot/bin/lake" build > build.log 2>&1; then
                cat build.log >&2
                exit 1
              fi
            ''
            else ''
              # Link with the Lean toolchain's default compiler rather than the
              # builder CC so the executable embeds AOS runtime rpaths cleanly.
              if ! env -u CC -u AR -u LD_LIBRARY_PATH lake build > build.log 2>&1; then
                cat build.log >&2
                exit 1
              fi
            ''
          }
          cat build.log
          grep -E '^info: .*audited [0-9]+ Crucible declarations$' build.log

          ${lib.optionalString (!stdenv.isCross) ''
            # Verify every bundled conformance vector and the pilot workload oracle
            # before installing.
            .lake/build/bin/crucible-model replay vectors
            .lake/build/bin/spatial-pacing-oracle --help > /dev/null
          ''}
          cd ..
        '';
      }
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin" "$out/share/crucible/formal" \
            "$out/share/licenses/crucible-model" "$out/nix-support"

          install -m755 project/.lake/build/bin/crucible-model \
            "$out/bin/crucible-model"
          install -m755 project/.lake/build/bin/spatial-pacing-oracle \
            "$out/bin/spatial-pacing-oracle"

          # Install the complete zero-dependency Lean 4 formal library, including
          # the `Crucible.Workload` User SDK sources and conformance vectors.
          cp -R "$src"/. "$out/share/crucible/formal/"
          chmod -R u+w "$out/share/crucible/formal"

          cp ${../../../LICENSES/Apache-2.0.txt} \
            "$out/share/licenses/crucible-model/Apache-2.0.txt"

          cat > "$out/nix-support/crucible-build-info" <<'INFO'
          package=crucible-model
          component=formal-model
          component_license=Apache-2.0
          build_system=lake
          oracle_protocol=crucible.formal-oracle.v2
          workload_sdk_dir=share/crucible/formal
          spatial_pacing_oracle=bin/spatial-pacing-oracle
          INFO
        '';
      }
    ];

    meta = {
      description = "Apache-licensed Crucible Lean 4 formal model and oracle executable";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "crucible-model";
    };
  }
