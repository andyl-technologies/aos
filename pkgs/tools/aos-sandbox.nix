##! aos-sandbox — Local sandbox CLI, host daemon, confined PID 1, and helpers.
{
  lib,
  stdenv,
  mkAosCargoPackage,
  aosWorkspaceVendor,
  binutils,
  bash,
  coreutils,
  gcc-libs,
  glibc,
  grep,
  remove-references-to,
  util-linux,
}: let
  version = "0.1.0";

  platformSupport = {
    build = [
      {
        abi = ["gnu"];
        os = ["linux"];
      }
    ];
    host = [
      {
        abi = ["gnu"];
        cpu = ["x86_64" "aarch64"];
        os = ["linux"];
      }
    ];
    target = [];
    role = "public-package";
  };

  rustTarget =
    if stdenv.hostPlatform.isAarch64
    then "aarch64-unknown-linux-gnu"
    else "x86_64-unknown-linux-gnu";
  rustTargetEnv = lib.toUpper (builtins.replaceStrings ["-"] ["_"] rustTarget);

  # Single-file statically linked PID 1 binary (`/nix/store/<hash>-aos-sbx-init-0.1.0`).
  #
  # `Unit.lean` binds only `policy.init` into each sandbox, and closure-mode
  # sandboxes start with an empty `/nix/store`. Static linking guarantees zero
  # shared-library or `/nix/store` references, and installing the ELF directly
  # at `$out` satisfies `Spec.validStorePath` (`["", "nix", "store", name]`).
  initBinary = mkAosCargoPackage {
    inherit platformSupport version;
    pname = "aos-sbx-init";
    cargoDeps = aosWorkspaceVendor;
    cargoRoot = "crates";
    cargoFlags = "-p aos-sandbox --bin aos-sbx-init --target ${rustTarget}";
    doCheck = false;
    installBins = false;
    installLibs = false;
    dontPatchELF = true;
    allowedReferences = [];
    buildDeps = [binutils coreutils grep remove-references-to];
    runtimeDeps = [];
    preBuild = ''
      mkdir -p "$TMPDIR/static-stubs"
      ar rcs "$TMPDIR/static-stubs/libgcc_eh.a"
      export CARGO_TARGET_${rustTargetEnv}_RUSTFLAGS="-C target-feature=+crt-static -C panic=abort -C relocation-model=static -C link-arg=-static -C link-arg=-no-pie -L native=$TMPDIR/static-stubs --remap-path-prefix=${aosWorkspaceVendor}=/vendor"
    '';
    postInstall = ''
      bin_path=""
      for candidate in \
        "''${CARGO_TARGET_DIR:-target}/${rustTarget}/release/aos-sbx-init" \
        "target/${rustTarget}/release/aos-sbx-init" \
        "crates/target/${rustTarget}/release/aos-sbx-init"; do
        if [ -f "$candidate" ]; then
          bin_path="$candidate"
          break
        fi
      done
      if [ -z "$bin_path" ]; then
        echo "ERROR: aos-sbx-init binary not found after cargo build" >&2
        exit 1
      fi
      if readelf -l "$bin_path" | grep -qE 'INTERP|DYNAMIC'; then
        echo "ERROR: aos-sbx-init must be statically linked with no PT_INTERP/PT_DYNAMIC" >&2
        readelf -l "$bin_path" >&2
        exit 1
      fi
      rm -rf "$out"
      install -m 0755 "$bin_path" "$out"
      strip --strip-all "$out" || true
      remove-references-to -t ${glibc} -t ${aosWorkspaceVendor} "$out"
    '';
    meta = {
      description = "Statically linked confined PID 1 executable for AOS local sandboxes";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  };
in
  mkAosCargoPackage {
    inherit platformSupport version;
    pname = "aos-sandbox";
    cargoDeps = aosWorkspaceVendor;
    cargoRoot = "crates";
    cargoFlags = "-p aos-sandbox";
    cargoTestFlags = "-p aos-sandbox -p aos-sandbox-core";
    doCheck = true;
    buildDeps = [bash coreutils util-linux];
    runtimeDeps = [gcc-libs];
    postInstall = ''
      mkdir -p "$out/libexec/aos-sandbox"
      for helper in "$out/bin/aos-sbx-"*; do
        [ -e "$helper" ] || continue
        base="$(basename "$helper")"
        if [ "$base" = "aos-sbx-init" ]; then
          rm -f "$helper"
          ln -s ${initBinary} "$out/libexec/aos-sandbox/aos-sbx-init"
        else
          mv "$helper" "$out/libexec/aos-sandbox/$base"
        fi
      done
    '';
    passthru = {
      inherit initBinary;
    };
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-sandbox";
      entryPoint = "bin/aos-sandbox";
    };
    meta = {
      description = "Local sandbox CLI, daemon, and privileged helpers for AOS";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-sandbox";
    };
  }
