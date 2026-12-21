##! aos-hub — multi-tenant AOS registry management hub
##!
##! Builds the `aos-hub` and `aos-hub-egress` binaries from the shared `crates/` cargo
##! workspace, mirroring `pkgs/tools/aos/aos.nix`. The hub is a self-contained
##! axum server: a sqlite database (rusqlite with the AOS SQLite library) plus
##! a `file://`/HTTP surface reader, so unlike `aos` it shells out to no external
##! tools at runtime and needs no PATH wrapper — `$out/bin/aos-hub` is the
##! complete artifact.
##!
##! The AOS Rust toolchain and pinned workspace vendor output make this build
##! hermetic. Native inputs include `pkg-config`, `sqlite`, and `protobuf`;
##! the `aos-proto` build script runs `protoc` to generate the `aos.hub.v1`
##! ConnectRPC stubs.
{
  lib,
  mkAosBazelPackage,
  mkAosCargoPackage,
  mkCargoArtifacts,
  mkCargoDummySource,
  aosWorkspaceSliceFor,
  aosWorkspaceVendor,
  gcc-libs,
  pkg-config,
  protobuf,
  sqlite,
  aos-hub-console-dist,
  aos-hub-upload-dist,
  service-management,
  aos-filesystem-provider,
  stdenv,
  buildPackages,
}: let
  version = "0.1.0";
  platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
  smokeTest = lib.qualification.pythonScriptProbe {
    primary = {
      input = "The packaged aos-hub command-line interface.";
      operation = "Request its offline help text.";
      expected = "The command returns success and documents Usage.";
      script = "import subprocess\nresult = subprocess.run([\"@out@/bin/aos-hub\",\"--help\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"Usage\" in (result.stdout + result.stderr), (result.returncode, result.stdout, result.stderr)\nprint(\"aos-hub operation passed\")\n";
      stdout = "aos-hub operation passed\n";
    };
    badInput = {
      input = "A aos-hub invocation containing an unsupported command-line option.";
      operation = "Parse the unknown option without starting a service or contacting a remote endpoint.";
      expected = "The command rejects the unsupported option before performing its main operation.";
      script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/aos-hub\",\"--aos-invalid-option\"], capture_output=True, text=True)\nassert result.returncode != 0, (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"aos-hub rejected invalid input\\n\")\nraise SystemExit(7)\n";
      stderr = "aos-hub rejected invalid input\n";
    };
  };
  meta = {
    description = "aos-hub — multi-tenant AOS registry management hub";
    homepage = "https://github.com/andyl/andyl-os";
    license = "MIT";
  };
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
  buildPkgConfig =
    if isDarwinCross
    then buildPackages.pkg-config
    else pkg-config;
  buildProtobuf =
    if isDarwinCross
    then buildPackages.protobuf
    else protobuf;
  cargoDeps = aosWorkspaceVendor;
  cargoEnv = {
    # Keep the full Native suite within the service image's closure budget.
    # Both dependency artifacts and real binaries use the same release profile.
    CARGO_PROFILE_RELEASE_OPT_LEVEL = "s";
    CARGO_PROFILE_RELEASE_LTO = "thin";
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "1";
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    PROTOC = "${buildProtobuf}/bin/protoc";
    AOS_HUB_CONSOLE_JS = "${aos-hub-console-dist}/hub-console.js";
    AOS_HUB_CONSOLE_WASM = "${aos-hub-console-dist}/hub-console_bg.wasm";
    AOS_HUB_CONSOLE_WASM_GZ = "${aos-hub-console-dist}/hub-console_bg.wasm.gz";
    AOS_HUB_CONSOLE_CSS = "${aos-hub-console-dist}/hub-console.css";
    AOS_HUB_UPLOAD_JS = "${aos-hub-upload-dist}/hub-upload.js";
    AOS_HUB_UPLOAD_WASM = "${aos-hub-upload-dist}/hub-upload_bg.wasm";
    AOS_HUB_UPLOAD_WASM_GZ = "${aos-hub-upload-dist}/hub-upload_bg.wasm.gz";
  };
  cargoArtifactContract = {
    family = "aos-hub-native-postgres-release";
    features = ["postgres"];
    releaseProfile = {
      optLevel = "s";
      lto = "thin";
      codegenUnits = 1;
    };
    nativeInputs = map toString [sqlite buildPkgConfig buildProtobuf aos-hub-console-dist aos-hub-upload-dist];
  };
  cargoArtifacts = mkCargoArtifacts {
    pname = "aos-hub-native-postgres-artifacts";
    inherit version cargoDeps cargoEnv cargoArtifactContract;
    src = mkCargoDummySource {
      srcRoot = ../../../crates;
      name = "aos-hub-native-postgres-dummy-source";
      cargoRoot = "crates";
    };
    cargoRoot = "crates";
    cargoFlags = "-p aos-hub-native --features postgres --bin aos-hub --bin aos-hub-egress";
    buildDeps = [buildPkgConfig sqlite buildProtobuf aos-hub-console-dist aos-hub-upload-dist];
    runtimeDeps = [sqlite];
  };
  nativeSource =
    (aosWorkspaceSliceFor {
      cargoFlags = "-p aos-hub-native --features postgres";
    })
    .src;
  releaseBazelFlags = [
    "--@rules_rust//rust/settings:lto=fat"
    "--@rules_rust//rust/settings:codegen_units=1"
    "--@rules_rust//rust/settings:extra_rustc_flag=-Copt-level=z"
    "--@rules_rust//rust/settings:extra_rustc_flag=-Cpanic=abort"
    "--@rules_rust//rust/settings:extra_rustc_flag=-Cforce-unwind-tables=no"
    "--@rules_rust//rust/settings:extra_rustc_flag=-Cstrip=symbols"
  ];
  # Fail closed at install time if any binary acquires an undeclared DT_NEEDED
  # library (for example libzstd.so.1) before scrubPhase rewrites its RUNPATH
  # entry into an unloadable placeholder.
  verifyLinuxDynamicLinks = ''
    for bin in "$out"/bin/*; do
      [ -f "$bin" ] || continue
      interp=$(${buildPackages.binutils}/bin/readelf -lW "$bin" \
        | sed -n 's/.*Requesting program interpreter: \([^]]*\)].*/\1/p' \
        | head -n 1)
      interp_dir=""
      if [ -n "$interp" ]; then
        interp_dir=$(dirname "$interp")
      fi
      for needed in $(${buildPackages.binutils}/bin/readelf -dW "$bin" \
        | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
        case "$needed" in
          linux-vdso.so.*) continue ;;
        esac
        if [ -e "${sqlite}/lib/$needed" ] \
          || [ -e "${gcc-libs}/lib/$needed" ] \
          || { [ -n "$interp_dir" ] && [ -e "$interp_dir/$needed" ]; }; then
          continue
        fi
        echo "aos-hub: $bin has undeclared DT_NEEDED library '$needed' (not in sqlite, gcc-libs, or glibc)" >&2
        exit 1
      done
    done
  '';
  serverPackage = mkAosBazelPackage {
    pname = "aos-hub-server";
    inherit version platformSupport smokeTest meta;
    src = nativeSource;
    packageLabel = "//crates/hub/aos-hub-native:server_postgres_package";
    packageName = "aos-hub-native";
    bazelFlags = releaseBazelFlags;
    hubConsoleDist = aos-hub-console-dist;
    hubUploadDist = aos-hub-upload-dist;
    buildDeps = [buildPackages.binutils];
    runtimeDeps = [sqlite];
    postInstall = verifyLinuxDynamicLinks;
    passthru = {
      evidenceSources = [nativeSource cargoDeps];
    };
  };
in
  if stdenv.hostPlatform.isLinux
  then
    (mkAosBazelPackage {
      pname = "aos-hub";
      inherit version platformSupport smokeTest meta;
      src = nativeSource;
      packageLabel = "//crates/hub/aos-hub-native:postgres_package";
      packageName = "aos-hub-native";
      bazelFlags = releaseBazelFlags;
      hubConsoleDist = aos-hub-console-dist;
      hubUploadDist = aos-hub-upload-dist;
      buildDeps = [buildPackages.binutils];
      runtimeDeps = [sqlite];
      postInstall = verifyLinuxDynamicLinks;
      module = ./_aos-hub;
      moduleDeps = [service-management aos-filesystem-provider];
      passthru = {
        cargoArtifactContract = cargoArtifactContract // {inherit cargoEnv;};
        inherit cargoDeps cargoEnv;
        server = serverPackage;
        evidenceRuntimePackages = [serverPackage];
        evidenceSources = [nativeSource cargoDeps];
      };
    })
    // {
      server = serverPackage;
    }
  else
    mkAosCargoPackage {
      pname = "aos-hub";
      inherit version platformSupport smokeTest meta;

      # Build the control plane and fixed egress binary.
      # PostgreSQL is the strongly-consistent shared nonce store for replicated
      # aos-hub-egress deployments. SQLite remains available for a singleton.
      cargoFlags = "-p aos-hub-native --features postgres --bin aos-hub --bin aos-hub-egress";

      inherit cargoDeps cargoArtifacts cargoEnv cargoArtifactContract;
      cargoRoot = "crates";

      buildDeps = [buildPkgConfig sqlite buildProtobuf];
      runtimeDeps = [sqlite];

      module = ./_aos-hub;
      moduleDeps = [service-management aos-filesystem-provider];
      doCheck = false;
    }
