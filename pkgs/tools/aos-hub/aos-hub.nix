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
##! hermetic. Native inputs include `pkg-config`, `openssl`, `sqlite`, and
##! `protobuf`; the `aos-proto` build script runs `protoc` to generate the
##! `aos.hub.v1` ConnectRPC stubs.
{
  lib,
  mkAosBazelPackage,
  mkAosCargoPackage,
  mkCargoArtifacts,
  mkCargoDummySource,
  aosWorkspaceSliceFor,
  aosWorkspaceVendor,
  libssh2,
  openssl,
  perl,
  pkg-config,
  protobuf,
  sqlite,
  zlib,
  zstd,
  aos-hub-console-dist,
  service-management,
  aos-filesystem-provider,
  stdenv,
  buildPackages,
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
      {
        abi = ["darwin"];
        cpu = ["x86_64" "aarch64"];
        os = ["darwin"];
      }
    ];
    target = [
      {
        abi = ["gnu"];
        cpu = ["x86_64" "aarch64"];
        os = ["linux"];
      }
      {
        abi = ["darwin"];
        cpu = ["x86_64" "aarch64"];
        os = ["darwin"];
      }
    ];
    role = "public-package";
  };
  smokeTest = lib.qualification.commandProbe {
    "primary" = {
      "artifacts" = [];
      "expected" = "The command returns success and documents Usage.";
      "files" = {};
      "input" = "The packaged aos-hub command-line interface.";
      "operation" = "Request its offline help text.";
      "steps" = [
        {
          "argv" = [
            "@python@"
            "-c"
            "import subprocess\nresult = subprocess.run([\"@out@/bin/aos-hub\",\"--help\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"Usage\" in (result.stdout + result.stderr), (result.returncode, result.stdout, result.stderr)\nprint(\"aos-hub operation passed\")\n"
          ];
          "exit_code" = 0;
          "stderr" = {
            "exact" = "";
          };
          "stdout" = {
            "exact" = "aos-hub operation passed\n";
          };
        }
      ];
    };
    "badInput" = {
      "artifacts" = [];
      "expected" = "The command rejects the unsupported option before performing its main operation.";
      "files" = {};
      "input" = "A aos-hub invocation containing an unsupported command-line option.";
      "operation" = "Parse the unknown option without starting a service or contacting a remote endpoint.";
      "steps" = [
        {
          "argv" = [
            "@python@"
            "-c"
            "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/aos-hub\",\"--aos-invalid-option\"], capture_output=True, text=True)\nassert result.returncode != 0, (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"aos-hub rejected invalid input\\n\")\nraise SystemExit(7)\n"
          ];
          "exit_code" = 7;
          "observes_rejection" = true;
          "stderr" = {
            "exact" = "aos-hub rejected invalid input\n";
          };
          "stdout" = {
            "exact" = "";
          };
        }
      ];
    };
  };
  meta = {
    description = "aos-hub — multi-tenant AOS registry management hub";
    homepage = "https://github.com/andyl/andyl-os";
    license = "MIT";
  };
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
  buildPerl =
    if isDarwinCross
    then buildPackages.perl
    else perl;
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
    OPENSSL_DIR = "${openssl}";
    OPENSSL_LIB_DIR = "${openssl}/lib";
    OPENSSL_INCLUDE_DIR = "${openssl}/include";
    OPENSSL_NO_VENDOR = "1";
    OPENSSL_STATIC = "0";
    AOS_LIBSSH2_PREFIX = "${libssh2}";
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    PROTOC = "${buildProtobuf}/bin/protoc";
    AOS_HUB_CONSOLE_JS = "${aos-hub-console-dist}/hub-console.js";
    AOS_HUB_CONSOLE_WASM = "${aos-hub-console-dist}/hub-console_bg.wasm";
    AOS_HUB_CONSOLE_CSS = "${aos-hub-console-dist}/hub-console.css";
  };
  cargoArtifactContract = {
    family = "aos-hub-native-postgres-release";
    features = ["postgres"];
    releaseProfile = {
      optLevel = "s";
      lto = "thin";
      codegenUnits = 1;
    };
    nativeInputs = map toString [openssl sqlite libssh2 buildPkgConfig buildProtobuf aos-hub-console-dist];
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
    cargoFlags = "-p aos-hub-native --features postgres --bin aos-hub --bin aos-hub-egress --bin aos-hub-authority --bin aos-hub-authority-bootstrap --bin aos-hub-direct-review --bin aos-hub-provider-conformance --bin aos-hub-provider-readback";
    buildDeps = [buildPerl buildPkgConfig openssl sqlite buildProtobuf aos-hub-console-dist];
    runtimeDeps = [openssl sqlite libssh2 zlib zstd];
  };
  nativeSource =
    (aosWorkspaceSliceFor {
      cargoFlags = "-p aos-hub-native --features postgres";
    })
    .src;
in
  if stdenv.hostPlatform.isLinux
  then
    mkAosBazelPackage {
      pname = "aos-hub";
      inherit version platformSupport smokeTest meta;
      src = nativeSource;
      packageLabel = "//crates/hub/aos-hub-native:postgres_package";
      packageName = "aos-hub-native";
      hubConsoleDist = aos-hub-console-dist;
      runtimeDeps = [openssl sqlite libssh2 zlib zstd];
      module = ./_aos-hub;
      moduleDeps = [service-management aos-filesystem-provider];
      passthru = {
        cargoArtifactContract = cargoArtifactContract // {inherit cargoEnv;};
        inherit cargoDeps cargoEnv;
        evidenceSources = [nativeSource cargoDeps];
      };
    }
  else
    mkAosCargoPackage {
      pname = "aos-hub";
      inherit version platformSupport smokeTest meta;

      # Build the control plane, fixed egress and retained authority operator tools.
      # PostgreSQL is the strongly-consistent shared nonce store for replicated
      # aos-hub-egress deployments. SQLite remains available for a singleton.
      cargoFlags = "-p aos-hub-native --features postgres --bin aos-hub --bin aos-hub-egress --bin aos-hub-authority --bin aos-hub-authority-bootstrap --bin aos-hub-direct-review --bin aos-hub-provider-conformance --bin aos-hub-provider-readback";

      inherit cargoDeps cargoArtifacts cargoEnv cargoArtifactContract;
      cargoRoot = "crates";

      buildDeps = [buildPerl buildPkgConfig openssl sqlite buildProtobuf];
      # libgit2 still links zlib for compressed Git objects.
      runtimeDeps = [openssl sqlite libssh2 zlib zstd];

      module = ./_aos-hub;
      moduleDeps = [service-management aos-filesystem-provider];
      doCheck = false;
    }
