##! Hermetic PostgreSQL integration check for the Hub Rust workspace crates.
{
  mkAosCargoPackage,
  mkCargoArtifacts,
  mkCargoDummySource,
  version,
  cargoDeps,
  cargoEnv,
  bash,
  ca-certificates,
  buildPerl,
  buildPkgConfig,
  buildProtobuf,
  buildCmake,
  buildPostgresql,
  openssl,
  sqlite,
  libssh2,
  zlib,
}: let
  cargoArtifactContract = {
    family = "aos-hub-postgres-test";
    checkType = "debug";
    features = ["postgres"];
    nativeInputs = map toString [openssl sqlite buildProtobuf buildCmake libssh2];
  };

  cargoBuildCommands = [
    "test --no-run --frozen --offline -j$NIX_BUILD_CORES -p aos-hub-db --features postgres --lib"
    "test --no-run --frozen --offline -j$NIX_BUILD_CORES -p aos-hub-service --features postgres --lib"
    "test --no-run --frozen --offline -j$NIX_BUILD_CORES -p aos-hub-native --features postgres --lib --test dialect"
  ];

  cargoArtifacts = mkCargoArtifacts {
    pname = "aos-hub-postgres-test-artifacts";
    inherit version cargoDeps cargoArtifactContract cargoBuildCommands cargoEnv;
    src = mkCargoDummySource {
      srcRoot = ../../../crates;
      name = "aos-hub-postgres-dummy-source";
      cargoRoot = "crates";
    };
    cargoRoot = "crates";
    checkType = "debug";
    buildDeps = [buildPerl buildPkgConfig buildProtobuf buildCmake];
    runtimeDeps = [openssl sqlite libssh2 zlib];
  };
in
  mkAosCargoPackage {
    pname = "aos-postgres-tests";
    inherit
      version
      cargoDeps
      cargoArtifacts
      cargoArtifactContract
      cargoEnv
      cargoBuildCommands
      ;
    cargoRoot = "crates";
    aosWorkspaceIntegrationInputs = true;
    buildDeps = [
      buildPerl
      buildPkgConfig
      buildProtobuf
      buildCmake
      buildPostgresql
      ca-certificates
    ];
    runtimeDeps = [openssl sqlite libssh2 zlib];
    checkType = "debug";
    installBins = false;
    doCheck = false;

    preBuild = ''
      export CARGO_PROFILE_TEST_STRIP=debuginfo
      export OPENSSL_DIR="${openssl}"
      export OPENSSL_LIB_DIR="${openssl}/lib"
      export OPENSSL_INCLUDE_DIR="${openssl}/include"
      export OPENSSL_NO_VENDOR=1
      export OPENSSL_STATIC=0
      export LIBSQLITE3_SYS_USE_PKG_CONFIG=1
      export SSL_CERT_FILE="${ca-certificates}/etc/ssl/certs/ca-bundle.crt"
      unset SSL_CERT_DIR
      export PROTOC="${buildProtobuf}/bin/protoc"
    '';

    postBuild = ''
      if [ -z "''${AOS_CROSS_COMPILING:-}" ]; then
        AOS_POSTGRESQL_BIN="${buildPostgresql}/bin" \
          ${bash}/bin/bash ${./_run-postgres-tests.sh}
      fi
    '';
  }
