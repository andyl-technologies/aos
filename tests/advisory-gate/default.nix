{pkgs}: let
  snapshot = builtins.fromJSON (builtins.readFile ../../security/advisories/snapshot.json);
  rustsecDatabase = pkgs.lib.fetchgit {
    url = "https://github.com/RustSec/advisory-db.git";
    rev = snapshot.rustsec_revision;
    hash = "sha256-lsBWFc/tcGSNzaHGn3FCtdlLbYFTmNWNYV0cQUFqOEw=";
    leaveDotGit = true;
    git = pkgs.git-minimal;
    caCertificates = pkgs.ca-certificates;
    coreutils = pkgs.coreutils;
  };
  cargoVendor = pkgs.aos.passthru.cargoDeps;
  accacheVendor = pkgs.accache.passthru.cargoDeps;
in
  pkgs.mkDerivation {
    pname = "aos-advisory-gate";
    version = "1";
    src = null;
    buildDeps = [pkgs.aos pkgs.cargo-deny pkgs.git-minimal pkgs.python3 pkgs.rust];
    phases = [
      {
        name = "check";
        script =
          ''
            CRATES_SRC="${../../crates}"
            OPENSSL_NIX="${../../pkgs/security/openssl.nix}"
            SQLITE_NIX="${../../pkgs/db/sqlite.nix}"
            LIBSSH2_NIX="${../../pkgs/networking/libssh2.nix}"
            LIBSSH2_ETM_PATCH="${../../pkgs/networking/libssh2-validate-etm-packet-length.patch}"
            LIBSSH2_SFTP_PATCH="${../../pkgs/networking/libssh2-clear-consumed-sftp-response.patch}"
            ZLIB_NIX="${../../pkgs/compression/zlib.nix}"
            DENY_TOML="${../../security/advisories/deny.toml}"
            EXCEPTIONS_JSON="${../../security/advisories/exceptions.json}"
            NATIVE_INVENTORY_JSON="${../../security/advisories/native-inventory.json}"
            SNAPSHOT_JSON="${../../security/advisories/snapshot.json}"
            TEST_LIBGIT2_SSH="${./test_libgit2_ssh_command.py}"
            CARGO_VENDOR="${cargoVendor}"
            ACCACHE_VENDOR="${accacheVendor}"
            RUSTSEC_DATABASE="${rustsecDatabase}"
            AOS_PKG="${pkgs.aos}"
          ''
          + builtins.readFile ./_run.bash;
      }
    ];
  }
