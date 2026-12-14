# Local maintainer package-update acceptance through the native AOS Hub.
#
# The maintainer receives the complete CLI and repository fixture as prebuilt
# store closures over read-only 9p. It then discovers a deterministic upstream
# tag through the test-only TLS edge, downloads candidate source bytes from the
# native Hub, and drives every local durable workflow boundary through the real
# `aos maintain` porcelain.
{
  lib,
  mkSystem,
  pkgs,
}: let
  fixture = import ./_native-hub-production.nix {inherit lib mkSystem pkgs;};
  releaseTool = pkgs.aos.testSupport;
  # The certificate chain and private key are public test fixtures and carry
  # no production authority.
  caCertificate = builtins.readFile ../fixtures/release-fleet-ca.crt;
  styleHash = builtins.convertHash {
    hash = builtins.hashFile "sha256" ../../crates/hub/aos-hub-service/src/web/static_assets/style.css;
    hashAlgo = "sha256";
    toHashFormat = "sri";
  };

  credentialFile = name: text:
    pkgs.writeTextFile {
      inherit name text;
      destination = "/value";
    };
  serverCertificate = credentialFile "maintainer-fleet-server-certificate" (builtins.readFile ../fixtures/release-fleet-server.crt);
  serverPrivateKey = credentialFile "maintainer-fleet-server-private-key" (builtins.readFile ../fixtures/release-fleet-server.key);

  hubEdgeHostConfiguration = pkgs.writeTextFile {
    name = "aos-maintainer-update-hub-host-configuration.nix";
    text = ''
      {lib, ...}: {
        # The byte-forwarding test edge terminates TLS without minting trusted
        # transport evidence. Keep the native cleartext listener's authority
        # aligned with the Host header while clients exercise the HTTPS URL.
        aos.registry-hub.externalUrl = lib.mkForce "http://aos.andyl.org";
        aos.networkPolicy.allowedTCP = [443];
        aos.security.pki.certificates = [${builtins.toJSON caCertificate}];
      }
    '';
  };

  maintainerPkiHostConfiguration = pkgs.writeTextFile {
    name = "aos-maintainer-update-pki-host-configuration.nix";
    text = ''
      {...}: {
        aos.security.pki.certificates = [${builtins.toJSON caCertificate}];
      }
    '';
  };

  hubSystem = fixture.hubSystem.extendModules {
    modules = [
      {
        aos.activation.stages.host.configuration = [(builtins.toString hubEdgeHostConfiguration)];
        aos.security.pki.certificates = [caCertificate];
        environment.systemPackages = [releaseTool];

        systemd.services.maintainer-upstream-edge = {
          description = "Test-only native Hub edge and deterministic upstream";
          after = ["aos-hub.service"];
          serviceConfig = {
            Type = "simple";
            ExecStart = "${releaseTool}/bin/aos-release-fleet-fixture maintainer-upstream-proxy 0.0.0.0:443 127.0.0.1:8420 /run/credentials/maintainer-upstream-edge.service/certificate /run/credentials/maintainer-upstream-edge.service/private-key";
            LoadCredential = [
              "certificate:${serverCertificate}/value"
              "private-key:${serverPrivateKey}/value"
            ];
            DynamicUser = true;
            Restart = "on-failure";
            NoNewPrivileges = true;
            AmbientCapabilities = ["CAP_NET_BIND_SERVICE"];
            CapabilityBoundingSet = ["CAP_NET_BIND_SERVICE"];
            PrivateTmp = true;
            ProtectSystem = "strict";
            ProtectHome = true;
            RestrictAddressFamilies = ["AF_INET" "AF_INET6"];
          };
        };
      }
    ];
  };

  maintainerSystem = fixture.publisherSystem.extendModules {
    modules = [
      {
        aos.activation.stages.host.configuration = [(builtins.toString maintainerPkiHostConfiguration)];
        aos.security.pki.certificates = [caCertificate];
      }
    ];
  };

  maintainerToolBundle = pkgs.mkDerivation {
    pname = "maintainer-update-e2e-tools";
    version = "1";
    src = null;
    runtimeDeps = [
      pkgs.aos
      pkgs.curl
      pkgs.git
      pkgs.jq
      pkgs.nix
      pkgs.util-linux
    ];
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          ln -s ${pkgs.aos}/bin/aos "$out/bin/aos"
          ln -s ${pkgs.curl}/bin/curl "$out/bin/curl"
          ln -s ${pkgs.git}/bin/git "$out/bin/git"
          ln -s ${pkgs.jq}/bin/jq "$out/bin/jq"
          ln -s ${pkgs.nix}/bin/nix "$out/bin/nix"
          ln -s ${pkgs.nix}/bin/nix-build "$out/bin/nix-build"
          ln -s ${pkgs.nix}/bin/nix-instantiate "$out/bin/nix-instantiate"
          ln -s ${pkgs.nix}/bin/nix-store "$out/bin/nix-store"
          ln -s ${pkgs.util-linux}/bin/findmnt "$out/bin/findmnt"
          ln -s ${pkgs.util-linux}/bin/mount "$out/bin/mount"
        '';
      }
    ];
  };

  fixtureRepository = pkgs.mkDerivation {
    pname = "maintainer-update-e2e-repository";
    version = "1";
    src = null;
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/pkgs"
          cp ${../fixtures/maintainer-update-repo/default.nix} "$out/default.nix"
          cp ${../fixtures/maintainer-update-repo/pkgs/maintain-fixture.nix} \
            "$out/pkgs/maintain-fixture.nix"
          printf '%s\n' \
            '{' \
            '  bash = builtins.appendContext "${pkgs.bash}" {' \
            '    "${pkgs.bash}" = {path = true;};' \
            '  };' \
            '}' > "$out/fixture-inputs.nix"
        '';
      }
    ];
  };

  hostFixture = import ../fixtures/maintainer-update-repo/default.nix {
    bash = builtins.unsafeDiscardStringContext "${pkgs.bash}";
    crossSystem = pkgs.stdenv.hostPlatform.system;
  };

  # Retain derivation files without realizing their intentionally unfetchable
  # initial source, while preserving the context required for pure evaluation.
  mountedPackageDerivation = builtins.unsafeDiscardOutputDependency hostFixture.pkgs.maintain-fixture.drvPath;
  mountedSourceDerivation =
    builtins.unsafeDiscardOutputDependency
    (builtins.elemAt hostFixture.maintenanceInventory.units 0).components.main.sources.source.derivation;

  derivationRecord = name: derivation:
    pkgs.mkDerivation {
      pname = name;
      version = "1";
      src = null;
      buildDeps = [pkgs.coreutils];
      dontStrip = true;
      dontNukeRefs = true;
      phases = [
        {
          name = "record";
          script = ''
            base64 ${derivation} > "$out/derivation.b64"
          '';
        }
      ];
    };

  packageDerivationRecord = derivationRecord "maintain-fixture-package-derivation-record" mountedPackageDerivation;
  sourceDerivationRecord = derivationRecord "maintain-fixture-source-derivation-record" mountedSourceDerivation;

  mountedClosure = lib.build.closureInfo {inherit pkgs;} {
    rootPaths = [
      fixtureRepository
      maintainerToolBundle
      packageDerivationRecord
      sourceDerivationRecord
    ];
    pname = "maintainer-update-e2e-closure-info";
  };
in {
  name = "maintainer-update-e2e";
  timeout = 2700;
  bootTimeout = 300;

  machines = {
    hub = {
      system = hubSystem;
      hostAliases = [
        "aos.andyl.org"
        "api.github.com"
      ];
      memoryMiB = 3072;
    };
    maintainer = {
      system = maintainerSystem;
      hostStoreMount = true;
      memoryMiB = 4096;
      varSizeMiB = 4096;
    };
  };

  testScript =
    # python
    ''
      CLOSURE_INFO = ${builtins.toJSON "${mountedClosure}"}
      COREUTILS_PKG = ${builtins.toJSON "${pkgs.coreutils}"}
      EXPECTED_SOURCE_HASH = ${builtins.toJSON styleHash}
      FIXTURE_REPOSITORY = ${builtins.toJSON "${fixtureRepository}"}
      MOUNT = ${builtins.toJSON "${pkgs.util-linux}/bin/mount"}
      NIX_DAEMON = ${builtins.toJSON "${pkgs.nix}/bin/nix-daemon"}
      NIX_STORE = ${builtins.toJSON "${pkgs.nix}/bin/nix-store"}
      PACKAGE_DERIVATION = ${builtins.toJSON "${mountedPackageDerivation}"}
      PACKAGE_DERIVATION_RECORD = ${builtins.toJSON "${packageDerivationRecord}/derivation.b64"}
      SLEEP = ${builtins.toJSON "${pkgs.coreutils}/bin/sleep"}
      SOURCE_DERIVATION = ${builtins.toJSON "${mountedSourceDerivation}"}
      SOURCE_DERIVATION_RECORD = ${builtins.toJSON "${sourceDerivationRecord}/derivation.b64"}
      TOOLS = ${builtins.toJSON "${maintainerToolBundle}"}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_maintainer-update-e2e.py;
}
