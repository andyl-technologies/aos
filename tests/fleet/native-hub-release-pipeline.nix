# Native Hub canonical release-pipeline acceptance.
#
# Two independently keyed native Hub instances terminate TLS for the canonical
# staging and production names. A third machine receives four prebuilt package
# closures only through the fleet's read-only 9p store mount, turns them into
# release NARs, and drives every online `aos maintain release step` transition of a
# release candidate: publication to `staging/candidate`, staging-phase
# qualification, publication to `production/candidate` (functional profile,
# with fitness attestations), rollout qualification, and its single ring.
#
# Both Hubs start with the registry's topology row but no publication. The
# release is the registry's first: `aos maintain release new --first-release`
# derives its base from a single-commit authoring clone, and threshold-signed
# bootstrap intents install that base on staging and then production with
# `step bootstrap` before anything is published. Staging is reached through an
# approved `aos hub login` profile; production through the maintainer
# configuration's `token_credential`.
{
  lib,
  mkSystem,
  pkgs,
}: let
  fixture = import ./_native-hub-production.nix {inherit lib mkSystem pkgs;};
  releaseTool = pkgs.aos.testSupport;
  caCertificate = builtins.readFile ../fixtures/release-fleet-ca.crt;

  mkMatrixPackage = platform:
    pkgs.mkDerivation {
      pname = "release-fleet-${platform}";
      version = "1.0.0";
      src = null;
      phases = [
        {
          name = "install";
          script = ''
            mkdir -p "$out/share/aos-release-fleet"
            printf '%s\n' '${platform}' > "$out/share/aos-release-fleet/platform"
          '';
        }
      ];
    };
  matrixPackages = builtins.map mkMatrixPackage [
    "x86_64-linux"
    "aarch64-linux"
    "x86_64-darwin"
    "aarch64-darwin"
  ];
  publisherClosureInfo = lib.build.closureInfo {inherit pkgs;} {
    rootPaths = matrixPackages ++ [releaseTool];
    pname = "native-hub-release-publisher-closure-info";
  };

  credentialFile = name: text:
    pkgs.writeTextFile {
      inherit name text;
      destination = "/value";
    };
  publicationKeys = credentialFile "release-fleet-publication-keys.json" (builtins.toJSON {
    "staging-publication-v1" = "/RckOFqgx1tk+3jNYC+h2ZH96/drE8WO1wLqyDXp9hg=";
  });
  qualificationKeys = credentialFile "release-fleet-qualification-keys.json" (builtins.toJSON {
    "qualification-v1" = "E5j2LG0aRXxRumpLXz29L2n8qTIWIY3ImX5Ba9F9k8o=";
  });
  serverCertificate = credentialFile "release-fleet-server-certificate" (builtins.readFile ../fixtures/release-fleet-server.crt);
  serverPrivateKey = credentialFile "release-fleet-server-private-key" (builtins.readFile ../fixtures/release-fleet-server.key);

  mkHubSystem = {
    deploymentId,
    externalUrl,
    publicationKeyId,
    publicationSeed,
    channelKeyId,
    channelSeed,
    endpointId,
  }: let
    hubHostConfiguration = pkgs.writeTextFile {
      name = "aos-native-hub-release-${deploymentId}-host-configuration.nix";
      text = ''
        {lib, ...}: {
          aos.registry-hub = {
            deploymentId = ${builtins.toJSON deploymentId};
            externalUrl = lib.mkForce ${builtins.toJSON externalUrl};
            listen = lib.mkForce "0.0.0.0:443";
            releaseReceiptKeyId = ${builtins.toJSON publicationKeyId};
            channelReceiptKeyId = ${builtins.toJSON channelKeyId};
            credentials = {
              releaseReceiptKey = "release-fleet-publication-seed";
              channelReceiptKey = "release-fleet-channel-seed";
              releasePublicationKeys = "release-fleet-publication-keys";
              qualificationKeys = "release-fleet-qualification-keys";
              domainProbeSignerManifest = lib.mkForce "release-fleet-probe-signers";
              tlsCertificate = "release-fleet-tls-certificate";
              tlsPrivateKey = "release-fleet-tls-private-key";
            };
          };
          aos.networkPolicy.allowedTCP = [443];
          aos.security.pki.certificates = [${builtins.toJSON caCertificate}];
        }
      '';
    };
  in
    fixture.hubSystem.extendModules {
      modules = [
        {
          aos.activation.stages.host.configuration = [(builtins.toString hubHostConfiguration)];
          aos.security.pki.certificates = [caCertificate];
          environment.systemPackages = [releaseTool];
          environment.etc."tmpfiles.d/native-hub-release-credentials.conf".text = ''
            d /run/credentials/@system 0700 root root -
            C /run/credentials/@system/release-fleet-publication-seed 0600 root root - ${credentialFile "release-fleet-publication-seed" publicationSeed}/value
            C /run/credentials/@system/release-fleet-channel-seed 0600 root root - ${credentialFile "release-fleet-channel-seed" channelSeed}/value
            C /run/credentials/@system/release-fleet-publication-keys 0600 root root - ${publicationKeys}/value
            C /run/credentials/@system/release-fleet-qualification-keys 0600 root root - ${qualificationKeys}/value
            C /run/credentials/@system/release-fleet-tls-certificate 0600 root root - ${serverCertificate}/value
            C /run/credentials/@system/release-fleet-tls-private-key 0600 root root - ${serverPrivateKey}/value
            C /run/credentials/@system/release-fleet-probe-signers 0600 root root - ${credentialFile "release-fleet-probe-signers" (builtins.toJSON [
              {
                endpointId = endpointId;
                endpointGeneration = 1;
                signerSecretRef = "fleet-probe-v1";
                signingSeed = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
              }
            ])}/value
          '';
        }
      ];
    };

  stagingSystem = mkHubSystem {
    deploymentId = "fleet-staging-v1";
    externalUrl = "https://aos.staging.andyl.org";
    publicationKeyId = "staging-publication-v1";
    publicationSeed = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";
    channelKeyId = "staging-channel-v1";
    channelSeed = "CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo=";
    endpointId = "fleet-staging-endpoint";
  };
  productionSystem = mkHubSystem {
    deploymentId = "fleet-production-v1";
    externalUrl = "https://aos.andyl.org";
    publicationKeyId = "production-publication-v1";
    publicationSeed = "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws=";
    channelKeyId = "production-channel-v1";
    channelSeed = "DAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw=";
    endpointId = "fleet-production-endpoint";
  };
  publisherPkiHostConfiguration = pkgs.writeTextFile {
    name = "aos-native-hub-release-publisher-pki-host-configuration.nix";
    text = ''
      {...}: {
        aos.security.pki.certificates = [${builtins.toJSON caCertificate}];
      }
    '';
  };
  publisherSystem = fixture.publisherSystem.extendModules {
    modules = [
      {
        aos.activation.stages.host.configuration = [(builtins.toString publisherPkiHostConfiguration)];
        # The canonical release publisher exercises the complete AOS CLI and
        # APR surface. Keep the closure audit enforced with narrow headroom
        # above the measured ~1204 MiB closure with qualification adapters and
        # full Git's Python and Perl runtime helpers.
        aos.image.budgets = {
          maxRuntimeClosureMiB = lib.mkForce 1280;
          # The same publishing tools produce a measured ~810 MiB root image.
          maxRootMiB = lib.mkForce 864;
          # The complete compressed raw disk reaches ~960 MiB.
          maxDownloadMiB = lib.mkForce 1024;
        };
        aos.security.pki.certificates = [caCertificate];
      }
    ];
  };
in {
  name = "native-hub-release-pipeline";
  timeout = 5400;
  bootTimeout = 600;

  machines = {
    production = {
      system = productionSystem;
      bootMode = "image";
      hostAliases = ["aos.andyl.org"];
      imageDiskMiB = 16384;
      memoryMiB = 4096;
      varProvisioning = "repart";
    };
    publisher = {
      system = publisherSystem;
      bootMode = "image";
      hostStoreMount = true;
      imageDiskMiB = 24576;
      memoryMiB = 6144;
      varProvisioning = "repart";
    };
    staging = {
      system = stagingSystem;
      bootMode = "image";
      hostAliases = ["aos.staging.andyl.org"];
      imageDiskMiB = 16384;
      memoryMiB = 4096;
      varProvisioning = "repart";
    };
  };

  testScript =
    # python
    ''
      AOS_PKG = ${builtins.toJSON (toString pkgs.aos)}
      AOS_HUB_PKG = ${builtins.toJSON (toString pkgs.aos-hub)}
      APR_PKG = ${builtins.toJSON (toString pkgs.aos.apr)}
      CLOSURE_INFO = ${builtins.toJSON (toString publisherClosureInfo)}
      COREUTILS_PKG = ${builtins.toJSON (toString pkgs.coreutils)}
      CURL_PKG = ${builtins.toJSON (toString pkgs.curl)}
      GAWK_PKG = ${builtins.toJSON (toString pkgs.gawk)}
      GIT_PKG = ${builtins.toJSON (toString pkgs.git)}
      GREP_PKG = ${builtins.toJSON (toString pkgs.grep)}
      JQ_PKG = ${builtins.toJSON (toString pkgs.jq)}
      NIX_PKG = ${builtins.toJSON (toString pkgs.nix)}
      PACKAGES = ${builtins.toJSON (builtins.map toString matrixPackages)}
      PROBE_KEY = ${builtins.toJSON fixture.probePublicKey}
      RELEASE_TOOL_PKG = ${builtins.toJSON (toString releaseTool)}
      SED_PKG = ${builtins.toJSON (toString pkgs.sed)}
      SYSTEMD_PKG = ${builtins.toJSON (toString pkgs.systemd)}
      UTIL_LINUX_PKG = ${builtins.toJSON (toString pkgs.util-linux)}
    ''
    + builtins.readFile ./_native-hub-release-pipeline.py;
}
