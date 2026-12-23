##! Checks native Hub service policy and typed identity/storage/credential ordering.
let
  lib = import ../../lib {system = "x86_64-linux";};
  artifactLib = import ../../lib/packages/artifacts.nix {};
  fixturePayload = import ./_fixture-payload.nix;
  artifact = name: {
    inherit name;
    version = "1";
    path = toString (fixturePayload name);
    outputs.out = toString (fixturePayload name);
    mainProgram = name;
  };
  record = name: source: let
    retained = builtins.path {
      path = source;
      name = "${name}-module";
    };
  in {
    inherit name;
    version = "1";
    configRoot = toString retained;
    module = "${retained}/module.nix";
    artifacts = {
      package = artifact name;
      dependencies = {};
    };
  };
  evaluate = hubConfiguration:
    lib.evalPackageModules {
      scope = ["test" "native-hub"];
      packageModules = [
        (record "service-management" ../../pkgs/system/_service-management)
        (record "filesystem" ../../pkgs/filesystem/_aos-filesystem-provider)
        (record "aos-hub" ../../pkgs/tools/aos-hub/_aos-hub)
      ];
      operatorModules = [
        {
          aos.registry-hub = hubConfiguration;
          aos.abilities = builtins.listToAttrs (builtins.map (ability: {
              name = ability.name;
              value.operations = builtins.listToAttrs (builtins.map (operation: {
                  name = operation;
                  value.handler.program = artifactLib.value (artifact "${ability.name}-handler");
                })
                ability.operations);
            }) [
              {
                name = "serviceManagement";
                operations = ["realize"];
              }
              {
                name = "identity";
                operations = ["group" "principal"];
              }
              {
                name = "network";
                operations = ["ready"];
              }
              {
                name = "credential";
                operations = ["deliver"];
              }
            ]);
        }
      ];
    };
  evaluated = evaluate {
    enable = true;
    listen = "127.0.0.1:18420";
    externalUrl = "https://hub.example.test";
    reindexInterval = 15;
    deploymentId = "hub-production-v1";
    releaseReceiptKeyId = "hub-publication-v1";
    channelReceiptKeyId = "hub-channel-v1";
    credentials = {
      jwtSecret = "hub-jwt";
      routeReservationKeys = "hub-route-keys";
      domainProbeSignerManifest = "hub-probe-manifest";
      cloudflareApiToken = "hub-cloudflare-token";
      releaseReceiptKey = "hub-release-receipt-key";
      channelReceiptKey = "hub-channel-receipt-key";
      releasePublicationKeys = "hub-publication-keys";
      qualificationKeys = "hub-qualification-keys";
    };
  };
  hybridConfiguration = {
    enable = true;
    deploymentId = "hub-hybrid-v1";
    externalUrl = "https://hub.example.test";
    hybrid = {
      enable = true;
      workerUrl = "https://storage.example.test";
      originUrl = "https://native.example.test";
    };
    credentials = {
      jwtSecret = "hub-jwt";
      instanceSecretKey = "hub-instance-key";
      databaseUrl = "hub-database-url";
      hybridIngressKey = "hub-ingress-key";
      storageWorkKey = "hub-storage-key";
      routeReservationKeys = "hub-route-keys";
      domainProbeSignerManifest = "hub-probe-manifest";
    };
  };
  hybrid = evaluate hybridConfiguration;
  hybridService = builtins.head (builtins.filter (node: node.input ? service && node.input.service == "aos-hub") (builtins.attrValues hybrid.config.aos.activation.graph.nodes));
  hybridProxy = evaluate (hybridConfiguration
    // {
      hybrid = hybridConfiguration.hybrid // {uploadMode = "worker_proxy";};
    });
  hybridProxyService = builtins.head (builtins.filter (node: node.input ? service && node.input.service == "aos-hub") (builtins.attrValues hybridProxy.config.aos.activation.graph.nodes));
  hybridDeclarativeDirect = evaluate (hybridConfiguration
    // {
      credentials =
        hybridConfiguration.credentials
        // {
          directUploadProfile = "hub-direct-profile";
          directUploadGuardKey = "hub-direct-guard-key";
        };
    });
  hybridDeclarativeDirectService = builtins.head (builtins.filter (node: node.input ? service && node.input.service == "aos-hub") (builtins.attrValues hybridDeclarativeDirect.config.aos.activation.graph.nodes));
  hybridMixedDirect = evaluate (hybridConfiguration
    // {
      credentials =
        hybridConfiguration.credentials
        // {
          directUploadProfile = "hub-direct-profile";
          directUploadAcceptance = "hub-direct-acceptance";
          directUploadReviewKeys = "hub-direct-review-keys";
          directUploadGuardKey = "hub-direct-guard-key";
        };
    });
  hybridWithoutDatabase = evaluate {
    enable = true;
    hybrid.enable = true;
    credentials = {
      routeReservationKeys = "hub-route-keys";
      domainProbeSignerManifest = "hub-probe-manifest";
    };
  };
  invalid = evaluate {enable = true;};
  standaloneDeploymentId = evaluate {
    enable = true;
    deploymentId = "standalone-deployment-identity";
    credentials = {
      routeReservationKeys = "hub-route-keys";
      domainProbeSignerManifest = "hub-probe-manifest";
    };
  };
  incompleteRelease = evaluate {
    enable = true;
    deploymentId = "incomplete-release-authority";
    releaseReceiptKeyId = "hub-publication-v1";
    credentials = {
      routeReservationKeys = "hub-route-keys";
      domainProbeSignerManifest = "hub-probe-manifest";
    };
  };
  nodes = builtins.attrValues evaluated.config.aos.activation.graph.nodes;
  service = builtins.head (builtins.filter (node: node.input ? service && node.input.service == "aos-hub") nodes);
  allocations = builtins.filter (node: node.input ? path && node.input.path == "/var/lib/aos-hub") nodes;
  prerequisiteNodeIds = builtins.attrNames (lib.filterAttrs (_: node:
    (node.input ? path && node.input.path == "/var/lib/aos-hub")
    || (builtins.elemAt node.identity 3 == "network" && builtins.elemAt node.identity 4 == "ready"))
  evaluated.config.aos.activation.graph.nodes);
  credentials = builtins.filter (node: builtins.elemAt node.identity 3 == "credential" && builtins.elemAt node.identity 4 == "deliver") nodes;
  credentialViews = builtins.listToAttrs (builtins.map (view: {
      name = view.name;
      value = view;
    })
    service.input.credentials.views);
  expectedCredentialEnvironment = {
    cloudflare-api-token = "HUB_CLOUDFLARE_API_TOKEN_FILE";
    release-receipt-key = "HUB_RELEASE_RECEIPT_KEY_FILE";
    channel-receipt-key = "HUB_CHANNEL_RECEIPT_KEY_FILE";
    release-publication-keys = "HUB_RELEASE_PUBLICATION_KEYS_FILE";
    qualification-keys = "HUB_QUALIFICATION_KEYS_FILE";
  };
  expectedCredentialInstances = {
    jwt-secret = "jwtSecret";
    domain-probe-signers = "domainProbeSignerManifest";
    route-reservation-keys = "routeReservationKeys";
  };
  command = builtins.head service.input.lifecycle.start;
  assertionsPass = evaluated: builtins.all (entry: entry.assertion) evaluated.config.assertions;
  checks = {
    hubPreservesStateAccountIds = evaluated.config.aos.abilities.identity.operations.group.effects.hub.input.requested_id == 802 && evaluated.config.aos.abilities.identity.operations.principal.effects.hub.input.requested_id == 802;
    hubStableManagerIdentity = service.input.service == "aos-hub" && service.input.instance == "hub";
    hubUsesNativeService = evaluated.config.aos.services.hub.enable && service.owner == "service-management";
    hubRetainsPersistentStorage = builtins.length allocations == 1 && (builtins.head allocations).lifetime == "persistent";
    hubUsesExactPayload = (builtins.head service.input.lifecycle.start).executable.path == "${fixturePayload "aos-hub"}/bin/aos-hub";
    hubKeepsPrivateIdentity = service.input.isolation.privilege == "unprivileged" && service.input.identity.principal._type == "aos-effect-output";
    hubHasTypedCredentials = builtins.length credentials == 8 && builtins.length service.input.credentials.views == 8;
    hubKeepsConfiguredArguments = builtins.elem "127.0.0.1:18420" command.executable.arguments && builtins.elem "15" command.executable.arguments;
    hubCredentialsKeepTypedPaths = builtins.all (view: view.reference._type == "aos-effect-output" && view.reference.output == "path") service.input.credentials.views;
    hubCredentialsKeepOwners = builtins.all (name:
      credentialViews.${name}.reference.identity == ["test" "native-hub" "aos-hub" "credential" "deliver" "hub-${expectedCredentialInstances.${name}}"])
    (builtins.attrNames expectedCredentialInstances);
    hubCredentialsKeepEnvironment = builtins.all (name:
      credentialViews.${name}.environment_variable == expectedCredentialEnvironment.${name})
    (builtins.attrNames expectedCredentialEnvironment);
    hubRejectsMissingAuthority = !(assertionsPass invalid);
    hubAllowsStandaloneDeploymentId = assertionsPass standaloneDeploymentId;
    hubRejectsPartialReleaseAuthority = !(assertionsPass incompleteRelease);
    hubHybridConfigurationPasses = assertionsPass hybrid;
    hubHybridDefaultsToSignedDirect = hybridService.input.environment.variables.HUB_HYBRID_UPLOAD_MODE == "direct";
    hubHybridExplicitWorkerProxy = assertionsPass hybridProxy && hybridProxyService.input.environment.variables.HUB_HYBRID_UPLOAD_MODE == "worker_proxy";
    hubHybridDeclarativeDirectPasses =
      assertionsPass hybridDeclarativeDirect
      && builtins.length hybridDeclarativeDirectService.input.credentials.views == 9
      && builtins.any (view: view.environment_variable == "HUB_DIRECT_UPLOAD_PROFILE_FILE") hybridDeclarativeDirectService.input.credentials.views
      && builtins.any (view: view.environment_variable == "HUB_DIRECT_UPLOAD_GUARD_KEY_FILE") hybridDeclarativeDirectService.input.credentials.views;
    hubHybridRejectsMixedDirectConfig = !(assertionsPass hybridMixedDirect);
    hubHybridUsesRemoteWork =
      builtins.elem "hybrid" (builtins.head hybridService.input.lifecycle.start).executable.arguments
      && hybridService.input.environment.variables.HUB_HYBRID_WORKER_URL == "https://storage.example.test"
      && hybridService.input.environment.variables.HUB_HYBRID_ORIGIN_URL == "https://native.example.test";
    hubHybridKeepsTypedCredentials = builtins.length hybridService.input.credentials.views == 7;
    hubHybridRejectsMissingDatabase = !(assertionsPass hybridWithoutDatabase);
    hubOrdersPrerequisites = builtins.length service.dependencies >= 4;
    hubOrdersNetworkAndState = builtins.length prerequisiteNodeIds == 2 && builtins.all (id: builtins.elem id service.dependencies) prerequisiteNodeIds;
    hubKeepsReceiptsOutOfUnitDependencies = builtins.all (field: service.input.dependencies.${field} == []) ["after" "before" "requires" "wants"];
    hubRequiresStateMount = builtins.length service.input.dependencies.required_mounts == 1 && (builtins.head service.input.dependencies.required_mounts).output == "path";
  };
in
  assert builtins.all (value: value) (builtins.attrValues checks); checks
