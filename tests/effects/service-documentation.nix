##! Verifies concrete named submodule option declarations in package documentation.
{
  lib,
  pkgs,
}: let
  hasUniqueSortedPaths = options: let
    paths = builtins.map (option: option.path) options;
    uniquePaths = builtins.attrNames (builtins.listToAttrs (builtins.map (path: {
        name = builtins.toJSON path;
        value = true;
      })
      paths));
  in
    builtins.length paths
    == builtins.length uniquePaths
    && paths == builtins.sort (left: right: left < right) paths;

  optionAt = options: path: let
    matches = builtins.filter (option: option.path == path) options;
  in
    if builtins.length matches == 1
    then builtins.head matches
    else throw "Expected unique option at '${builtins.concatStringsSep "." path}', found ${builtins.toString (builtins.length matches)}";

  optionsByOwner = options: owner:
    builtins.filter (option: option.owner == owner) options;

  servicePaths = options: serviceName:
    builtins.map (option: option.path)
    (builtins.filter
      (option:
        builtins.length option.path
        >= 4
        && lib.take 3 option.path == ["aos" "services" serviceName])
      options);

  checkServicePackage = {
    package,
    owner,
    serviceName,
    expectedLeafPaths,
  }: let
    doc = package.documentation;
    options = doc.options;
    expectedFullPaths = builtins.map (leaf: ["aos" "services" serviceName] ++ leaf) expectedLeafPaths;
    actualServicePaths = servicePaths options serviceName;
    serviceOptions = builtins.map (optionAt options) expectedFullPaths;
  in
    hasUniqueSortedPaths options
    && actualServicePaths == builtins.sort (left: right: left < right) expectedFullPaths
    && builtins.all (option: option.owner == owner && option.visibility == "public") serviceOptions;

  nginxOptions = pkgs.nginx.documentation.options;
  nginxVirtualHosts = optionAt nginxOptions ["aos" "services" "nginx" "virtualHosts"];
  nginxVirtualHostFields = nginxVirtualHosts.type.value.fields;
  nginxLocationFields = nginxVirtualHostFields.locations.value.fields;
  nginxUpstreams = optionAt nginxOptions ["aos" "services" "nginx" "upstreams"];
  nginxTlsCertificate = optionAt nginxOptions ["aos" "services" "nginx" "tlsCredentials" "certificate"];
  nginxWorkerProcesses = optionAt nginxOptions ["aos" "services" "nginx" "workerProcesses"];

  # Single-declaration package-owned named submodules (never merged through
  # `mergeOptionDeclarations`) must still preserve their declaring package owner,
  # and direct submodules containing nested name-dependent maps must also extract.
  singleDeclFixture = lib.evalModules {
    inherit lib;
    modules = [];
    packageModules = [
      {
        name = "custom-service";
        module = {lib, ...}: {
          options.aos.custom.entries = lib.mkOption {
            type = lib.types.lazyAttrsOf (lib.types.submodule ({name, ...}: {
              options =
                {
                  shared = lib.mkOption {
                    type = lib.types.bool;
                    default = false;
                    description = "Generic entry flag.";
                  };
                }
                // lib.optionalAttrs (name == "primary") {
                  threads = lib.mkOption {
                    type = lib.types.ints.positive;
                    default = 4;
                    description = "Worker thread count for the primary entry.";
                  };
                };
            }));
            default = {};
          };
          options.aos.custom.container = lib.mkOption {
            type = lib.types.submodule {
              options.nested = lib.mkOption {
                type = lib.types.attrsOf (lib.types.submodule ({name, ...}: {
                  options = lib.optionalAttrs (name == "alpha") {
                    label = lib.mkOption {
                      type = lib.types.str;
                      default = "alpha";
                      description = "Alpha-specific label.";
                    };
                  };
                }));
                default = {};
              };
            };
            default = {};
          };
          config.aos.custom.entries.primary = {};
          config.aos.custom.container.nested.alpha = {};
        };
      }
    ];
  };
  singleDeclOptions =
    builtins.filter (decl: decl.path != [] && builtins.head decl.path != "_module")
    singleDeclFixture._optionDecls;
  primaryThreads = optionAt singleDeclOptions ["aos" "custom" "entries" "primary" "threads"];
  nestedAlphaLabel = optionAt singleDeclOptions ["aos" "custom" "container" "nested" "alpha" "label"];

  # Regression coverage for:
  # 1. Nested `lazyAttrsOf` inside a plain `submodule` guarded by an unset
  #    `mkIf` condition (must not force `def.condition` or `value._condition`).
  # 2. Non-lazy `attrsOf` guarded by `mkIf` referencing an option with no
  #    default or an explicit `mkIf false` per-key guard.
  # 3. Attrset submodule with nested function `imports` (e.g. merged
  #    `types.deferredModule`).
  edgeCaseFixture = lib.evalModules {
    inherit lib;
    modules = [];
    packageModules = [
      {
        name = "edge-service";
        module = {
          config,
          lib,
          ...
        }: {
          options.aos.edge.requiredFlag = lib.mkOption {
            type = lib.types.bool;
            description = "Unset required option without default.";
          };
          options.aos.edge.guardedContainer = lib.mkOption {
            type = lib.types.submodule {
              options.lazyEntries = lib.mkOption {
                type = lib.types.lazyAttrsOf (lib.types.submodule ({name, ...}: {
                  options = lib.optionalAttrs (name == "lazyItem") {
                    retries = lib.mkOption {
                      type = lib.types.ints.positive;
                      default = 3;
                      description = "Retry count inside a guarded nested lazyAttrsOf.";
                    };
                  };
                }));
                default = {};
              };
            };
            default = {};
          };
          options.aos.edge.guardedAttrs = lib.mkOption {
            type = lib.types.attrsOf (lib.types.submodule ({name, ...}: {
              options = lib.optionalAttrs (name == "guarded" || name == "inactive" || name == "active") {
                value = lib.mkOption {
                  type = lib.types.str;
                  default = "ok";
                  description = "Entry value.";
                };
              };
            }));
            default = {};
          };
          options.aos.edge.importedSubmodule = lib.mkOption {
            type = lib.types.lazyAttrsOf (lib.types.submodule {
              imports = [
                ({name, ...}: {
                  options = lib.optionalAttrs (name == "imported") {
                    mode = lib.mkOption {
                      type = lib.types.enum ["fast" "safe"];
                      default = "safe";
                      description = "Mode declared via attrset submodule imports.";
                    };
                  };
                })
              ];
            });
            default = {};
          };

          config = lib.mkMerge [
            (lib.mkIf config.aos.edge.requiredFlag {
              aos.edge.guardedContainer.lazyEntries.lazyItem = {};
              aos.edge.guardedAttrs.guarded = {};
            })
            {
              aos.edge.guardedContainer = lib.mkIf config.aos.edge.requiredFlag {
                lazyEntries.lazyItem = {};
              };
              aos.edge.guardedAttrs = {
                inactive = lib.mkIf false {};
                active = {};
              };
              aos.edge.importedSubmodule.imported = {};
            }
          ];
        };
      }
    ];
  };
  edgeCaseOptions =
    builtins.filter (decl: decl.path != [] && builtins.head decl.path != "_module")
    edgeCaseFixture._optionDecls;
  guardedLazyRetries = optionAt edgeCaseOptions ["aos" "edge" "guardedContainer" "lazyEntries" "lazyItem" "retries"];
  activeAttrValue = optionAt edgeCaseOptions ["aos" "edge" "guardedAttrs" "active" "value"];
  importedSubmoduleMode = optionAt edgeCaseOptions ["aos" "edge" "importedSubmodule" "imported" "mode"];
in {
  nginxServiceOptions = assert checkServicePackage {
    package = pkgs.nginx;
    owner = "nginx";
    serviceName = "nginx";
    expectedLeafPaths = [
      ["accessLog"]
      ["clientMaxBodySize"]
      ["extraHttpConfig"]
      ["gzip"]
      ["tlsCredentials" "certificate"]
      ["tlsCredentials" "privateKey"]
      ["upstreams"]
      ["virtualHosts"]
      ["workerConnections"]
      ["workerProcesses"]
    ];
  };
  assert nginxVirtualHosts.extensible && nginxVirtualHosts.hasDefault;
  assert nginxVirtualHosts.type.kind == "attrs-of";
  assert nginxVirtualHostFields.listen.kind == "list";
  assert nginxVirtualHostFields.listen.element
  == {
    kind = "integer";
    min = 1;
    max = 65535;
  };
  assert nginxVirtualHostFields.serverNames.kind == "list";
  assert nginxVirtualHostFields.locations.kind == "attrs-of";
  assert nginxLocationFields ? proxyPass && nginxLocationFields ? "return" && nginxLocationFields ? root && nginxLocationFields ? tryFiles;
  assert nginxVirtualHostFields.tls.kind == "submodule";
  assert nginxVirtualHostFields.tls.fields.enable == {kind = "bool";};
  assert nginxVirtualHostFields.tls.fields.protocols.kind == "list";
  assert nginxUpstreams.extensible && nginxUpstreams.type.kind == "attrs-of";
  assert nginxUpstreams.type.value.fields ? servers && nginxUpstreams.type.value.fields ? keepalive;
  assert nginxTlsCertificate.type.kind == "submodule";
  assert nginxTlsCertificate.type.fields ? encrypted && nginxTlsCertificate.type.fields ? name && nginxTlsCertificate.type.fields ? resource && nginxTlsCertificate.type.fields ? scope;
  assert nginxWorkerProcesses.type.kind == "one-of";
  assert !(builtins.hasAttr (builtins.unsafeDiscardStringContext pkgs.nginx.drvPath) (builtins.getContext pkgs.nginx.documentationArtifact.text)); true;

  dockerServiceOptions = assert checkServicePackage {
    package = pkgs.docker-engine;
    owner = "docker-engine";
    serviceName = "docker";
    expectedLeafPaths = [
      ["dataRoot"]
      ["extraOptions"]
      ["liveRestore"]
      ["storageDriver"]
    ];
  }; true;

  opensshServiceOptions = assert checkServicePackage {
    package = pkgs.openssh;
    owner = "openssh";
    serviceName = "ssh";
    expectedLeafPaths = [
      ["allowedCiphers"]
      ["allowedKexAlgorithms"]
      ["allowedMACs"]
      ["authorizedKeysCommand"]
      ["authorizedKeysFile"]
      ["banner"]
      ["kbdInteractiveAuthentication"]
      ["maxAuthTries"]
      ["passwordAuthentication"]
      ["permitRootLogin"]
      ["port"]
      ["usePAM"]
      ["x11Forwarding"]
    ];
  }; true;

  tailscaleServiceOptions = assert checkServicePackage {
    package = pkgs.tailscale;
    owner = "tailscale";
    serviceName = "tailscale";
    expectedLeafPaths = [
      ["extraArgs"]
      ["port"]
    ];
  }; true;

  chronyServiceOptions = assert checkServicePackage {
    package = pkgs.chrony;
    owner = "chrony";
    serviceName = "chrony";
    expectedLeafPaths = [
      ["allowedSubnets"]
      ["makestep"]
      ["nts" "enable"]
      ["servers"]
    ];
  }; true;

  dnsmasqServiceOptions = assert checkServicePackage {
    package = pkgs.dnsmasq;
    owner = "dnsmasq";
    serviceName = "dnsmasq";
    expectedLeafPaths = [
      ["bogusPrivate"]
      ["dhcpRanges"]
      ["domainNeeded"]
      ["extraConfig"]
      ["listenAddresses"]
      ["port"]
      ["servers"]
    ];
  }; true;

  bindServiceOptions = assert checkServicePackage {
    package = pkgs.bind;
    owner = "bind";
    serviceName = "bind";
    expectedLeafPaths = [
      ["extraConfig"]
      ["forwarders"]
      ["listenIPv4"]
      ["listenIPv6"]
      ["port"]
      ["recursion"]
    ];
  }; true;

  attestationVerifierServiceOptions = assert checkServicePackage {
    package = pkgs.aos;
    owner = "aos";
    serviceName = "attestationVerifier";
    expectedLeafPaths = [
      ["catalogFiles"]
      ["eventLog"]
      ["nonceFile"]
      ["pcr15BaselineFile"]
      ["quoteDir"]
      ["quoteIdentityFiles"]
      ["resultFile"]
    ];
  }; true;

  singleDeclAndNestedSubmoduleOwners = assert hasUniqueSortedPaths singleDeclOptions;
  assert primaryThreads.owner == "custom-service";
  assert primaryThreads.type.kind == "integer" && primaryThreads.type.min == 1;
  assert !(builtins.any (decl: decl.path == ["aos" "custom" "entries" "primary" "shared"]) singleDeclOptions);
  assert nestedAlphaLabel.owner == "custom-service";
  assert nestedAlphaLabel.type.kind == "string";
  assert builtins.length (optionsByOwner singleDeclOptions "custom-service") == 4; true;

  guardedLazyAndImportedSubmoduleEdgeCases = assert hasUniqueSortedPaths edgeCaseOptions;
  assert guardedLazyRetries.owner == "edge-service";
  assert guardedLazyRetries.type.kind == "integer" && guardedLazyRetries.type.min == 1;
  assert activeAttrValue.owner == "edge-service";
  assert activeAttrValue.type.kind == "string";
  assert !(builtins.any (decl: decl.path == ["aos" "edge" "guardedAttrs" "guarded" "value"]) edgeCaseOptions);
  assert !(builtins.any (decl: decl.path == ["aos" "edge" "guardedAttrs" "inactive" "value"]) edgeCaseOptions);
  assert importedSubmoduleMode.owner == "edge-service";
  assert importedSubmoduleMode.type.kind == "enum"; true;
}
