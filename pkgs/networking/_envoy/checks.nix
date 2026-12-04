##! Verification checks for the Envoy package and its native AOS module.
{lib}: {
  testing,
  self,
  pkgs,
}: let
  credential = name: name;
  evalConfig = settings:
    lib.evalPackageModules {
      scope = ["test" "envoy"];
      packages = [self];
      operatorModules = [{aos.envoy = settings;}];
    };
  assertionsHoldFor = result: builtins.all (value: value.assertion) result.assertions;
  bootstrapSourceFor = result: result.config.aos.abilities.configuration.operations.file.effects.envoy.input.value;
  disabledConfig = evalConfig {};
  evaluatedConfig = evalConfig {
    enable = true;
    admin.accessLog = "disabled";
    node = {
      id = "envoy-check";
      cluster = "aos-checks";
      metadata = {
        enabled = true;
        attempts = 3;
        region = "test-west";
      };
    };
    listeners.http = {
      address = "127.0.0.1";
      port = 10000;
      filterChains.http.virtualHosts.local = {
        domains = ["*"];
        routes.root = {
          cluster = "backend";
          retryCount = 2;
        };
      };
    };
    clusters.backend = {
      endpoints = [
        {
          address = "127.0.0.1";
          port = 10001;
        }
      ];
      healthChecks = [
        {
          type = "http";
          path = "/healthz";
        }
      ];
    };
    runtimeLayers.aos.values = {
      "envoy.reloadable_features.check" = true;
      "envoy.reloadable_features.count" = 2;
      "envoy.reloadable_features.label" = "native";
    };
    telemetry.statsd = {
      address = "127.0.0.1";
      port = 8125;
    };
  };
  invalidRoute = evalConfig {
    enable = true;
    listeners.http = {
      port = 10000;
      filterChains.http.virtualHosts.local.routes.root = {};
    };
  };
  invalidTls = evalConfig {
    enable = true;
    clusters.backend = {
      endpoints = [
        {
          address = "127.0.0.1";
          port = 10001;
        }
      ];
      tls.certificateCredential = "tls-certificate";
    };
  };
  invalidAdmin = evalConfig {
    enable = true;
    admin.address = "0.0.0.0";
  };
  invalidAdminLog = builtins.tryEval (builtins.deepSeq
    (evalConfig {
      enable = true;
      admin.accessLog = "stderr";
    })
    .config
    .aos
    .envoy
    true);
  validSds = evalConfig {
    enable = true;
    dynamicResources = {
      enableAds = true;
      adsCluster = "xds-control-plane";
    };
    clusters.xds-control-plane.endpoints = [
      {
        address = "127.0.0.1";
        port = 18000;
      }
    ];
    listeners.https = {
      port = 10443;
      filterChains.https = {
        tls = {
          sdsSecret = "downstream-certificate";
          validationSdsSecret = "client-ca";
          requireClientCertificate = true;
        };
        virtualHosts.local.routes.root.directResponse.status = 204;
      };
    };
  };
  validCredentialTls = evalConfig {
    enable = true;
    credentials = {
      tls-certificate.name = credential "tls-certificate";
      tls-private-key.name = credential "tls-private-key";
    };
    listeners.https = {
      port = 10443;
      filterChains.https = {
        tls = {
          certificateCredential = "tls-certificate";
          privateKeyCredential = "tls-private-key";
        };
        virtualHosts.local.routes.root.directResponse.status = 204;
      };
    };
  };
  nativeTests = import ./native-tests.nix {
    inherit lib evaluatedConfig disabledConfig validSds validCredentialTls invalidRoute invalidTls invalidAdmin invalidAdminLog;
  };
  contractHolds = builtins.all (value: value) (builtins.attrValues nativeTests);
  renderedBootstrap =
    if assertionsHoldFor evaluatedConfig
    then
      builtins.toFile "envoy-native-check.json" (
        builtins.toJSON (bootstrapSourceFor evaluatedConfig)
      )
    else throw "the Envoy native fixture has a failing assertion";
in {
  version = testing.mkVMTest {
    name = "networking-envoy-version";
    rootfsDeps = [self];
    testScript = ''
      OUTPUT=$(envoy --version 2>&1)
      case "$OUTPUT" in
        *"1.37"*)
          echo "==> envoy version: PASS"
          ;;
        *)
          echo "==> ERROR: unexpected envoy version: $OUTPUT" >&2
          exit 1
          ;;
      esac
    '';
  };

  validate-config = testing.mkVMTest {
    name = "networking-envoy-validate-config";
    rootfsDeps = [self];
    testScript = ''
      # Write a minimal Envoy config
      mkdir -p /tmp/envoy
      cat > /tmp/envoy/config.yaml << 'YAML'
      static_resources:
        listeners:
        - name: test_listener
          address:
            socket_address:
              address: 127.0.0.1
              port_value: 10000
          filter_chains:
          - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  name: local_route
                  virtual_hosts:
                  - name: local_service
                    domains: ["*"]
                    routes:
                    - match:
                        prefix: "/"
                      direct_response:
                        status: 200
                        body:
                          inline_string: "hello"
                http_filters:
                - name: envoy.filters.http.router
                  typed_config:
                    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
      YAML

      envoy --mode validate -c /tmp/envoy/config.yaml 2>&1
      case "$?" in
        0)
          echo "==> envoy validate-config: PASS"
          ;;
        *)
          echo "==> ERROR: envoy config validation failed" >&2
          exit 1
          ;;
      esac
    '';
  };

  native-config = testing.mkVMTest {
    name = "networking-envoy-native-config";
    rootfsDeps = [self renderedBootstrap pkgs.grep];
    testScript = ''
      # Systemd creates the service log directory in a fully booted system.
      mkdir -p /var/log/aos-pkg-envoy
      envoy --mode validate --config-path ${renderedBootstrap}
      ${pkgs.grep}/bin/grep -q 'envoy-check' ${renderedBootstrap}
      ${pkgs.grep}/bin/grep -q 'envoy.reloadable_features.check' ${renderedBootstrap}
      echo "==> envoy native config: PASS"
    '';
  };

  native-module-contract =
    if contractHolds
    then
      pkgs.runCommand "networking-envoy-native-module-contract" {} ''
        mkdir -p "$out"
        printf '%s\n' PASS > "$out/result"
      ''
    else throw "the Envoy native ability checks failed: ${builtins.toJSON (builtins.attrNames nativeTests)}";
}
