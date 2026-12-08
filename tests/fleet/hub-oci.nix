##! tests/fleet/hub-oci.nix -- Native Hub OCI production qualification.
##!
##! Runs the packaged native Hub behind an AOS-built TLS edge, publishes the
##! production AOS container graph, pulls it with daemonless AOS porcelain and
##! containerd/nerdctl, and exercises every container-administration CLI leaf.
##! It then converts the public registry-bound root route into an
##! instance-owned OCI route, serves `<host>/<registry-slug>/<repository>`
##! through enabled registry namespaces, binds a burned host reservation to a
##! second instance route, and deletes a registry without touching either.
{
  lib,
  mkSystem,
  pkgs,
  systems,
  containerPublicationInputs,
}: let
  fixture = import ./_native-hub-production.nix {inherit lib mkSystem pkgs;};
  fixtures = import ../vm/apm/fixtures.nix {
    inherit pkgs;
    aosPkg = pkgs.aos;
  };
  mkFixturePackage = import ./_fixture-package.nix {inherit lib pkgs;};
  fixtureTool = mkFixturePackage {
    pname = "hub-oci-container-tool";
    version = "1.0.0";
    description = "Hub OCI container install fixture";
    maintainer = "hub-oci@example.invalid";
    script = ''
      mkdir -p "$out/bin"
      printf '%s\n' \
        '#!/bin/sh' \
        'printf "hub-oci-container-tool 1.0.0\\n"' \
        > "$out/bin/hub-oci-container-tool"
      chmod 0555 "$out/bin/hub-oci-container-tool"
    '';
  };
  fixtureToolPublication = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages = {
      hub-oci-container-tool = fixtureTool;
    };
  };
  fixtureToolClosureInfo = lib.build.closureInfo {inherit pkgs;} {
    rootPaths = [
      fixtureTool
      pkgs.sqlite
      fixtureToolPublication.project
    ];
    pname = "hub-oci-fixture-tool-closure-info";
  };

  # Deterministic qualification CA. The private key is public test material,
  # never a deployment credential. The leaf is generated at VM runtime so the
  # test crosses the same file/credential interface as an operator TLS edge.
  tlsCa = pkgs.writeTextFile {
    name = "hub-oci-qualification-ca";
    destination = "/ca.crt";
    text = ''
      -----BEGIN CERTIFICATE-----
      MIIDHzCCAgegAwIBAgIEB1vNFTANBgkqhkiG9w0BAQsFADAnMSUwIwYDVQQDDBxB
      T1MgVGVzdCBVbnRydXN0ZWQgUm9vdEltYWdlMB4XDTI2MDYxODEzMjgyOFoXDTM2
      MDYxNTEzMjgyOFowJzElMCMGA1UEAwwcQU9TIFRlc3QgVW50cnVzdGVkIFJvb3RJ
      bWFnZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALnmzOy6TN0du3f9
      UPhB+QuNNNSdFsIk1q+SXyDdky1TwoqiFDhqTA8DxyirtyHCm942+lZTdiAl+CNs
      AW2e95ba9Mo6h63YlvjEI+194gs2K/4K2SQd8L2ca4kTEK/RzJvnnMbRdqNYrnBB
      4BmGdHwvwnJjvNSv8+OQosrr7g1JpOCdkvaIv0N4kC5rD6S5aIs3Pbn1EuwraPVd
      8jF97i/dve4/xEnbCkTtRZY5FKT6IMeVAJmdCGsl/s9ZGzsK+ETllFdakXYnQNq9
      3pSdIzlSjxyLr4yhOoW5S2ZipwFoaIqD5Y8M/9NUBWdtaAbwF2G0Sbstopviuzfw
      TtDInfUCAwEAAaNTMFEwHQYDVR0OBBYEFKbYs+MTbZpdos0cmveR4g3Iw049MB8G
      A1UdIwQYMBaAFKbYs+MTbZpdos0cmveR4g3Iw049MA8GA1UdEwEB/wQFMAMBAf8w
      DQYJKoZIhvcNAQELBQADggEBAKuo0WhnQaUUDV4pw7W8tSm4S/MMfxwf7IbhYbhN
      fB9QOHK4HrL5XuPtLviFe1m5tEaLT8UJxAf1MOZGtjbZrvMyM2erKJznpPYMzGuH
      L6OoBKpqy+jj9Tc2fWqJ++Cc3cYWYbqT3j64LxtKnXgVupPwou1vMoSbtQoL6B9X
      6NMDaKWEekkA9gN8gG0oQHoGJ9BuANq/6WQajWmHQSj35+BOuoBLREGCt3+boiXV
      VXmMO9a57Idz4SaiM7+PazqjUHY/TwzQt8wZ1XmnfF6m9DfnyJ2rHFoHPMo3siMZ
      Hm4HoUiqbsjn/ojh4G5jF7O52NmARcWLE+9eDRkSQ0BZdqI=
      -----END CERTIFICATE-----
    '';
  };
  tlsKey = pkgs.writeTextFile {
    name = "hub-oci-qualification-ca-key";
    destination = "/ca.key";
    text = ''
      -----BEGIN PRIVATE KEY-----
      MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQC55szsukzdHbt3
      /VD4QfkLjTTUnRbCJNavkl8g3ZMtU8KKohQ4akwPA8coq7chwpveNvpWU3YgJfgj
      bAFtnveW2vTKOoet2Jb4xCPtfeILNiv+CtkkHfC9nGuJExCv0cyb55zG0XajWK5w
      QeAZhnR8L8JyY7zUr/PjkKLK6+4NSaTgnZL2iL9DeJAuaw+kuWiLNz259RLsK2j1
      XfIxfe4v3b3uP8RJ2wpE7UWWORSk+iDHlQCZnQhrJf7PWRs7CvhE5ZRXWpF2J0Da
      vd6UnSM5Uo8ci6+MoTqFuUtmYqcBaGiKg+WPDP/TVAVnbWgG8BdhtEm7LaKb4rs3
      8E7QyJ31AgMBAAECggEATn+UcbO7SDVJV4H6YlItUQDn2Y2ZshIvK0UR8UVO4/l1
      8Oc+xZGxGzf7rYNQ2asc+Sja7X/hpfKShJaTRdA1+Rfs/MXZTAHkwhfEmgCpZhWS
      XvwCs9sGsHIwAFoyFiPvk7ep/lQtlg0Y36MZd33MizH5mCbgcij4QdPtweT9CNOj
      Ch7DBtSpxx1LkCZhhfml6sLlalG+ntreUsHSyLY5BJB6hYlDQzg/7L5dNM/Z7JUI
      XI/9Mrab0e8tVW2ueAQTULoAhKmfQgxds4iD5XYNxx6793aLvTcjvbImgkSUS52X
      //e+0cM5MVb4Rf7QEqICzymENRfWo2IVQ67SOiMrswKBgQDmwQkgXxtUaivFoPB3
      nGtqrP/gHMUb7omVMFLkdS339Hnrj5oFV+JuWL+lwdKs3K66He/7xnxHV9L39hA8
      r5iv5XkJded4JqfZ54b1Mfx6j/WAidTtLjq+41E39AJ1pNtLh5Uhl3qmmHG+zHBy
      rjfS+EPrrC4CuglcGbcfBnH/EwKBgQDOPYka2PZh9NDJx92Ijqt9YYJKUdMoTjJi
      /jAtK1NdLkEBf1Y+C7TfuKFoKptlYLlKer18D2JkdiByJ/6LmKM2G+jErE2JeokY
      N9INN9pIth/w8iFiya6gCZvRaUWwW7vKmvwPjgCBsl1iKLaM65Q1W/1wBcGysjcO
      kvsLtoKn1wKBgQCVImU3msAbCpNHowBHDb0OsMiem3l41+3rkdPA+0q+Wi8B40lz
      8pzRHGKgSmhSeD4k43xaiKmBom0i/ND5p7NS20giqST0LmeFGXHLvoai36+XZ31J
      3PryrA+tzfJY/jcM1Y+4qiIG0beRzKdQNvC1VObwxdLmyD2MXMJRNuUuKQKBgQCE
      WbcHlJ4gZKQsKWfAP5ZLouyi1vnEDtKE9oxiIECiNpGe7WGh9Y9AVtK170nD+BtQ
      cY3x9El3INtXhtTyLqTmj2iD9fLYO9uIwCG7O9GIAeBjlm7YX4cBysjEzWLcdzH/
      JhCFxuIKWTVWTbxAmNmGmJ7+aaNREs8EOkyCyr/0BwKBgQCSah2AXSkO28mhVeJG
      tFZepK3ihjEOcMDUvk7/zidiZ+4u37NCXwRw80JEOQd3WphCt9QFNdIw6Va932Jg
      nVrhhHy6v1QKrbg1jGifXUXxj3WKABR4oirec0o296PMuerpwZdeRsqfkz/w1xEE
      0aUgiWsMJ84tK4V3EWAEBVP33Q==
      -----END PRIVATE KEY-----
    '';
  };
  deliveryAttestationKey = pkgs.writeTextFile {
    name = "hub-oci-delivery-attestation-key";
    destination = "/value";
    text = "hub-oci-qualification-delivery-attestation-key-v1";
  };
  # Staged registry releases discover the Hub through its public deployment
  # identity, which the native Hub advertises only with a complete release
  # evidence authority. These seeds and keys are public test material.
  releaseEvidenceCredential = name: text:
    pkgs.writeTextFile {
      inherit name text;
      destination = "/value";
    };
  releaseEvidenceCredentials = {
    hub-oci-release-receipt-seed =
      releaseEvidenceCredential "hub-oci-release-receipt-seed"
      "DQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0=";
    hub-oci-channel-receipt-seed =
      releaseEvidenceCredential "hub-oci-channel-receipt-seed"
      "Dg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4=";
    hub-oci-release-publication-keys =
      releaseEvidenceCredential "hub-oci-release-publication-keys.json"
      (builtins.toJSON {
        "hub-oci-publication-v1" = "/RckOFqgx1tk+3jNYC+h2ZH96/drE8WO1wLqyDXp9hg=";
      });
    hub-oci-qualification-keys =
      releaseEvidenceCredential "hub-oci-qualification-keys.json"
      (builtins.toJSON {
        "hub-oci-qualification-v1" = "E5j2LG0aRXxRumpLXz29L2n8qTIWIY3ImX5Ba9F9k8o=";
      });
  };
  deliveryAttestationSigner = pkgs.writeTextFile {
    name = "hub-oci-delivery-attestation-signer";
    destination = "/bin/hub-oci-delivery-attestation-signer";
    executable = true;
    text = ''
      #!${pkgs.python3}/bin/python3
      import base64
      import hashlib
      import hmac
      import http.server
      import json
      import secrets
      import sys
      import time

      with open(sys.argv[1], "rb") as key_file:
          key = key_file.read()

      class AttestationHandler(http.server.BaseHTTPRequestHandler):
          protocol_version = "HTTP/1.1"

          def do_GET(self):
              method = self.headers.get("X-AOS-Original-Method", "")
              authority = self.headers.get("X-AOS-Original-Authority", "")
              path_and_query = self.headers.get("X-AOS-Original-URI", "")
              if (
                  method not in {"DELETE", "GET", "HEAD", "PATCH", "POST", "PUT"}
                  or authority not in {"hub:8443", "192.168.50.11:8443"}
                  or not path_and_query.startswith("/")
                  or "\r" in path_and_query
                  or "\n" in path_and_query
              ):
                  self.send_error(400)
                  return

              now = int(time.time())
              assertion = {
                  "version": 1,
                  "issued_at": now,
                  "expires_at": now + 15,
                  "nonce": secrets.token_urlsafe(18),
                  "route_id": "hub-oci-tls-edge",
                  "route_configuration_digest": "0" * 64,
                  "method": method,
                  "authority": authority,
                  "path_and_query": path_and_query,
                  "transport": {"scheme": "https", "ingress_kind": "layer7"},
                  "access": {"kind": "none"},
              }
              payload = json.dumps(
                  assertion, separators=(",", ":"), sort_keys=True
              ).encode()
              encoded_payload = base64.urlsafe_b64encode(payload).rstrip(b"=")
              signature = hmac.new(key, encoded_payload, hashlib.sha256).digest()
              compact = (
                  encoded_payload.decode()
                  + "."
                  + base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
              )

              self.send_response(204)
              self.send_header("X-AOS-Delivery-Attestation", compact)
              self.send_header("Content-Length", "0")
              self.end_headers()

          def log_message(self, format, *args):
              pass

      server = http.server.ThreadingHTTPServer(
          ("127.0.0.1", 18443), AttestationHandler
      )
      server.daemon_threads = True
      server.serve_forever()
    '';
  };
  tlsSetup = pkgs.writeShellScriptBin "hub-oci-tls-setup" ''
    set -euo pipefail
    install -d -m 0750 -o root -g nginx /run/aos-hub-tls
    install -d -m 0700 -o nginx -g nginx \
      /run/aos-hub-tls/client-body \
      /run/aos-hub-tls/proxy \
      /run/aos-hub-tls/fastcgi \
      /run/aos-hub-tls/uwsgi \
      /run/aos-hub-tls/scgi
    install -m 0600 "$CREDENTIALS_DIRECTORY/ca-key" /run/aos-hub-tls/server.key
    ${pkgs.openssl}/bin/openssl req -new \
      -key /run/aos-hub-tls/server.key \
      -subj /CN=hub \
      -out /run/aos-hub-tls/server.csr
    printf '%s\n' \
      'subjectAltName=DNS:hub,IP:192.168.50.11' \
      'basicConstraints=critical,CA:FALSE' \
      'keyUsage=critical,digitalSignature,keyEncipherment' \
      'extendedKeyUsage=serverAuth' \
      > /run/aos-hub-tls/server.ext
    ${pkgs.openssl}/bin/openssl x509 -req -sha256 -days 3650 \
      -in /run/aos-hub-tls/server.csr \
      -CA "$CREDENTIALS_DIRECTORY/ca-cert" \
      -CAkey "$CREDENTIALS_DIRECTORY/ca-key" \
      -set_serial 8420 \
      -extfile /run/aos-hub-tls/server.ext \
      -out /run/aos-hub-tls/server.crt
  '';
  nginxConfig = pkgs.writeTextFile {
    name = "hub-oci-nginx.conf";
    destination = "/nginx.conf";
    text = ''
      daemon off;
      pid /run/aos-hub-tls/nginx.pid;
      error_log stderr info;
      events {}
      http {
        access_log /run/aos-hub-tls/access.log;
        client_body_temp_path /run/aos-hub-tls/client-body;
        proxy_temp_path /run/aos-hub-tls/proxy;
        fastcgi_temp_path /run/aos-hub-tls/fastcgi;
        uwsgi_temp_path /run/aos-hub-tls/uwsgi;
        scgi_temp_path /run/aos-hub-tls/scgi;
        client_max_body_size 2g;
        server {
          listen 8443 ssl;
          server_name hub 192.168.50.11;
          ssl_certificate /run/aos-hub-tls/server.crt;
          ssl_certificate_key /run/aos-hub-tls/server.key;

          location = /_aos_ingress_attestation {
            internal;
            proxy_pass http://127.0.0.1:18443/sign;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_set_header X-AOS-Original-Method $request_method;
            proxy_set_header X-AOS-Original-Authority $http_host;
            proxy_set_header X-AOS-Original-URI $request_uri;
          }

          # Health belongs to the native control origin. Keep the client-facing
          # TLS check, but send the exact configured authority to Hub.
          location = /healthz {
            proxy_pass http://127.0.0.1:8420;
            proxy_http_version 1.1;
            proxy_set_header Host hub:8420;
            proxy_set_header X-AOS-Delivery-Attestation "";
          }

          location / {
            auth_request /_aos_ingress_attestation;
            auth_request_set $delivery_attestation $upstream_http_x_aos_delivery_attestation;
            proxy_pass http://127.0.0.1:8420;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header X-AOS-Delivery-Attestation $delivery_attestation;
            proxy_request_buffering off;
            proxy_buffering off;
          }
        }
      }
    '';
  };

  containerdPath = lib.concatStringsSep ":" [
    "${pkgs.containerd}/bin"
    "${pkgs.runc}/sbin"
    "${pkgs.coreutils}/bin"
    "${pkgs.kmod}/bin"
    "${pkgs.kmod}/sbin"
  ];
  pkiHostConfiguration = pkgs.writeTextFile {
    name = "aos-hub-oci-pki-host-configuration.nix";
    text = ''
      {...}: {
        aos.security.pki.certificateFiles = [${builtins.toJSON "${tlsCa}/ca.crt"}];
      }
    '';
  };
  certificateAdmission = {
    aos.activation.stages.host.configuration = [(builtins.toString pkiHostConfiguration)];
    aos.packages.hub-oci-qualification-ca = {
      package = tlsCa;
      bundle = true;
    };
  };
  consumerSystem = mkSystem [
    ../../systems/server-test.nix
    certificateAdmission
    {
      environment.systemPackages = [
        pkgs.aos
        pkgs.curl
        pkgs.jq
        pkgs.nerdctl
      ];
      aos.security.pki.certificateFiles = ["${tlsCa}/ca.crt"];
      # The transfer service must unpack into the snapshotter selected by
      # nerdctl; its default unpack configuration only covers overlayfs.
      environment.etc."aos-container-runtime-test.toml".text = ''
        version = 3
        [[plugins."io.containerd.transfer.v1.local".unpack_config]]
        platform = "linux"
        snapshotter = "native"
      '';
      systemd.services.aos-container-runtime-test = {
        description = "AOS OCI qualification container runtime";
        wantedBy = ["multi-user.target"];
        after = ["local-fs.target"];
        serviceConfig = {
          Type = "notify";
          ExecStart =
            "${pkgs.containerd}/bin/containerd"
            + " --config /etc/aos-container-runtime-test.toml"
            + " --address /run/aos-containerd/containerd.sock"
            + " --root /var/lib/aos-containerd"
            + " --state /run/aos-containerd";
          Environment = ["PATH=${containerdPath}"];
          Delegate = true;
          KillMode = "process";
          Restart = "on-failure";
          RestartSec = "1s";
          StateDirectory = "aos-containerd";
          RuntimeDirectory = "aos-containerd";
        };
      };
    }
  ];

  hubOciHostConfiguration = pkgs.writeTextFile {
    name = "aos-hub-oci-host-configuration.nix";
    text = ''
      {config, ...}: {
        aos.networkPolicy.allowedTCP = [8443];
        aos.abilities.identity.operations = {
          group.effects.hub-oci-nginx.input = {
            name = "nginx";
            requested_id = 803;
          };
          principal.effects.hub-oci-nginx.input = {
            name = "nginx";
            requested_id = 803;
            primary_group = config.aos.abilities.identity.operations.group.effects.hub-oci-nginx.outputs.name;
            home_directory = "/var/lib/nginx";
            login_access = "disabled";
            description = "Nginx TLS edge";
            supplementary_groups = [];
          };
        };
        aos.registry-hub = {
          deploymentId = "hub-oci-qualification-v1";
          releaseReceiptKeyId = "hub-oci-release-receipt-v1";
          channelReceiptKeyId = "hub-oci-channel-receipt-v1";
          credentials = {
            deliveryAttestationKey = "hub-oci-delivery-attestation-key";
            releaseReceiptKey = "hub-oci-release-receipt-seed";
            channelReceiptKey = "hub-oci-channel-receipt-seed";
            releasePublicationKeys = "hub-oci-release-publication-keys";
            qualificationKeys = "hub-oci-qualification-keys";
          };
        };
        aos.services.hub.environment.variables = {
          HUB_OCI_PULL_ENABLED = "true";
          HUB_OCI_PUSH_ENABLED = "true";
          HUB_OCI_VERIFIED_PUBLICATION_ENABLED = "true";
          HUB_OCI_ADMINISTRATION_ENABLED = "true";
          HUB_OCI_GC_ENABLED = "true";
        };
      }
    '';
  };

  hubOciModule = {
    imports = [certificateAdmission];
    aos.activation.stages.host.configuration = [(builtins.toString hubOciHostConfiguration)];
    # The provider-inventory assertion reads the Hub's durable generation
    # checkpoints directly; the packaged sqlite shell is an AOS-built tool.
    environment.systemPackages = [pkgs.sqlite];
    aos.security.pki.certificateFiles = ["${tlsCa}/ca.crt"];
    environment.etc."tmpfiles.d/hub-oci-delivery-attestation.conf".text = ''
      C /run/credentials/@system/hub-oci-delivery-attestation-key 0600 root root - ${deliveryAttestationKey}/value
    '';
    environment.etc."tmpfiles.d/hub-oci-release-evidence.conf".text = lib.concatStrings (lib.mapAttrsToList (name: credential: ''
        C /run/credentials/@system/${name} 0600 root root - ${credential}/value
      '')
      releaseEvidenceCredentials);
    aos.users.users.nginx = {
      uid = 803;
      group = "nginx";
      home = "/var/lib/nginx";
      shell = "/sbin/nologin";
      description = "Nginx TLS edge";
      extraGroups = [];
    };
    aos.users.groups.nginx = {
      gid = 803;
      members = [];
    };
    systemd.services.aos-hub-oci-attestation = {
      description = "Authenticated TLS transport evidence for native Hub";
      wantedBy = ["multi-user.target"];
      after = ["network.target"];
      serviceConfig = {
        Type = "simple";
        LoadCredential = [
          "delivery-attestation-key:${deliveryAttestationKey}/value"
        ];
        ExecStart =
          "${deliveryAttestationSigner}/bin/hub-oci-delivery-attestation-signer"
          + " /run/credentials/aos-hub-oci-attestation.service/delivery-attestation-key";
        Restart = "on-failure";
        User = "nginx";
        Group = "nginx";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = ["AF_INET" "AF_UNIX"];
      };
    };
    systemd.services.aos-hub-oci-tls = {
      description = "TLS edge for native Hub OCI qualification";
      wantedBy = ["multi-user.target"];
      after = ["aos-hub.service" "aos-hub-oci-attestation.service"];
      requires = ["aos-hub.service" "aos-hub-oci-attestation.service"];
      serviceConfig = {
        Type = "simple";
        LoadCredential = [
          "ca-cert:${tlsCa}/ca.crt"
          "ca-key:${tlsKey}/ca.key"
        ];
        ExecStartPre = "${tlsSetup}/bin/hub-oci-tls-setup";
        ExecStart = "${pkgs.nginx}/bin/nginx -c ${nginxConfig}/nginx.conf";
        Restart = "on-failure";
        RuntimeDirectory = "aos-hub-tls";
      };
    };
  };
  publisherPkiModule = {
    imports = [certificateAdmission];
    aos.security.pki.certificateFiles = ["${tlsCa}/ca.crt"];
  };

  address = "/run/aos-containerd/containerd.sock";
  nerdctl =
    "DOCKER_CONFIG=/var/lib/aos-containerd/nerdctl-config"
    + " ${pkgs.nerdctl}/bin/nerdctl"
    + " --address ${address}"
    + " --namespace aos-hub-oci"
    + " --snapshotter native";
in {
  name = "hub-oci";
  timeout = 5400;
  bootTimeout = 900;
  systemReadyTimeout = 300;

  machines = {
    hub = {
      system = fixture.hubSystem;
      extraModules = [hubOciModule];
      memoryMiB = 4096;
      varSizeMiB = 12288;
    };
    publisher = {
      system = fixture.publisherSystem;
      extraModules = [publisherPkiModule];
      extraClosures = [pkgs.aos.apr pkgs.gawk];
      hostStoreMount = true;
      memoryMiB = 3072;
      varSizeMiB = 8192;
    };
    consumer = {
      system = consumerSystem;
      hostStoreMount = true;
      extraClosures =
        (lib.remove pkgs.coreutils fixtures.commonDeps)
        ++ [
          pkgs.aos.apr
          pkgs.python3
        ];
      memoryMiB = 4096;
      varSizeMiB = 12288;
    };
  };

  testScript =
    # python
    ''
      AOS_PKG = ${builtins.toJSON (toString pkgs.aos)}
      AOS_VERSION = ${builtins.toJSON pkgs.aos.version}
      APR_PKG = ${builtins.toJSON (toString pkgs.aos.apr)}
      AOS_HUB_PKG = ${builtins.toJSON (toString pkgs.aos-hub)}
      CONTAINERD_PKG = ${builtins.toJSON (toString pkgs.containerd)}
      COREUTILS_PKG = ${builtins.toJSON (toString pkgs.coreutils)}
      CURL_PKG = ${builtins.toJSON (toString pkgs.curl)}
      GAWK_PKG = ${builtins.toJSON (toString pkgs.gawk)}
      GIT_PKG = ${builtins.toJSON (toString pkgs.git)}
      GREP_PKG = ${builtins.toJSON (toString pkgs.grep)}
      JQ_PKG = ${builtins.toJSON (toString pkgs.jq)}
      NERDCTL_PKG = ${builtins.toJSON (toString pkgs.nerdctl)}
      NERDCTL = ${builtins.toJSON nerdctl}
      NIX_PKG = ${builtins.toJSON (toString pkgs.nix)}
      OPENSSH_PKG = ${builtins.toJSON (toString pkgs.openssh)}
      PYTHON3_PKG = ${builtins.toJSON (toString pkgs.python3)}
      RUNC_PKG = ${builtins.toJSON (toString pkgs.runc)}
      SQLITE_PKG = ${builtins.toJSON (toString pkgs.sqlite)}
      SYSTEMD_PKG = ${builtins.toJSON (toString pkgs.systemd)}
      UTIL_LINUX_PKG = ${builtins.toJSON (toString pkgs.util-linux)}
      PUBLICATION_INPUTS_BASENAME = ${builtins.toJSON (baseNameOf containerPublicationInputs)}
      PROBE_PUBLIC_KEY = ${builtins.toJSON fixture.probePublicKey}
      FIXTURE_TOOL_CLOSURE_INFO = ${builtins.toJSON (toString fixtureToolClosureInfo)}
      FIXTURE_TOOL_PROJECT = ${builtins.toJSON (toString fixtureToolPublication.project)}
      FIXTURE_TOOL = ${builtins.toJSON (toString fixtureTool)}
      FIXTURES_SETUP_PREAMBLE = ${builtins.toJSON fixtures.setupPreamble}
      HUB_OCI_LIB = ${builtins.toJSON "${./_hub_oci}"}
    ''
    + builtins.readFile ./_hub-oci.py;
}
