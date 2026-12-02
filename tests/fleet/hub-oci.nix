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
  fixtureTool = pkgs.mkDerivation {
    pname = "hub-oci-container-tool";
    version = "1.0.0";
    src = null;
    buildDeps = [pkgs.bash pkgs.coreutils];
    runtimeDeps = [pkgs.bash];
    platformSupport = {
      build = [{os = ["linux"];}];
      host = [{os = ["linux"];}];
      target = [];
      role = "public-package";
    };
    meta = {
      description = "Hub OCI container install fixture";
      license = "MIT";
      maintainers = ["hub-oci@example.invalid"];
    };
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          printf '%s\n' \
            '#!${pkgs.bash}/bin/bash' \
            'printf "hub-oci-container-tool 1.0.0\\n"' \
            > "$out/bin/hub-oci-container-tool"
          chmod 0555 "$out/bin/hub-oci-container-tool"
        '';
      }
    ];
  };
  fixturePublication = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages.hub-oci-container-tool = fixtureTool;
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
  pkiHostModule = pkgs.writeTextFile {
    name = "hub-oci-pki-configuration";
    destination = "/module.nix";
    text = "{...}: builtins.fromJSON ${builtins.toJSON (builtins.toJSON {
      aos.security.pki.certificateFiles = ["${tlsCa}/ca.crt"];
    })}";
  };
  certificateAdmission = {
    aos.packages.hub-oci-qualification-ca = {
      package = tlsCa;
      bundle = true;
    };
    aos.security.pki.certificateFiles = ["${tlsCa}/ca.crt"];
    aos.activation.stages.host.configuration = ["${pkiHostModule}/module.nix"];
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

  hubOciRuntimeConfiguration = {
    aos.networkPolicy.allowedTCP = [8443];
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
  };
  hubOciHostModule = pkgs.writeTextFile {
    name = "hub-oci-runtime-configuration";
    destination = "/module.nix";
    text = "{...}: builtins.fromJSON ${builtins.toJSON (builtins.toJSON hubOciRuntimeConfiguration)}";
  };

  hubOciModule = {
    imports = [certificateAdmission hubOciRuntimeConfiguration];
    aos.firewall.allowedTCP = [8443];
    # The provider-inventory assertion reads the Hub's durable generation
    # checkpoints directly; the packaged sqlite shell is an AOS-built tool.
    environment.systemPackages = [pkgs.sqlite];
    aos.activation.stages.host.configuration = ["${hubOciHostModule}/module.nix"];
    environment.etc."tmpfiles.d/hub-oci-delivery-attestation.conf".text = ''
      C /run/credentials/@system/hub-oci-delivery-attestation-key 0600 root root - ${deliveryAttestationKey}/value
    '';
    environment.etc."tmpfiles.d/hub-oci-release-evidence.conf".text = lib.concatStrings (lib.mapAttrsToList (name: credential: ''
        C /run/credentials/@system/${name} 0600 root root - ${credential}/value
      '')
      releaseEvidenceCredentials);
    systemd.services.aos-hub-oci-attestation = {
      description = "Authenticated TLS transport evidence for native Hub";
      wantedBy = ["multi-user.target"];
      after = ["aos-activate.service" "network.target"];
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
      after = ["aos-activate.service" "aos-hub.service" "aos-hub-oci-attestation.service"];
      requires = ["aos-hub-oci-attestation.service"];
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

  hubSystem = fixture.hubSystem.extendModules {
    modules = [hubOciModule];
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
      system = hubSystem;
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
      extraClosures =
        (lib.remove pkgs.coreutils fixtures.commonDeps)
        ++ [
          fixtureTool
          fixturePublication.project
          pkgs.aos.apr
          pkgs.python3
        ];
      memoryMiB = 4096;
      varSizeMiB = 12288;
    };
  };

  testScript = ''
    import json
    import shlex
    import textwrap

    AOS = "${pkgs.aos}/bin/aos"
    APR = "${pkgs.aos.apr}/bin/apr"
    CURL = (
        "${pkgs.curl}/bin/curl"
        " --cacert /etc/ssl/certs/ca-certificates.crt"
    )
    JQ = "${pkgs.jq}/bin/jq"
    MOUNT = "${pkgs.util-linux}/bin/mount"
    HUB = "http://hub:8420"
    OCI = "https://hub:8443"
    PRIVATE_OCI = "https://192.168.50.11:8443"
    PUBLICATION_INPUTS = "/run/aos-host-store/${baseNameOf containerPublicationInputs}"
    LAYOUT = f"{PUBLICATION_INPUTS}/oci-layout"
    DELIVERY_LAYOUT = "/var/tmp/container-delivery-layout"

    def hub_command(subcommand, token, mutation=""):
        suffix = f" {mutation}" if mutation else ""
        return (
            f"{AOS} --json --progress off --color never hub {subcommand} "
            f"--hub {shlex.quote(HUB)} --token {shlex.quote(token)}{suffix}"
        )

    def reviewed(
        machine,
        label,
        action_path,
        plan_args,
        token,
        apply_args="",
        timeout=180,
    ):
        planned = json.loads(machine.succeed(
            hub_command(
                f"{action_path} plan {plan_args}",
                token,
                f"--idempotency-key {shlex.quote(label + '-plan')}",
            ),
            timeout=timeout,
        ))
        plan = planned["data"]["plan"]
        assert plan["effects"], plan
        apply_flags = [
            "--plan-id", shlex.quote(plan["plan_id"]),
            "--confirm-hash", shlex.quote(plan["confirmation_hash"]),
            "--yes --idempotency-key", shlex.quote(label + "-apply"),
        ]
        if apply_args:
            apply_flags.append(apply_args)
        return json.loads(machine.succeed(
            hub_command(
                f"{action_path} apply",
                token,
                " ".join(apply_flags),
            ),
            timeout=timeout,
        ))

    def reviewed_control(machine, label, plan_command, apply_command, token, timeout=180):
        planned = json.loads(machine.succeed(
            hub_command(
                plan_command,
                token,
                f"--idempotency-key {shlex.quote(label + '-plan')}",
            ),
            timeout=timeout,
        ))
        plan = planned["data"]["plan"]
        assert plan["effects"], plan
        return json.loads(machine.succeed(
            hub_command(
                apply_command,
                token,
                " ".join([
                    "--plan-id", shlex.quote(plan["plan_id"]),
                    "--confirm-hash", shlex.quote(plan["confirmation_hash"]),
                    "--yes --idempotency-key", shlex.quote(label + "-apply"),
                ]),
            ),
            timeout=timeout,
        ))

    # The fleet image and generated identity are part of this qualification,
    # not host conveniences. The TLS client must trust only the normal AOS PKI
    # bundle, and all three guests must receive their runtime fleet identity.
    for machine, expected_name in (
        (hub, "hub"),
        (publisher, "publisher"),
        (consumer, "consumer"),
    ):
        assert machine.succeed("cat /etc/hostname").strip() == expected_name
        machine.succeed(f"grep -F ' {expected_name}' /etc/hosts")
        machine.succeed("test -L /etc/resolv.conf && test -s /etc/resolv.conf")
        machine.succeed("grep -q 'BEGIN CERTIFICATE' /etc/ssl/certs/ca-certificates.crt")

    hub.wait_for_unit("aos-hub.service", timeout=120)
    try:
        hub.wait_for_unit("aos-hub-oci-tls.service", timeout=120)
    except Exception as error:
        diagnostics = hub.succeed(textwrap.dedent("""
            systemctl --no-pager --full status aos-hub-oci-tls.service || true
            journalctl --no-pager -u aos-hub-oci-tls.service -n 100 || true
        """))
        raise AssertionError((error, diagnostics)) from error
    hub.wait_until_succeeds(f"{CURL} -fsS {HUB}/healthz", timeout=120)
    publisher.wait_until_succeeds(f"{CURL} -fsS {OCI}/healthz", timeout=120)
    consumer.succeed(f"{CURL} -fsS {OCI}/healthz")
    consumer.fail(
        "${pkgs.curl}/bin/curl --cacert /dev/null "
        f"-fsS {OCI}/healthz"
    )

    # Initialize the real packaged service as its service identity with its
    # sole SQLite writer stopped. No seed state or direct database edits exist.
    hub.succeed(textwrap.dedent("""
        set -eu
        systemctl stop aos-hub.service
        printf '%s\n' 'fleet-root-password' | \
          ${pkgs.systemd}/bin/systemd-run --pipe --wait --collect \
            --uid=aos-hub --gid=aos-hub \
            ${pkgs.aos-hub}/bin/aos-hub --root /var/lib/aos-hub init \
              --root-email fleet-root@example.test --root-password-stdin
        install -d -o aos-hub -g aos-hub -m 0750 \
          /var/lib/aos-hub/storage/public \
          /var/lib/aos-hub/storage/private
        systemctl start aos-hub.service aos-hub-oci-tls.service
    """), timeout=180)
    hub.wait_until_succeeds(f"{CURL} -fsS {HUB}/healthz", timeout=120)

    def browser_session_token():
        token = hub.succeed(textwrap.dedent(f"""
            set -eu
            headers=/tmp/hub-oci-login.headers
            page=/tmp/hub-oci-console.html
            {CURL} -sS -D "$headers" -o /dev/null -X POST \
              --data-urlencode 'email=fleet-root@example.test' \
              --data-urlencode 'password=fleet-root-password' \
              {HUB}/login/password
            cookie=$(sed -n 's/^set-cookie: \\([^;]*\\).*/\\1/ip' "$headers" | head -n1)
            test -n "$cookie"
            {CURL} -sS -H "Cookie: $cookie" {HUB}/-/instance > "$page"
            csrf=$(sed -n 's/.*name="aos-session-csrf" content="\\([^"]*\\)".*/\\1/p' "$page" | head -n1)
            test -n "$csrf"
            {CURL} -fsS -X POST \
              -H "Cookie: $cookie" \
              -H 'Origin: {HUB}' \
              -H "x-aos-csrf: $csrf" \
              -H 'x-aos-console-route: /-/instance' \
              {HUB}/-/auth/session-token | {JQ} -er .accessToken
        """), timeout=120).strip()
        assert token.startswith("ey"), "browser session did not mint a JWT"
        return token

    token = browser_session_token()

    # The publisher alone sees the host-built production artifact. Consumers
    # can acquire it only through the Hub Distribution route.
    publisher.succeed(textwrap.dedent(f"""
        set -eu
        mkdir -p /run/aos-host-store
        {MOUNT} -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,ro \
          aos-host-store /run/aos-host-store
        test -f {LAYOUT}/oci-layout
        test -f {LAYOUT}/index.json
        test -d {LAYOUT}/blobs/sha256
        test -f {PUBLICATION_INPUTS}/oci-layout/oci-layout
        test -f {PUBLICATION_INPUTS}/image.oci.tar
        test -f {PUBLICATION_INPUTS}/evidence-layout/oci-layout
        test -f {PUBLICATION_INPUTS}/evidence.oci.tar
        test -f {PUBLICATION_INPUTS}/signature-input.json
        test -f {PUBLICATION_INPUTS}/signing-request.json
        test -f {PUBLICATION_INPUTS}/publication-roots.json
        test -f {PUBLICATION_INPUTS}/EXTERNAL-SIGNING-REQUIRED
    """), timeout=120)
    consumer.fail(f"test -e /nix/store/${baseNameOf containerPublicationInputs}")

    # Generate real APR signing identities before the registries establish
    # their trust roots. These test keys also drive the external container
    # finalizer once the production publication-input bundle is available.
    public_trust = publisher.succeed(textwrap.dedent(f"""
        set -eu
        export HOME=/var/lib/aos-oci-publisher USER=publisher
        mkdir -p "$HOME"
        output=$({APR} keys generate initial --registry containers 2>&1)
        printf '%s\n' "$output" >&2
        printf '%s\n' "$output" | ${pkgs.gawk}/bin/awk '/Public key:/ {{print $NF; exit}}'
    """), timeout=120).strip()
    private_trust = publisher.succeed(textwrap.dedent(f"""
        set -eu
        export HOME=/var/lib/aos-oci-publisher USER=publisher
        output=$({APR} keys generate initial --registry containers-private 2>&1)
        printf '%s\n' "$output" >&2
        printf '%s\n' "$output" | ${pkgs.gawk}/bin/awk '/Public key:/ {{print $NF; exit}}'
    """), timeout=120).strip()
    assert public_trust.startswith("containers:Ed25519:"), public_trust
    assert private_trust.startswith("containers-private:Ed25519:"), private_trust

    # Production Nix stops at private-key-free publication inputs. A
    # qualification-only external key signs the exact emitted PAE at runtime;
    # AOS then verifies that SSHSIG and atomically assembles the final bundle.
    finalized = json.loads(publisher.succeed(textwrap.dedent(f"""
        set -euo pipefail
        export HOME=/var/lib/aos-oci-publisher USER=publisher
        export PATH=${pkgs.git}/bin:${pkgs.openssh}/bin:$PATH
        mkdir -p "$HOME"
        key="$HOME/.config/apm/keys/containers-initial.key"
        test -f "$key"
        rm -rf /var/tmp/container-final /var/tmp/container-publication-surface
        rm -f /var/tmp/container-signature.pae /var/tmp/container-signature.pae.sig
        {AOS} --json --progress off --color never container prepare-signature \
          {PUBLICATION_INPUTS} --output /var/tmp/container-signature.pae
        ${pkgs.openssh}/bin/ssh-keygen -Y sign -f "$key" \
          -n aos-container-signature-dsse-v1 \
          /var/tmp/container-signature.pae
        {AOS} --json --progress off --color never container finalize-signature \
          {PUBLICATION_INPUTS} \
          --signer {shlex.quote(public_trust)} \
          --signature /var/tmp/container-signature.pae.sig \
          --output /var/tmp/container-final
    """), timeout=900).splitlines()[-1])
    assert finalized["verification"] == "verified-external-sshsig", finalized
    signed_release = finalized["release_identity"]
    signed_root = finalized["index_digest"]
    assert signed_root.startswith("sha256:"), finalized
    signed_root_hex = signed_root.removeprefix("sha256:")
    publisher.succeed(textwrap.dedent(f"""
        set -eu
        ${pkgs.coreutils}/bin/rm -rf {DELIVERY_LAYOUT}
        ${pkgs.coreutils}/bin/cp -a {LAYOUT} {DELIVERY_LAYOUT}
        test -f {DELIVERY_LAYOUT}/blobs/sha256/{signed_root_hex}
        ${pkgs.coreutils}/bin/cp \
          {DELIVERY_LAYOUT}/blobs/sha256/{signed_root_hex} \
          {DELIVERY_LAYOUT}/index.json
    """), timeout=120)
    publisher.fail(
        f"{AOS} --json --progress off --color never container finalize-signature "
        f"{PUBLICATION_INPUTS} --signer {shlex.quote(public_trust)} "
        "--signature /var/tmp/container-signature.pae.sig "
        "--output /var/tmp/container-final"
    )

    # The verified container sidecar crosses the ordinary signed APR release
    # and managed Hub publication boundary before the OCI tag is committed.
    # Prepare the authoring registry now; its release is staged once the Hub
    # registry and its acknowledged OCI route exist.
    publisher.succeed(textwrap.dedent(f"""
        set -euo pipefail
        export HOME=/var/lib/aos-oci-publisher USER=publisher
        export PATH=${pkgs.git}/bin:${pkgs.nix}/bin:$PATH
        export NIX_REMOTE=""
        export NIX_CONF_DIR="$HOME/.config/nix"
        mkdir -p "$NIX_CONF_DIR"
        printf '%s\n' \
          'experimental-features = nix-command' \
          'sandbox = false' \
          'build-users-group =' \
          > "$NIX_CONF_DIR/nix.conf"
        git config --global user.name 'OCI Qualification Publisher'
        git config --global user.email 'oci-publisher@example.test'
        key="$HOME/.config/apm/keys/containers-initial.key"
        package_version=$(${pkgs.jq}/bin/jq -er \
          .identity.packageVersion \
          /var/tmp/container-final/container-release.json)
        test "$package_version" = "${pkgs.aos.version}"
        {APR} add "file://$HOME/.local/share/apm/registries/containers" \
          --name containers --no-clone --trust-key {shlex.quote(public_trust)}
        {APR} keys register initial --registry containers --key "$key"
        {APR} create containers --trust-key {shlex.quote(public_trust)} \
          --trust-key-id initial --key-id initial
    """), timeout=900)

    reviewed(
        publisher,
        "oci-org-create",
        "org create",
        "--slug acme --display-name 'Acme OCI qualification'",
        token,
    )
    org = json.loads(
        publisher.succeed(hub_command("org show acme", token))
    )["data"]["organization"]
    org_scope = org["stable_id"]
    reviewed(
        publisher,
        "oci-public-network-grant",
        "network-policy grant",
        f"instance:public --consumer-scope {shlex.quote(org_scope)}",
        token,
    )
    reviewed(
        publisher,
        "oci-instance-binding-grant",
        "binding grant",
        f"instance:default --consumer-scope {shlex.quote(org_scope)}",
        token,
    )
    reviewed(
        publisher,
        "oci-public-domain-create",
        "domain add",
        "hub --org acme",
        token,
    )

    reviewed_control(
        publisher,
        "oci-controller-account",
        "org service-account create plan acme oci-controller",
        "org service-account create apply",
        token,
    )
    reviewed_control(
        publisher,
        "oci-controller-membership",
        "org member set-role plan --principal-kind service_account "
        f"--principal acme/oci-controller --scope {shlex.quote(org_scope)} "
        "--role owner --if-version absent",
        "org member set-role apply",
        token,
    )
    controller_token_response = reviewed_control(
        publisher,
        "oci-controller-token",
        f"access-token issue plan {shlex.quote(org_scope)} "
        "--owner service_account:acme/oci-controller "
        "--permission endpoint.read --permission endpoint.manage "
        "--ttl-secs 3600 --comment 'OCI topology controller'",
        "access-token issue apply",
        token,
    )
    controller_secret = controller_token_response["data"]["result"]["secret"]
    controller_grant = json.loads(publisher.succeed(
        f"{CURL} -fsS -X POST "
        "-H 'Content-Type: application/x-www-form-urlencoded' "
        f"-H 'Authorization: Bearer {controller_secret}' "
        "--data-urlencode "
        "'grant_type=urn:aos:params:oauth:grant-type:provisioning-token' "
        f"{HUB}/oauth2/token"
    ))
    controller_token = controller_grant["access_token"]

    client_token_response = reviewed_control(
        publisher,
        "oci-client-token",
        f"access-token issue plan {shlex.quote(org_scope)} "
        "--owner service_account:acme/oci-controller "
        "--permission read --permission publish --ttl-secs 3600 "
        "--comment 'OCI standard client'",
        "access-token issue apply",
        token,
    )
    client_secret = client_token_response["data"]["result"]["secret"]
    assert client_secret.startswith("aos_"), client_token_response

    def prepare_registry(slug, visibility, prefix, trust):
        reviewed(
            publisher,
            f"{slug}-registry-create",
            "registry create",
            f"--org acme --name {slug} --visibility {visibility} "
            f"--trust-key {shlex.quote(trust)}",
            token,
        )
        reviewed(
            publisher,
            f"{slug}-placement-create",
            "placement add",
            f"registry:acme/{slug} primary --binding instance-default "
            f"--prefix {prefix} --kind complete --desired-state active --read enabled",
            token,
        )
        placement = json.loads(publisher.succeed(
            hub_command(f"placement show registry:acme/{slug} primary", token)
        ))["data"]["placement"]
        reviewed(
            publisher,
            f"{slug}-placement-scan",
            "placement scan",
            f"registry:acme/{slug} primary "
            f"--if-version {shlex.quote(placement['resource_version'])}",
            token,
            apply_args="--wait --timeout 2m",
            timeout=240,
        )
        placement = json.loads(publisher.succeed(
            hub_command(f"placement show registry:acme/{slug} primary", token)
        ))["data"]["placement"]
        reviewed(
            publisher,
            f"{slug}-placement-promote",
            "placement promote",
            f"registry:acme/{slug} primary "
            f"--if-version {shlex.quote(placement['resource_version'])}",
            token,
        )

    prepare_registry("containers", "public", "public", public_trust)
    prepare_registry("containers-private", "private", "private", private_trust)

    # A registry placement also carries the binary cache that the signed APR
    # release publishes beside the OCI blobs. Seed deterministic non-OCI keys
    # that sort on both sides of `oci/blobs/sha256/` before any inventory can
    # begin, so every provider inventory generation of this placement must
    # enumerate the blob namespace alone rather than page through them. The
    # service writes staged NARs beside these keys later, so the seeded
    # directories must belong to it.
    PUBLIC_PLACEMENT_ROOT = "/var/lib/aos-hub/storage/public"
    # `nix-cache-info` is a prepared publication pointer that release
    # finalization compares against the placement, so it is never seeded.
    SEEDED_NON_OCI_KEYS = [
        "0000000000000000000000000000000a.narinfo",
        "nar/0000000000000000000000000000000a.nar.zst",
        "nar/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.nar.zst",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.narinfo",
    ]
    hub.succeed(textwrap.dedent(f"""
        set -eu
        for key in {" ".join(shlex.quote(key) for key in SEEDED_NON_OCI_KEYS)}; do
            install -d -o aos-hub -g aos-hub -m 0750 \
              "$(dirname {PUBLIC_PLACEMENT_ROOT}/$key)"
            printf 'seeded non-OCI placement key %s\n' "$key" | \
              install -o aos-hub -g aos-hub -m 0644 /dev/stdin \
                {PUBLIC_PLACEMENT_ROOT}/$key
        done
    """))
    inventory_seeded_at = int(hub.succeed("date +%s").strip())

    def http_status(machine, url, accept="text/html"):
        return machine.succeed(
            f"{CURL} -sS -o /dev/null -w '%{{http_code}}' "
            f"-H {shlex.quote('Accept: ' + accept)} {shlex.quote(url)}"
        ).strip()

    # A registry with no delivery route on any host is still browsable on the
    # control authority. Its page and the instance home both say that this
    # host does not deliver it; machine clients and absent slugs still 404.
    unrouted_trust = publisher.succeed(textwrap.dedent(f"""
        set -eu
        export HOME=/var/lib/aos-oci-publisher USER=publisher
        output=$({APR} keys generate initial --registry unrouted 2>&1)
        printf '%s\n' "$output" >&2
        printf '%s\n' "$output" | ${pkgs.gawk}/bin/awk '/Public key:/ {{print $NF; exit}}'
    """), timeout=120).strip()
    assert unrouted_trust.startswith("unrouted:Ed25519:"), unrouted_trust
    reviewed(
        publisher,
        "unrouted-registry-create",
        "registry create",
        "--org acme --name unrouted --visibility public "
        f"--trust-key {shlex.quote(unrouted_trust)}",
        token,
    )
    unrouted_page = consumer.succeed(f"{CURL} -fsS {HUB}/acme/unrouted/")
    assert "no public route on this host yet" in unrouted_page, unrouted_page
    assert unrouted_trust in unrouted_page, unrouted_page
    instance_home = consumer.succeed(f"{CURL} -fsS {HUB}/")
    unrouted_row = next(
        row for row in instance_home.split("<tr")
        if 'href="/acme/unrouted/"' in row
    )
    assert "no route on this host" in unrouted_row, unrouted_row
    assert http_status(consumer, f"{HUB}/acme/unrouted/-/packages") == "200"
    assert http_status(consumer, f"{HUB}/acme/unrouted/", "application/json") == "404"
    assert http_status(consumer, f"{HUB}/acme/absent/") == "404"

    endpoints = [
        ("oci-public", "https://hub:8443", "hub-oci-public"),
        ("oci-private", "https://192.168.50.11:8443", "hub-oci-private"),
    ]
    endpoint_generations = {}
    for stable_id, origin, certificate_ref in endpoints:
        reviewed(
            publisher,
            f"{stable_id}-endpoint-create",
            "endpoint add",
            f"{origin} --stable-id {stable_id} --org acme "
            "--network-policy instance:public@1 --ingress layer7 "
            "--listener-provider layer7 --listener-resource-id aos-hub-oci-tls.service "
            f"--tls-provider external --certificate-ref {certificate_ref} "
            "--probe-provider native-file --probe-signer-secret-ref fleet-probe-v1 "
            "--probe-public-key ${fixture.probePublicKey}",
            token,
        )
        endpoint = json.loads(publisher.succeed(
            hub_command(f"endpoint show {stable_id}", token)
        ))["data"]["endpoint"]
        generation = int(endpoint["desired_generation"])
        endpoint_generations[stable_id] = generation
        publisher.succeed(f"{CURL} -fsS {origin}/healthz")
        observation = {
            "stableId": stable_id,
            "expectedObservationVersion": endpoint["resource_version"],
            "controllerLeaseId": f"fleet-oci-controller-{stable_id}",
            "controllerGeneration": 1,
            "observation": {
                "observedGeneration": generation,
                "boundaryRevision": endpoint["desired"]["boundary_revision"],
                "state": "healthy",
                "listenerObserved": True,
                "tlsObserved": True,
            },
        }
        publisher.succeed(
            f"{CURL} -fsS -X POST "
            "-H 'Content-Type: application/json' "
            "-H 'Connect-Protocol-Version: 1' "
            f"-H 'Authorization: Bearer {controller_token}' "
            f"--data {shlex.quote(json.dumps(observation))} "
            f"{HUB}/aos.hub.v1.DeliveryControllerService/ReportEndpoint"
        )

    for slug, stable_id, access in (
        ("containers", "oci-public", "public"),
        ("containers-private", "oci-private", "hub-auth"),
    ):
        generation = endpoint_generations[stable_id]
        route_id = f"{stable_id}-route"
        reviewed(
            publisher,
            f"{route_id}-create",
            "route add",
            f"registry:acme/{slug} --stable-id {route_id} "
            f"--endpoint {stable_id}@{generation} --base-path "
            + shlex.quote("")
            + " "
            + f"--mode hub-proxy --placement primary --serves oci --access {access}",
            token,
        )
        routes = json.loads(publisher.succeed(
            hub_command(f"route list registry:acme/{slug}", token)
        ))["data"]["routes"]
        route = next(item for item in routes if item["stable_id"] == route_id)
        if slug == "containers":
            # `route add` creates the registry's only route disabled.
            disabled_page = consumer.succeed(f"{CURL} -fsS {HUB}/acme/containers/")
            assert "delivery route is disabled" in disabled_page, disabled_page
        reviewed(
            publisher,
            f"{route_id}-enable",
            "route enable",
            f"{route_id} --if-version {shlex.quote(route['resource_version'])}",
            token,
        )
        publisher.wait_until_succeeds(
            hub_command(f"route list registry:acme/{slug}", token)
            + f" | {JQ} -e '.data.routes[] | select(.stable_id == \"{route_id}\") "
            "| .observation.state == \"healthy\"'",
            timeout=180,
        )

    push = json.loads(publisher.succeed(
        f"HOME=/var/lib/aos-oci-publisher {AOS} "
        f"--json --progress off --color never container push {DELIVERY_LAYOUT} "
        "hub:8443/aos:latest --hub https://hub:8443 "
        f"--token {shlex.quote(token)}",
        timeout=900,
    ))
    root_digest = push["index_digest"]
    manifest_digest = push["manifest_digest"]
    assert root_digest.startswith("sha256:"), push
    assert manifest_digest.startswith("sha256:"), push
    shared_push = json.loads(publisher.succeed(
        f"HOME=/var/lib/aos-oci-publisher {AOS} "
        f"--json --progress off --color never container push {DELIVERY_LAYOUT} "
        "hub:8443/shared:latest --mount-from aos --hub https://hub:8443 "
        f"--token {shlex.quote(token)}",
        timeout=900,
    ))
    assert shared_push["index_digest"] == root_digest, shared_push

    private_push = json.loads(publisher.succeed(
        f"HOME=/var/lib/aos-oci-publisher {AOS} "
        f"--json --progress off --color never container push {DELIVERY_LAYOUT} "
        "192.168.50.11:8443/aos:private --hub https://192.168.50.11:8443 "
        f"--token {shlex.quote(token)}",
        timeout=900,
    ))
    assert private_push["index_digest"] == root_digest, private_push
    assert signed_root == root_digest, (signed_root, root_digest)

    # The signed release crosses the staged registry lifecycle. A new Hub
    # origin first receives the signed registry initialization and its default
    # HEAD; APR then stages the release from a maintainer branch, uploading its
    # cache, catalog objects, and exact signed OCI graph while withholding the
    # release and channel pointers until finalization.
    REGISTRY_DIR = "/var/lib/aos-oci-publisher/.local/share/apm/registries/containers"
    AUTHORING_BRANCH = "qualification/aos-container"
    STAGE_ID = "aos-container"
    STAGE_RECORD = "/var/tmp/container-registry-stage.json"
    STAGE_UPLOAD_URL = "http://hub:8420/acme/containers"

    def publisher_apr(script, timeout=900):
        environment = textwrap.dedent("""
            set -euo pipefail
            export HOME=/var/lib/aos-oci-publisher USER=publisher
            export PATH=${pkgs.git}/bin:${pkgs.nix}/bin:$PATH
            export NIX_REMOTE=""
            export NIX_CONF_DIR="$HOME/.config/nix"
        """)
        return publisher.succeed(
            environment + textwrap.dedent(script),
            timeout=timeout,
        )

    def stage_record(path):
        publisher_apr(f"""
            {APR} --json stage show {STAGE_ID} --registry containers > {path}
        """)
        return json.loads(publisher.succeed(f"cat {path}"))

    # Browser session JWTs expire after five minutes. Release staging may spend
    # longer generating its cache, so APR authenticates as an org publisher
    # whose provisioning token exchanges for a one-hour access token.
    token = browser_session_token()
    release_token_response = reviewed_control(
        publisher,
        "oci-release-token",
        f"access-token issue plan {shlex.quote(org_scope)} "
        "--owner service_account:acme/oci-controller "
        "--permission read --permission publish --ttl-secs 3600 "
        "--comment 'OCI release publisher'",
        "access-token issue apply",
        token,
    )
    release_secret = release_token_response["data"]["result"]["secret"]
    release_bearer = json.loads(publisher.succeed(
        f"{CURL} -fsS -X POST "
        "-H 'Content-Type: application/x-www-form-urlencoded' "
        f"-H 'Authorization: Bearer {release_secret}' "
        "--data-urlencode "
        "'grant_type=urn:aos:params:oauth:grant-type:provisioning-token' "
        f"{HUB}/oauth2/token"
    ))["access_token"]

    # Staging reads the destination's public HEAD and ref advertisement at the
    # upload URL and calls the stage API on the same origin. Serve the
    # registry's Git surface and binary cache from the Hub control origin.
    reviewed(
        publisher,
        "control-endpoint-create",
        "endpoint add",
        "http://hub:8420 --stable-id fleet-native-hub --org acme "
        "--acknowledge-cleartext --network-policy instance:public@1 --ingress hub "
        "--listener-provider hub-native --listener-resource-id aos-hub.service "
        "--probe-provider native-file --probe-signer-secret-ref fleet-probe-v1 "
        "--probe-public-key ${fixture.probePublicKey}",
        token,
    )
    control_endpoint = json.loads(publisher.succeed(
        hub_command("endpoint show fleet-native-hub", token)
    ))["data"]["endpoint"]
    control_generation = int(control_endpoint["desired_generation"])
    control_observation = {
        "stableId": "fleet-native-hub",
        "expectedObservationVersion": control_endpoint["resource_version"],
        "controllerLeaseId": "fleet-oci-controller-fleet-native-hub",
        "controllerGeneration": 1,
        "observation": {
            "observedGeneration": control_generation,
            "boundaryRevision": control_endpoint["desired"]["boundary_revision"],
            "state": "healthy",
            "listenerObserved": True,
            "tlsObserved": False,
        },
    }
    publisher.succeed(
        f"{CURL} -fsS -X POST "
        "-H 'Content-Type: application/json' "
        "-H 'Connect-Protocol-Version: 1' "
        f"-H 'Authorization: Bearer {controller_token}' "
        f"--data {shlex.quote(json.dumps(control_observation))} "
        f"{HUB}/aos.hub.v1.DeliveryControllerService/ReportEndpoint"
    )
    reviewed(
        publisher,
        "containers-git-route-create",
        "route add",
        "registry:acme/containers --stable-id containers-git-route "
        f"--endpoint fleet-native-hub@{control_generation} "
        "--base-path /acme/containers --mode hub-proxy --placement primary "
        "--serves git --serves cache --access public",
        token,
    )
    git_route = next(
        item
        for item in json.loads(publisher.succeed(
            hub_command("route list registry:acme/containers", token)
        ))["data"]["routes"]
        if item["stable_id"] == "containers-git-route"
    )
    reviewed(
        publisher,
        "containers-git-route-enable",
        "route enable",
        "containers-git-route "
        f"--if-version {shlex.quote(git_route['resource_version'])}",
        token,
    )
    publisher.wait_until_succeeds(
        hub_command("route list registry:acme/containers", token)
        + f" | {JQ} -e '.data.routes[] | select(.stable_id == \"containers-git-route\") "
        "| .observation.state == \"healthy\"'",
        timeout=180,
    )

    publisher_apr(f"""
        rm -rf /var/tmp/container-bootstrap-surface
        {APR} origin upload --registry containers \
          --upload-url file:///var/tmp/container-bootstrap-surface
    """)
    bootstrap = json.loads(publisher.succeed(
        hub_command(
            "registry publish upload acme/containers",
            release_bearer,
            "--root /var/tmp/container-bootstrap-surface",
        ),
        timeout=900,
    ))["data"]
    assert bootstrap["state"] == "ready", bootstrap

    publisher_apr(f"""
        git -C {REGISTRY_DIR} switch -c {AUTHORING_BRANCH}
        package_version=$(${pkgs.jq}/bin/jq -er \
          .identity.packageVersion \
          /var/tmp/container-final/container-release.json)
        {APR} release {shlex.quote(signed_release)} --registry containers \
          --stage {STAGE_ID} \
          --container-release /var/tmp/container-final/container-release.json \
          --container-signature-input /var/tmp/container-final/signature-input.json \
          --container-layout /var/tmp/container-final/layout \
          --store-path ${pkgs.aos} --name aos --version "$package_version" \
          --description 'AOS production command-line tools' \
          --license Apache-2.0 --maintainer 'Andyl, Inc.' \
          --key-id initial \
          --cache-url {STAGE_UPLOAD_URL}/ \
          --upload-url {STAGE_UPLOAD_URL} \
          --token {shlex.quote(release_bearer)}
    """)
    registry_stage = stage_record(STAGE_RECORD)
    stage_revision = registry_stage["revision"]
    assert registry_stage["state"] == "ready", registry_stage
    assert stage_revision["registry"] == "acme/containers", stage_revision
    assert stage_revision["revision"] == 1, stage_revision
    assert stage_revision["release_id"] == signed_release, stage_revision
    assert stage_revision["source_branch"] == AUTHORING_BRANCH, stage_revision
    assert stage_revision["container"]["repository"] == "aos", stage_revision
    assert stage_revision["container"]["release"]["oci"]["index"]["digest"] == signed_root
    # The candidate is not a release yet: its immutable version tag is absent.
    publisher.fail(hub_command(
        f"registry container tag show acme/containers aos {shlex.quote(signed_release)}",
        token,
    ))

    def signed_publish(token, mutation):
        return (
            f"HOME=/var/lib/aos-oci-publisher {AOS} "
            "--json --progress off --color never container publish aos "
            "hub:8443/aos:stable "
            "--release /var/tmp/container-final/container-release.json "
            "--release-layout /var/tmp/container-final/layout "
            "--signature-input /var/tmp/container-final/signature-input.json "
            "--registry acme/containers "
            "--registry-origin https://hub:8443 "
            f"--registry-token {shlex.quote(token)} "
            f"--hub {HUB} --token {shlex.quote(token)} "
            + mutation
        )

    token = browser_session_token()
    staged = json.loads(publisher.succeed(
        signed_publish(
            token,
            f"--stage-only --registry-stage {STAGE_RECORD} "
            "--idempotency-key hub-oci-signed-stage",
        ),
        timeout=900,
    ))
    assert staged["state"] == "staged", staged
    assert staged["index_digest"] == signed_root, staged
    assert staged["tag_updated"] is False, staged
    assert staged["verification"] == "pending-control-plane-commit", staged
    assert staged["registry_stage"]["revision"] == stage_revision, staged
    assert staged["registry_stage"]["state"] == "ready", staged
    assert staged["missing_paths"] == [], staged

    # Finalization publishes the frozen release and binds its immutable OCI
    # version tag. The channel is initialized separately and its pointers are
    # uploaded from the default channel branch.
    publisher_apr(f"""
        {APR} release {shlex.quote(signed_release)} --registry containers \
          --from-stage {STAGE_ID} --stage-revision 1 \
          --upload-url {STAGE_UPLOAD_URL} \
          --token {shlex.quote(release_bearer)}
    """)
    released_stage = stage_record("/var/tmp/container-registry-stage-released.json")
    assert released_stage["state"] == "released", released_stage
    assert released_stage["released_version"] == signed_release, released_stage
    assert released_stage["revision"] == stage_revision, released_stage
    version_tag_command = hub_command(
        f"registry container tag show acme/containers aos {shlex.quote(signed_release)}",
        token,
    )
    publisher.wait_until_succeeds(version_tag_command, timeout=180)
    version_tag = json.loads(publisher.succeed(version_tag_command))["data"]["tag"]
    assert version_tag["digest"] == signed_root, version_tag

    publisher_apr(f"""
        {APR} channel init stable {shlex.quote(signed_release)} \
          --registry containers --key-id initial
        git -C {REGISTRY_DIR} switch stable
        rm -rf /var/tmp/container-channel-surface
        {APR} origin upload --registry containers \
          --upload-url file:///var/tmp/container-channel-surface
        {APR} verify --registry containers
        git -C {REGISTRY_DIR} switch {AUTHORING_BRANCH}
    """)
    indexed = json.loads(publisher.succeed(
        hub_command(
            "registry publish upload acme/containers",
            release_bearer,
            "--root /var/tmp/container-channel-surface",
        ),
        timeout=900,
    ))["data"]
    assert indexed["state"] == "ready", indexed
    token = browser_session_token()
    try:
        publisher.wait_until_succeeds(
            hub_command(
                f"registry container provenance show acme/containers aos {signed_root} "
                f"--release {shlex.quote(signed_release)}",
                token,
            ),
            timeout=180,
        )
    except Exception as error:
        diagnostics = hub.succeed(textwrap.dedent("""
            systemctl --no-pager --full status aos-hub.service || true
            journalctl --no-pager -u aos-hub.service -n 200 || true
        """))
        raise AssertionError((error, diagnostics)) from error
    verified_publish = json.loads(publisher.succeed(
        signed_publish(token, "--idempotency-key hub-oci-signed-commit"),
        timeout=900,
    ))
    assert verified_publish["verification"] == "verified", verified_publish
    assert verified_publish["index_digest"] == signed_root, verified_publish
    assert verified_publish["target_tag"] == "stable", verified_publish
    assert verified_publish["source_kind"] == "channel", verified_publish
    publication_id = verified_publish["publication_id"]
    assert publication_id, verified_publish

    # Build a second platform manifest through the public Distribution API.
    # Its config declares arm64 and its layers are the exact production AOS
    # layers; the qualification pulls but never executes this synthetic graph.
    # The independently flake-qualified cross output owns runnable arm64 bytes.
    multi_push_token = json.loads(publisher.succeed(
        f"{CURL} -fsS -H "
        + shlex.quote(f"Authorization: Bearer {token}")
        + " "
        + shlex.quote(
            f"{OCI}/v2/token?service=hub:8443&scope=repository:aos:pull,push"
        )
    ))["token"]
    multi_root = publisher.succeed(textwrap.dedent(f"""
        set -euo pipefail
        work=/var/tmp/aos-multi-platform
        rm -rf "$work"
        mkdir -p "$work"
        cp {LAYOUT}/index.json "$work/layout-index.json"
        production_index_digest=$(jq -er \
          '.manifests | select(length == 1) | .[0].digest' \
          "$work/layout-index.json")
        production_index_blob={LAYOUT}/blobs/sha256/$(printf '%s' \
          "$production_index_digest" | cut -d: -f2)
        test -f "$production_index_blob"
        cp "$production_index_blob" "$work/production-index.json"
        amd64_manifest=$(jq -er \
          '.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64") | .digest' \
          "$work/production-index.json")
        amd64_blob={LAYOUT}/blobs/sha256/$(printf '%s' "$amd64_manifest" | cut -d: -f2)
        cp "$amd64_blob" "$work/amd64-manifest.json"
        config_digest=$(jq -er .config.digest "$work/amd64-manifest.json")
        config_blob={LAYOUT}/blobs/sha256/$(printf '%s' "$config_digest" | cut -d: -f2)
        jq -cS '.architecture = "arm64"' "$config_blob" > "$work/arm64-config.json"
        arm64_config_digest=sha256:$(sha256sum "$work/arm64-config.json" | cut -d' ' -f1)
        arm64_config_size=$(wc -c < "$work/arm64-config.json")
        jq -cS \
          --arg digest "$arm64_config_digest" \
          --argjson size "$arm64_config_size" \
          '.config.digest = $digest | .config.size = $size' \
          "$work/amd64-manifest.json" > "$work/arm64-manifest.json"
        arm64_manifest_digest=sha256:$(sha256sum "$work/arm64-manifest.json" | cut -d' ' -f1)
        arm64_manifest_size=$(wc -c < "$work/arm64-manifest.json")
        jq -cS \
          --arg digest "$arm64_manifest_digest" \
          --argjson size "$arm64_manifest_size" \
          '.manifests += [(.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64") | .digest = $digest | .size = $size | .platform.architecture = "arm64")]' \
          "$work/production-index.json" > "$work/multi-index.json"
        multi_digest=sha256:$(sha256sum "$work/multi-index.json" | cut -d' ' -f1)

        upload_blob() {{
          file=$1
          digest=$2
          headers="$work/upload.headers"
          {CURL} -fsS -D "$headers" -o /dev/null -X POST \
            -H 'Content-Length: 0' \
            -H 'Authorization: Bearer {multi_push_token}' \
            {OCI}/v2/aos/blobs/uploads/
          location=$(sed -n 's/^location: *//ip' "$headers" | tr -d '\r' | tail -n1)
          test -n "$location"
          case "$location" in http*) ;; *) location={OCI}$location ;; esac
          {CURL} -fsS -o /dev/null -X PATCH \
            -H 'Content-Type: application/octet-stream' \
            -H 'Authorization: Bearer {multi_push_token}' \
            --data-binary @"$file" "$location"
          case "$location" in *\\?*) separator='&' ;; *) separator='?' ;; esac
          {CURL} -fsS -o /dev/null -X PUT \
            -H 'Content-Length: 0' \
            -H 'Authorization: Bearer {multi_push_token}' \
            "$location$separator"digest="$digest"
        }}

        upload_blob "$work/arm64-config.json" "$arm64_config_digest"
        {CURL} -fsS -o /dev/null -X PUT \
          -H 'Content-Type: application/vnd.oci.image.manifest.v1+json' \
          -H 'Authorization: Bearer {multi_push_token}' \
          --data-binary @"$work/arm64-manifest.json" \
          {OCI}/v2/aos/manifests/$arm64_manifest_digest
        {CURL} -fsS -o /dev/null -X PUT \
          -H 'Content-Type: application/vnd.oci.image.index.v1+json' \
          -H 'Authorization: Bearer {multi_push_token}' \
          --data-binary @"$work/multi-index.json" \
          {OCI}/v2/aos/manifests/multi
        printf '%s\n' "$multi_digest"
    """), timeout=900).strip()
    assert multi_root.startswith("sha256:"), multi_root

    def repository_token(machine, origin, service, repository, actions, secret=None):
        authorization = ""
        if secret is not None:
            authorization = f"-u qualification:{shlex.quote(secret)} "
        query = (
            f"service={service}&scope=repository:{repository}:{actions}"
        )
        response = machine.succeed(
            f"{CURL} -fsS {authorization}{shlex.quote(origin + '/v2/token?' + query)}"
        )
        return json.loads(response)["token"]

    public_pull_token = repository_token(
        consumer, OCI, "hub:8443", "aos", "pull"
    )
    # Anonymous human discovery and anonymous machine delivery must describe
    # and consume the same exact public OCI graph. These requests carry no Hub
    # session cookie, bearer, or registry credential.
    public_containers = consumer.succeed(
        f"{CURL} -fsS {HUB}/acme/containers/-/containers/repositories"
    )
    assert 'aria-current="page">Containers' in public_containers, public_containers
    assert 'repository=aos' in public_containers, public_containers
    assert 'hub:8443/aos' in public_containers, public_containers
    public_repository = consumer.succeed(
        f"{CURL} -fsS '{HUB}/acme/containers/-/containers/repository?repository=aos'"
    )
    assert 'Container repository aos' in public_repository, public_repository
    assert 'tag=latest' in public_repository, public_repository
    assert 'docker pull hub:8443/aos' in public_repository, public_repository
    public_tag = consumer.succeed(
        f"{CURL} -fsS '{HUB}/acme/containers/-/containers/tag?repository=aos&tag=latest'"
    )
    assert 'aos:latest' in public_tag, public_tag
    assert root_digest in public_tag, public_tag
    assert 'linux/amd64' in public_tag, public_tag
    public_manifest = consumer.succeed(
        f"{CURL} -fsS '{HUB}/acme/containers/-/containers/manifest?repository=aos&digest={root_digest}'"
    )
    assert root_digest in public_manifest, public_manifest
    assert 'Runnable platforms' in public_manifest, public_manifest
    assert 'linux/amd64' in public_manifest, public_manifest
    multi_index = json.loads(consumer.succeed(
        f"{CURL} -fsS "
        "-H 'Accept: application/vnd.oci.image.index.v1+json' "
        f"-H 'Authorization: Bearer {public_pull_token}' "
        f"{OCI}/v2/aos/manifests/multi"
    ))
    multi_platforms = {
        (item["platform"]["os"], item["platform"]["architecture"])
        for item in multi_index["manifests"]
    }
    assert multi_platforms == {("linux", "amd64"), ("linux", "arm64")}, multi_index
    manifest_headers = consumer.succeed(
        f"{CURL} -fsS -D - -o /var/tmp/aos-index.json "
        "-H 'Accept: application/vnd.oci.image.index.v1+json' "
        f"-H 'Authorization: Bearer {public_pull_token}' "
        f"{OCI}/v2/aos/manifests/latest"
    )
    assert "200" in manifest_headers.splitlines()[0], manifest_headers
    fetched_index_sha256 = consumer.succeed(
        "${pkgs.coreutils}/bin/sha256sum /var/tmp/aos-index.json"
    ).split()[0]
    assert root_digest == f"sha256:{fetched_index_sha256}", root_digest

    index = json.loads(consumer.succeed("cat /var/tmp/aos-index.json"))
    amd64_descriptor = next(
        descriptor
        for descriptor in index["manifests"]
        if descriptor.get("platform", {}).get("architecture") == "amd64"
    )
    amd64_digest = amd64_descriptor["digest"]
    consumer.succeed(
        f"{CURL} -fsS -o /var/tmp/aos-manifest.json "
        "-H 'Accept: application/vnd.oci.image.manifest.v1+json' "
        f"-H 'Authorization: Bearer {public_pull_token}' "
        f"{OCI}/v2/aos/manifests/{amd64_digest}"
    )
    image_manifest = json.loads(consumer.succeed("cat /var/tmp/aos-manifest.json"))
    first_layer = image_manifest["layers"][0]["digest"]
    range_headers = consumer.succeed(
        f"{CURL} -fsS -D - -o /var/tmp/aos-layer-prefix "
        "-H 'Range: bytes=0-63' "
        f"-H 'Authorization: Bearer {public_pull_token}' "
        f"{OCI}/v2/aos/blobs/{first_layer}"
    )
    assert "206" in range_headers.splitlines()[0], range_headers
    assert "content-range: bytes 0-63/" in range_headers.lower(), range_headers
    consumer.succeed("test $(wc -c < /var/tmp/aos-layer-prefix) -eq 64")
    # ORAS compatibility is exercised at its standard Distribution/referrers
    # protocol boundary; the repository deliberately ships no ORAS binary.
    referrers = json.loads(consumer.succeed(
        f"{CURL} -fsS "
        "-H 'Accept: application/vnd.oci.image.index.v1+json' "
        f"-H 'Authorization: Bearer {public_pull_token}' "
        f"{OCI}/v2/aos/referrers/{signed_root}"
    ))
    assert referrers["manifests"], referrers

    # A wrong digest never aliases valid bytes. A resumable upload survives
    # client disconnect between PATCH requests, reports its durable offset,
    # and rejects a final digest that does not match the accumulated bytes.
    push_token = repository_token(
        consumer, OCI, "hub:8443", "resume", "pull,push", client_secret
    )
    consumer.succeed(textwrap.dedent(f"""
        set -euo pipefail
        headers=/var/tmp/resume-start.headers
        {CURL} -fsS -D "$headers" -o /dev/null -X POST \
          -H 'Content-Length: 0' \
          -H 'Authorization: Bearer {push_token}' \
          {OCI}/v2/resume/blobs/uploads/
        location=$(sed -n 's/^location: *//ip' "$headers" | tr -d '\r' | tail -n1)
        test -n "$location"
        case "$location" in http*) ;; *) location={OCI}$location ;; esac
        printf first > /var/tmp/resume-first
        {CURL} -fsS -o /dev/null -X PATCH \
          -H 'Content-Type: application/octet-stream' \
          -H 'Authorization: Bearer {push_token}' \
          --data-binary @/var/tmp/resume-first "$location"
        {CURL} -fsS -D /var/tmp/resume-status.headers -o /dev/null \
          -H 'Authorization: Bearer {push_token}' "$location"
        grep -Eiq '^range: *(bytes=)?0-4\r?$' /var/tmp/resume-status.headers
        printf second > /var/tmp/resume-second
        {CURL} -fsS -o /dev/null -X PATCH \
          -H 'Content-Type: application/octet-stream' \
          -H 'Authorization: Bearer {push_token}' \
          --data-binary @/var/tmp/resume-second "$location"
        wrong=sha256:0000000000000000000000000000000000000000000000000000000000000000
        if {CURL} -fsS -o /var/tmp/resume-wrong.out -X PUT \
          -H 'Content-Length: 0' \
          -H 'Authorization: Bearer {push_token}' \
          "$location&digest=$wrong"; then
          exit 1
        fi
        {CURL} -fsS -o /dev/null -X DELETE \
          -H 'Authorization: Bearer {push_token}' "$location"
    """))

    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        "hub:8443/aos:latest --hub https://hub:8443 "
        "--platform linux/amd64 --format oci-layout "
        "--output /var/tmp/aos-public-tag",
        timeout=900,
    )
    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        f"hub:8443/aos@{root_digest} --hub https://hub:8443 "
        "--platform linux/amd64 --format oci-layout "
        "--output /var/tmp/aos-public-digest",
        timeout=900,
    )
    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        "hub:8443/aos:stable --hub https://hub:8443 "
        "--platform linux/amd64 --format oci-layout "
        "--output /var/tmp/aos-signed-stable",
        timeout=900,
    )
    for architecture in ("amd64", "arm64"):
        consumer.succeed(
            f"{AOS} --json --progress off --color never container pull "
            "hub:8443/aos:multi --hub https://hub:8443 "
            f"--platform linux/{architecture} --format oci-layout "
            f"--output /var/tmp/aos-multi-{architecture}",
            timeout=900,
        )
    consumer.fail(
        f"{AOS} --json --progress off --color never container pull "
        "hub:8443/aos@sha256:0000000000000000000000000000000000000000000000000000000000000000 "
        "--hub https://hub:8443 --output /var/tmp/aos-wrong-digest"
    )
    consumer.fail(
        f"{AOS} --json --progress off --color never container pull "
        "192.168.50.11:8443/aos:private --hub https://192.168.50.11:8443 "
        "--output /var/tmp/aos-private-anonymous"
    )
    client_grant = json.loads(consumer.succeed(
        f"{CURL} -fsS -X POST "
        "-H 'Content-Type: application/x-www-form-urlencoded' "
        f"-H 'Authorization: Bearer {client_secret}' "
        "--data-urlencode "
        "'grant_type=urn:aos:params:oauth:grant-type:provisioning-token' "
        f"{HUB}/oauth2/token"
    ))
    client_bearer = client_grant["access_token"]
    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        "192.168.50.11:8443/aos:private --hub https://192.168.50.11:8443 "
        f"--token {shlex.quote(client_bearer)} --output /var/tmp/aos-private",
        timeout=900,
    )
    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        f"192.168.50.11:8443/aos@{root_digest} "
        "--hub https://192.168.50.11:8443 "
        f"--token {shlex.quote(client_bearer)} "
        "--output /var/tmp/aos-private-digest",
        timeout=900,
    )

    # Positive read/admin porcelain. The graph is a real production image;
    # repository and tag mutations use the reviewed plan/apply contract.
    repositories = json.loads(publisher.succeed(
        hub_command("registry container repository list acme/containers", token)
    ))["data"]["repositories"]
    assert any(item["repository"] == "aos" for item in repositories), repositories
    repository = json.loads(publisher.succeed(
        hub_command("registry container repository show acme/containers aos", token)
    ))["data"]["repository"]
    assert repository["distribution_reference"] == "hub:8443/aos", repository
    reviewed(
        publisher,
        "aos-repository-description",
        "registry container repository update",
        "acme/containers aos "
        "--description 'Production AOS base image' "
        f"--if-version {shlex.quote(repository['resource_version'])}",
        token,
    )
    reviewed(
        publisher,
        "empty-repository-create",
        "registry container repository create",
        "acme/containers empty "
        "--description 'Delete lifecycle fixture'",
        token,
    )
    empty_repository = json.loads(publisher.succeed(hub_command(
        "registry container repository show acme/containers empty", token
    )))["data"]["repository"]
    reviewed(
        publisher,
        "empty-repository-update",
        "registry container repository update",
        "acme/containers empty "
        "--clear-description "
        f"--if-version {shlex.quote(empty_repository['resource_version'])}",
        token,
    )
    empty_repository = json.loads(publisher.succeed(hub_command(
        "registry container repository show acme/containers empty", token
    )))["data"]["repository"]
    reviewed(
        publisher,
        "empty-repository-delete",
        "registry container repository delete",
        "acme/containers empty "
        f"--if-version {shlex.quote(empty_repository['resource_version'])}",
        token,
    )

    tags = json.loads(publisher.succeed(hub_command(
        "registry container tag list acme/containers aos", token
    )))["data"]["tags"]
    latest = next(item for item in tags if item["tag"] == "latest")
    assert latest["digest"] == root_digest, latest
    publisher.succeed(hub_command(
        "registry container tag show acme/containers aos latest", token
    ))
    publisher.succeed(hub_command(
        "registry container tag resolve acme/containers aos latest", token
    ))
    publisher.succeed(hub_command(
        "registry container tag history acme/containers aos latest", token
    ))
    stable = json.loads(publisher.succeed(hub_command(
        "registry container tag show acme/containers aos stable", token
    )))["data"]["tag"]
    assert stable["digest"] == signed_root, stable
    publisher.fail(hub_command(
        "registry container tag set plan acme/containers aos stable "
        f"--digest {signed_root} --if-version {stable['resource_version']} "
        "--idempotency-key signed-tag-set-denied",
        token,
    ))
    publisher.fail(hub_command(
        "registry container tag unset plan acme/containers aos stable "
        f"--if-digest {signed_root} --if-version {stable['resource_version']} "
        "--idempotency-key signed-tag-unset-denied",
        token,
    ))
    reviewed(
        publisher,
        "candidate-tag-set",
        "registry container tag set",
        "acme/containers aos candidate "
        f"--digest {root_digest}",
        token,
    )
    candidate = json.loads(publisher.succeed(hub_command(
        "registry container tag show acme/containers aos candidate", token
    )))["data"]["tag"]
    reviewed(
        publisher,
        "candidate-tag-unset",
        "registry container tag unset",
        "acme/containers aos candidate "
        f"--if-digest {root_digest} "
        f"--if-version {shlex.quote(candidate['resource_version'])}",
        token,
    )

    publisher.succeed(hub_command(
        "registry container manifest show acme/containers aos latest", token
    ))
    platforms = json.loads(publisher.succeed(hub_command(
        f"registry container platform list acme/containers aos {root_digest}", token
    )))["data"]["platforms"]
    assert any(item["architecture"] == "amd64" for item in platforms), platforms
    platform = json.loads(publisher.succeed(hub_command(
        f"registry container platform show acme/containers aos {root_digest} linux/amd64",
        token,
    )))["data"]["platform"]
    assert platform["manifest_digest"] == manifest_digest, platform
    multi_hub_platforms = json.loads(publisher.succeed(hub_command(
        f"registry container platform list acme/containers aos {multi_root}", token
    )))["data"]["platforms"]
    assert {item["architecture"] for item in multi_hub_platforms} == {"amd64", "arm64"}, multi_hub_platforms
    arm64_platform = json.loads(publisher.succeed(hub_command(
        f"registry container platform show acme/containers aos {multi_root} linux/arm64",
        token,
    )))["data"]["platform"]
    assert arm64_platform["architecture"] == "arm64", arm64_platform
    layers = json.loads(publisher.succeed(hub_command(
        f"registry container layer list acme/containers aos {root_digest} "
        "--platform linux/amd64",
        token,
    )))["data"]["layers"]
    assert layers, layers
    assert any(int(item["shared_repository_count"]) >= 2 for item in layers), layers
    layer = layers[0]
    publisher.succeed(hub_command(
        f"registry container layer show acme/containers aos {root_digest} "
        f"{manifest_digest} {layer['digest']}",
        token,
    ))
    signed_referrers = json.loads(publisher.succeed(hub_command(
        f"registry container referrer list acme/containers aos {signed_root}", token
    )))["data"]["referrers"]
    assert signed_referrers, signed_referrers
    publications = json.loads(publisher.succeed(hub_command(
        "registry container publication list acme/containers --repository aos", token
    )))["data"]["publications"]
    assert any(item["publication_id"] == publication_id for item in publications), publications
    publisher.succeed(hub_command(
        f"registry container publication show acme/containers {publication_id}", token
    ))
    publisher.succeed(hub_command(
        f"registry container provenance show acme/containers aos {signed_root} "
        f"--release {shlex.quote(signed_release)}",
        token,
    ))
    publisher.fail(hub_command(
        "registry container publication show acme/containers missing-publication", token
    ))
    publisher.fail(hub_command(
        f"registry container provenance show acme/containers aos {root_digest} "
        "--release unverified-manual-push",
        token,
    ))

    consumer.wait_for_unit("aos-container-runtime-test.service", timeout=120)
    consumer.succeed("${pkgs.containerd}/bin/containerd --version")
    consumer.succeed("${pkgs.runc}/sbin/runc --version")
    consumer.succeed(
        "${pkgs.coreutils}/bin/mkdir -p /var/lib/aos-containerd/nerdctl-config"
    )
    consumer.succeed("${pkgs.nerdctl}/bin/nerdctl --version")
    consumer.succeed(
        f"printf '%s\\n' {shlex.quote(client_secret)} | "
        f"${nerdctl} login --username qualification --password-stdin "
        "192.168.50.11:8443"
    )
    print("Pulling public and authenticated OCI references", flush=True)
    # The guest agent mirrors output to serial. Avoid replaying an animated
    # progress display while preserving the real pulls and unpacking.
    consumer.succeed(
        "${nerdctl} pull --quiet --platform linux/amd64 hub:8443/aos:latest",
        timeout=900,
    )
    consumer.succeed(
        "${nerdctl} pull --quiet --platform linux/amd64 hub:8443/aos:stable",
        timeout=900,
    )
    consumer.succeed(
        "${nerdctl} pull --quiet --platform linux/amd64 hub:8443/aos:multi",
        timeout=900,
    )
    consumer.succeed(
        "${nerdctl} pull --quiet --platform linux/arm64 hub:8443/aos:multi",
        timeout=900,
    )
    consumer.succeed(
        f"${nerdctl} pull --quiet --platform linux/amd64 hub:8443/aos@{root_digest}",
        timeout=900,
    )
    consumer.succeed(
        "${nerdctl} pull --quiet --platform linux/amd64 192.168.50.11:8443/aos:private",
        timeout=900,
    )
    consumer.succeed(
        f"${nerdctl} pull --quiet --platform linux/amd64 "
        f"192.168.50.11:8443/aos@{root_digest}",
        timeout=900,
    )

    # Seed one real APR/static-cache package outside the image. The pulled AOS
    # container must initialize a daemonless local Nix database, download it,
    # retain it across restart, execute it, and remove it.
    consumer.succeed(textwrap.dedent(r"""
        set -eu
        ${fixtures.setupPreamble}
        APR="${pkgs.aos.apr}/bin/apr"
        export XDG_CACHE_HOME="$HOME/.cache"
        export XDG_CONFIG_HOME="$HOME/.config"
        export XDG_DATA_HOME="$HOME/.local/share"
        export XDG_STATE_HOME="$HOME/.local/state"
        key="$HOME/.config/apm/keys/hub-oci-runtime-initial.key"
        output=$("$APR" keys generate initial --registry hub-oci-runtime 2>&1)
        printf '%s\n' "$output"
        trust=$(printf '%s\n' "$output" \
          | ${pkgs.grep}/bin/grep -o 'hub-oci-runtime:Ed25519:[A-Za-z0-9+/=]*' \
          | ${pkgs.coreutils}/bin/head -n1)
        test -n "$trust"
        "$APR" add "file://$REG_STORAGE/hub-oci-runtime" \
          --name hub-oci-runtime --no-clone --trust-key "$trust"
        "$APR" keys register initial --registry hub-oci-runtime --key "$key"
        "$APR" create hub-oci-runtime --trust-key "$trust" \
          --trust-key-id initial --key-id initial
        REG_DIR="$REG_STORAGE/hub-oci-runtime"
        cd ${fixturePublication.project}
        "$APR" publish ${fixtureTool} \
          --registry hub-oci-runtime \
          --key-id initial
        mkdir -p /var/lib/hub-oci-container-fixtures
        printf '%s\n' "$trust" > /var/lib/hub-oci-container-fixtures/trust-key
        NIX_CONFIG='experimental-features = nix-command' \
          "$APR" cache generate \
          --registry hub-oci-runtime \
          --output /var/lib/hub-oci-container-fixtures/cache \
          --cache-url http://127.0.0.1:18120 \
          --priority 45 \
          --registry-key-id initial
        # Consumers resolve packages through the released default channel,
        # not through unreleased commits on its branch.
        "$APR" release 1.0.0 --registry hub-oci-runtime --key-id initial \
          --channel stable --init-channel
        cp -a "$REG_DIR" /var/lib/hub-oci-container-fixtures/registry
        PYTHONUNBUFFERED=1 ${pkgs.coreutils}/bin/nohup \
          ${pkgs.python3}/bin/python3 -m http.server 18120 \
          --bind 127.0.0.1 \
          --directory /var/lib/hub-oci-container-fixtures/cache \
          > /var/lib/hub-oci-container-fixtures/cache-http.log 2>&1 &
    """), timeout=240)
    consumer.wait_until_succeeds(
        f"{CURL} -fsS http://127.0.0.1:18120/nix-cache-info",
        timeout=60,
    )

    # Without the operator-provided AOS PKI bundle the private qualification
    # CA is absent from the scratch image's trust store. Mounting that normal
    # input makes it visible across all standard CA bundle paths.
    print("Checking absence of private CA without the operator PKI bundle", flush=True)
    consumer.fail(
        "${nerdctl} run --rm --net none "
        "hub:8443/aos:stable ${pkgs.bash}/bin/bash -c "
        + shlex.quote("grep -q MIIDHzCCAgeg /etc/ssl/certs/ca-certificates.crt"),
        timeout=180,
    )
    print("Checking the initialized container and package lifecycle", flush=True)
    mounts = (
        " --volume /var/lib/hub-oci-container-fixtures/registry:/fixtures/registry:ro"
        " --volume /etc/ssl/certs/ca-certificates.crt:"
        "/etc/ssl/certs/operator-ca-bundle.crt:ro"
        " --env SSL_CERT_FILE=/etc/ssl/certs/operator-ca-bundle.crt"
        " --env NIX_SSL_CERT_FILE=/etc/ssl/certs/operator-ca-bundle.crt"
    )
    consumer.succeed(
        "${nerdctl} run --detach --name aos-hub-runtime --hostname aos-qualified "
        "--net host --add-host hub:192.168.50.11"
        + mounts
        + " hub:8443/aos:stable ${pkgs.coreutils}/bin/sleep infinity",
        timeout=180,
    )
    consumer.wait_until_succeeds(
        "${nerdctl} inspect --format '{{.State.Status}}' aos-hub-runtime "
        "| grep -Fx running",
        timeout=120,
    )
    # Containerd reports the task as running while the image entrypoint is
    # still importing its daemonless Nix registration. Wait for the init-owned
    # marker before asserting the initialized runtime contract.
    try:
        consumer.wait_until_succeeds(
            "${nerdctl} exec aos-hub-runtime ${pkgs.bash}/bin/bash -c "
            + shlex.quote("test -s /nix/var/nix/.aos-container-ready"),
            timeout=180,
        )
    except Exception as error:
        diagnostics = consumer.succeed(textwrap.dedent("""
            ${nerdctl} inspect aos-hub-runtime 2>&1 || true
            ${nerdctl} logs aos-hub-runtime 2>&1 || true
            log_path=$(${nerdctl} inspect --format '{{.LogPath}}' aos-hub-runtime 2>/dev/null || true)
            if [ -n "$log_path" ] && [ -f "$log_path" ]; then
              printf '=== %s ===\n' "$log_path"
              cat "$log_path" || true
            fi
        """))
        raise AssertionError((error, diagnostics)) from error
    runtime_checks = (
        'test "$(cat /etc/hostname)" = aos-qualified',
        "grep -Eq '(^|[[:space:]])hub([[:space:]]|$)' /etc/hosts",
        "test -s /etc/resolv.conf",
        'test "$SSL_CERT_FILE" = /etc/ssl/certs/operator-ca-bundle.crt',
        "grep -q MIIDHzCCAgeg /etc/ssl/certs/operator-ca-bundle.crt",
        "grep -q 'BEGIN CERTIFICATE' /etc/ssl/certs/ca-certificates.crt",
        "grep -q 'BEGIN CERTIFICATE' /etc/ssl/certs/ca-bundle.crt",
        "grep -q 'BEGIN CERTIFICATE' /etc/pki/tls/certs/ca-bundle.crt",
        'test "$NIX_REMOTE" = local',
        "test ! -S /nix/var/nix/daemon-socket/socket",
        "test ! -e /usr/bin/aos && test ! -e /usr/bin/apr",
    )
    for check in runtime_checks:
        consumer.succeed(
            "${nerdctl} exec aos-hub-runtime ${pkgs.bash}/bin/bash -c "
            + shlex.quote(check)
        )
    consumer.succeed(
        "${nerdctl} exec aos-hub-runtime /usr/bin/apm --version"
    )
    consumer.succeed(
        "${nerdctl} exec aos-hub-runtime /usr/bin/apm --json list --installed"
    )
    consumer.succeed(
        f"{AOS} --json container inspect "
        "hub:8443/aos:stable --hub https://hub:8443",
        timeout=900,
    )
    # Default-channel selection verifies signed channel partitions, so the
    # consumer pins the fixture registry's signing key instead of skipping
    # verification.
    runtime_trust_key = consumer.succeed(
        "cat /var/lib/hub-oci-container-fixtures/trust-key"
    ).strip()
    consumer.succeed(
        "${nerdctl} exec aos-hub-runtime /usr/bin/apm registry add "
        f"--trust-key '{runtime_trust_key}' file:///fixtures/registry "
        "--name hub-oci-runtime"
    )
    consumer.succeed(
        "${nerdctl} exec aos-hub-runtime /usr/bin/apm install "
        "hub-oci-container-tool --registry hub-oci-runtime --yes",
        timeout=180,
    )
    consumer.succeed(
        "${nerdctl} exec aos-hub-runtime "
        "/var/lib/profiles/per-user/root/current/bin/hub-oci-container-tool"
    )
    consumer.succeed("${nerdctl} stop --time 10 aos-hub-runtime", timeout=60)
    consumer.succeed("${nerdctl} start aos-hub-runtime", timeout=180)
    consumer.succeed(
        "${nerdctl} exec aos-hub-runtime "
        "/var/lib/profiles/per-user/root/current/bin/hub-oci-container-tool"
    )
    consumer.succeed(
        "${nerdctl} exec aos-hub-runtime /usr/bin/apm remove "
        "hub-oci-container-tool --yes",
        timeout=180,
    )
    consumer.fail(
        "${nerdctl} exec aos-hub-runtime "
        "/var/lib/profiles/per-user/root/current/bin/hub-oci-container-tool"
    )
    consumer.succeed("${nerdctl} rm --force aos-hub-runtime")

    # Pulls and container initialization can outlive the short-lived session
    # JWT. Authenticate again before reviewing later administrative mutations.
    token = browser_session_token()
    publisher.succeed(hub_command(
        "registry container retention show acme/containers", token
    ))
    reviewed(
        publisher,
        "container-retention-set",
        "registry container retention set",
        "acme/containers "
        "--untagged-grace 1h --deleted-tag-history 1h "
        "--recent-manual-tag-revisions 2 --retain-referrers enabled",
        token,
    )

    registry = json.loads(publisher.succeed(
        hub_command("registry show acme/containers", token)
    ))["data"]["registry"]
    registry_version = registry["resource_version"]
    gc_plan = json.loads(publisher.succeed(hub_command(
        "registry container gc plan acme/containers "
        f"--if-version {shlex.quote(registry_version)} "
        "--idempotency-key hub-oci-gc-plan",
        token,
    ), timeout=240))["data"]
    gc_run = gc_plan["run"]
    gc_review = gc_plan["plan"]
    gc_run_id = gc_run["run_id"]
    publisher.succeed(hub_command(
        f"registry container gc get acme/containers {gc_run_id}", token
    ))
    publisher.succeed(hub_command(
        "registry container gc list acme/containers --resource runs", token
    ))
    publisher.succeed(hub_command(
        f"registry container gc list acme/containers --resource blockers "
        f"--run-id {gc_run_id}",
        token,
    ))
    # The catalog roots are traversed successfully across public, shared, and
    # private repositories. The deliberately absent provider inventory keeps
    # the plan failed closed before any candidate or provider effect.
    assert gc_run["state"] == "failed", gc_run
    assert int(gc_run["reachable_object_count"]) > 0, gc_run
    assert any(
        blocker["kind"] == "stale_provider_inventory"
        for blocker in gc_plan["blockers"]
    ), gc_plan
    publisher.fail(hub_command(
        "registry container gc apply "
        f"--plan-id {gc_review['plan_id']} "
        "--confirm-hash sha256:0000000000000000000000000000000000000000000000000000000000000000 "
        "--idempotency-key hub-oci-gc-wrong-confirm --yes",
        token,
    ))
    publisher.fail(hub_command(
        "registry container gc requeue acme/containers missing-run missing-action "
        "--if-version 1 --idempotency-key hub-oci-requeue-missing --yes",
        token,
    ))

    untracked = json.loads(publisher.succeed(hub_command(
        "registry container gc untracked list acme/containers", token
    )))["data"]
    assert not untracked.get("objects", []), untracked
    publisher.fail(hub_command(
        "registry container gc untracked repair plan acme/containers "
        "--placement-id 1 --inventory-generation-id missing-generation "
        "--object-key oci/blobs/sha256/"
        "0000000000000000000000000000000000000000000000000000000000000000 "
        "--if-version 1 --idempotency-key hub-oci-untracked-missing",
        token,
    ))
    publisher.fail(hub_command(
        "registry container gc untracked repair-status missing-repair", token
    ))

    # Purge-fence review is intentionally not applied successfully: the live
    # public tag, catalog identity, and retained container graph are blockers.
    purge = json.loads(publisher.succeed(hub_command(
        "registry container gc purge-fence plan acme/containers "
        f"--action begin --if-version {shlex.quote(registry_version)} "
        "--idempotency-key hub-oci-purge-plan",
        token,
    )))["data"]["plan"]
    publisher.succeed(hub_command(
        f"registry container gc purge-fence status {purge['plan_id']}", token
    ))
    publisher.fail(hub_command(
        "registry container gc purge-fence apply "
        f"--plan-id {purge['plan_id']} "
        "--confirm-hash sha256:0000000000000000000000000000000000000000000000000000000000000000 "
        f"--if-version {shlex.quote(registry_version)} "
        "--idempotency-key hub-oci-purge-wrong-confirm --yes",
        token,
    ))

    # The native Hub inventories the public placement on its maintenance tick.
    # The placement holds the seeded keys plus the published binary cache and
    # git objects, yet a complete generation bound to the current mutation
    # epoch must have paged only the OCI blobs in 16-object checkpoints: its
    # object count equals the blob count on disk and its page count equals
    # ceil(blob_count / 16).
    for key in SEEDED_NON_OCI_KEYS:
        hub.succeed(f"test -f {PUBLIC_PLACEMENT_ROOT}/{key}")
    hub.succeed(
        f"test -n \"$(ls {PUBLIC_PLACEMENT_ROOT}/nar)\" "
        f"&& ls {PUBLIC_PLACEMENT_ROOT}/*.narinfo >/dev/null"
    )
    blob_count = int(hub.succeed(
        f"find {PUBLIC_PLACEMENT_ROOT}/oci/blobs/sha256 -type f | wc -l"
    ).strip())
    assert blob_count > 0, blob_count
    SQLITE = "${pkgs.sqlite}/bin/sqlite3 -readonly -separator ' ' /var/lib/aos-hub/hub.db"
    CURRENT_INVENTORY_QUERY = textwrap.dedent("""
        SELECT inventory.state, inventory.checkpoint_ordinal,
               inventory.object_count, inventory.started_at
        FROM oci_provider_inventory_generations inventory
        JOIN surface_placements placement ON placement.id = inventory.placement_id
        JOIN oci_registry_state registry_state
          ON registry_state.registry_id = inventory.registry_id
        WHERE placement.prefix = 'public'
          AND inventory.state = 'complete'
          AND inventory.captured_mutation_epoch = registry_state.mutation_epoch
        ORDER BY inventory.started_at DESC
        LIMIT 1
    """).strip()
    hub.wait_until_succeeds(
        f"{SQLITE} {shlex.quote(CURRENT_INVENTORY_QUERY)} | grep -q '^complete '",
        timeout=600,
    )
    state, page_count, object_count, started_at = hub.succeed(
        f"{SQLITE} {shlex.quote(CURRENT_INVENTORY_QUERY)}"
    ).split()
    inventory = (state, int(page_count), int(object_count), int(started_at))
    expected_pages = (blob_count + 15) // 16
    assert inventory[0] == "complete", inventory
    assert inventory[3] >= inventory_seeded_at, (inventory, inventory_seeded_at)
    assert inventory[1] == expected_pages, (inventory, expected_pages, blob_count)
    assert inventory[2] == blob_count, (inventory, blob_count)

    # A plan created only to inspect blockers must not hold registry deletion
    # for its whole review lifetime. An empty disposable registry plans with no
    # candidates once the native maintenance loop has inventoried its
    # placement; cancelling that review lets the purge fence and the reviewed
    # registry deletion proceed immediately.
    token = browser_session_token()
    reviewed(
        publisher,
        "gc-cancel-registry-create",
        "registry create",
        "--org acme --name gc-cancel --visibility private",
        token,
    )
    reviewed(
        publisher,
        "gc-cancel-placement-create",
        "placement add",
        "registry:acme/gc-cancel primary --binding instance-default "
        "--prefix gc-cancel --kind complete --desired-state active --read enabled",
        token,
    )
    disposable_placement = json.loads(publisher.succeed(
        hub_command("placement show registry:acme/gc-cancel primary", token)
    ))["data"]["placement"]
    reviewed(
        publisher,
        "gc-cancel-placement-scan",
        "placement scan",
        "registry:acme/gc-cancel primary "
        f"--if-version {shlex.quote(disposable_placement['resource_version'])}",
        token,
        apply_args="--wait --timeout 2m",
        timeout=240,
    )
    disposable_placement = json.loads(publisher.succeed(
        hub_command("placement show registry:acme/gc-cancel primary", token)
    ))["data"]["placement"]
    reviewed(
        publisher,
        "gc-cancel-placement-promote",
        "placement promote",
        "registry:acme/gc-cancel primary "
        f"--if-version {shlex.quote(disposable_placement['resource_version'])}",
        token,
    )

    # Planning first creates the registry's mutation state and fails closed
    # until the next maintenance pass inventories the placement, so retry with
    # fresh plan keys until one review is planned. Failed plans never block;
    # the pause keeps the retry from flooding the Hub with failed reviews.
    publisher.wait_until_succeeds(
        "{ "
        + hub_command(
            "registry container gc plan acme/gc-cancel --if-version 0 "
            "--idempotency-key hub-oci-gc-diagnostic-$(date +%s%N)",
            token,
        )
        + " > /tmp/hub-oci-gc-diagnostic.json"
        + f" && {JQ} -e '.data.run.state == \"planned\"' /tmp/hub-oci-gc-diagnostic.json; "
        + "} || { sleep 10; false; }",
        timeout=420,
    )
    diagnostic = json.loads(
        publisher.succeed("cat /tmp/hub-oci-gc-diagnostic.json")
    )["data"]["run"]
    # ProtoJSON omits zero-valued fields, so an empty plan has no count.
    assert int(diagnostic.get("candidate_object_count", 0)) == 0, diagnostic
    # Inventory waits can outlive the session JWT used to create the review.
    token = browser_session_token()

    disposable_version = json.loads(publisher.succeed(
        hub_command("registry show acme/gc-cancel", token)
    ))["data"]["registry"]["resource_version"]
    disposable_fence = json.loads(publisher.succeed(hub_command(
        "registry container gc purge-fence plan acme/gc-cancel "
        f"--action begin --if-version {shlex.quote(disposable_version)} "
        "--idempotency-key hub-oci-gc-cancel-fence-plan",
        token,
    )))["data"]["plan"]
    disposable_fence_version = next(
        value.removeprefix("resource_version=")
        for value in disposable_fence["input_versions"]
        if value.startswith("resource_version=")
    )

    def apply_disposable_fence(label):
        return hub_command(
            "registry container gc purge-fence apply "
            f"--plan-id {disposable_fence['plan_id']} "
            f"--confirm-hash {disposable_fence['confirmation_hash']} "
            f"--if-version {shlex.quote(disposable_fence_version)} "
            f"--idempotency-key {label} --yes",
            token,
        )

    # The unexpired planned review is GC work, so the fence fails closed.
    publisher.fail(apply_disposable_fence("hub-oci-gc-cancel-fence-blocked"))

    cancel_command = hub_command(
        f"registry container gc cancel acme/gc-cancel {diagnostic['run_id']} "
        f"--if-version {shlex.quote(diagnostic['resource_version'])} "
        "--idempotency-key hub-oci-gc-cancel",
        token,
    )
    cancelled = json.loads(publisher.succeed(cancel_command))["data"]["run"]
    assert cancelled["state"] == "aborted", cancelled
    assert cancelled["failure"] == "cancelled by operator before apply", cancelled
    replayed = json.loads(publisher.succeed(cancel_command))["data"]["run"]
    assert replayed == cancelled, (replayed, cancelled)
    publisher.fail(hub_command(
        "registry container gc apply "
        f"--plan-id {diagnostic['run_id']} "
        f"--confirm-hash {diagnostic['confirmation_hash']} "
        "--idempotency-key hub-oci-gc-apply-cancelled --yes",
        token,
    ))
    aborted_runs = json.loads(publisher.succeed(hub_command(
        "registry container gc list acme/gc-cancel --resource runs --state aborted",
        token,
    )))["data"]["runs"]
    assert any(
        run["run_id"] == diagnostic["run_id"] for run in aborted_runs
    ), aborted_runs

    publisher.succeed(apply_disposable_fence("hub-oci-gc-cancel-fence-apply"))
    publisher.wait_until_succeeds(
        hub_command(
            f"registry container gc purge-fence status {disposable_fence['plan_id']}",
            token,
        )
        + f" | {JQ} -e '.data.fence.post_fence_inventory_ready == true'",
        timeout=360,
    )
    # Deletion runs as an operation; --wait returns once it has succeeded and
    # reuses the operator's fence instead of acquiring another.
    reviewed(
        publisher,
        "gc-cancel-registry-delete",
        "registry delete",
        f"acme/gc-cancel --if-version {shlex.quote(disposable_version)}",
        token,
        apply_args="--wait --timeout 3m",
        timeout=240,
    )
    publisher.fail(hub_command("registry show acme/gc-cancel", token))

    # Instance-owned OCI root routes. The public registry-bound root route is
    # converted in place: the host keeps its permanent URL reservation, the
    # default registry keeps answering unnamespaced references, and the enabled
    # registry namespace additionally serves
    # `<host>/<registry-slug>/<repository>:<tag>` to unmodified clients.
    token = browser_session_token()
    public_route = next(
        item
        for item in json.loads(publisher.succeed(
            hub_command("route list registry:acme/containers", token)
        ))["data"]["routes"]
        if item["stable_id"] == "oci-public-route"
    )
    converted = reviewed(
        publisher,
        "oci-public-convert",
        "instance oci-route convert",
        "oci-public-route --stable-id oci-public-instance "
        f"--if-version {shlex.quote(public_route['resource_version'])}",
        token,
    )["data"]["result"]["route"]
    assert converted["stable_id"] == "oci-public-instance", converted
    assert converted["spec"]["default_registry"] == "acme/containers", converted
    assert converted["spec"]["enabled"], converted
    assert converted["ready"], converted
    instance_url = converted["canonical_rendered_url"]
    assert instance_url.startswith("https://hub:8443"), converted
    assert not any(
        item["stable_id"] == "oci-public-route"
        for item in json.loads(publisher.succeed(
            hub_command("route list registry:acme/containers", token)
        ))["data"]["routes"]
    )
    instance_routes = json.loads(publisher.succeed(
        hub_command("instance oci-route list", token)
    ))["data"]["routes"]
    assert [item["stable_id"] for item in instance_routes] == [
        "oci-public-instance"
    ], instance_routes
    namespace = json.loads(publisher.succeed(hub_command(
        "registry container namespace show acme/containers", token
    )))["data"]["namespace"]
    assert namespace["enabled"], namespace
    registry = json.loads(publisher.succeed(
        hub_command("registry show acme/containers", token)
    ))["data"]["registry"]
    assert registry["oci_distribution_origin"].rstrip("/") == OCI, registry
    assert registry["oci_repository_namespace"] == "acme/containers", registry

    # Unmodified clients push and pull the namespaced reference; the registry
    # keeps serving the unnamespaced form as the route's default registry.
    namespaced_push = json.loads(publisher.succeed(
        f"HOME=/var/lib/aos-oci-publisher {AOS} "
        f"--json --progress off --color never container push {DELIVERY_LAYOUT} "
        "hub:8443/acme/containers/aos:namespaced --hub https://hub:8443 "
        f"--token {shlex.quote(token)}",
        timeout=900,
    ))
    assert namespaced_push["index_digest"] == root_digest, namespaced_push
    tags = json.loads(publisher.succeed(hub_command(
        "registry container tag list acme/containers aos", token
    )))["data"]["tags"]
    namespaced_tag = next(item for item in tags if item["tag"] == "namespaced")
    assert namespaced_tag["digest"] == root_digest, namespaced_tag

    # Signed publication requires the target channel's complete partition set.
    # Create and index that channel before publishing through the namespace.
    publisher_apr(f"""
        {APR} channel init namespaced-stable {shlex.quote(signed_release)} \\
          --registry containers --key-id initial
        git -C {REGISTRY_DIR} switch namespaced-stable
        rm -rf /var/tmp/container-namespaced-channel-surface
        {APR} origin upload --registry containers \\
          --upload-url file:///var/tmp/container-namespaced-channel-surface
        {APR} verify --registry containers
        git -C {REGISTRY_DIR} switch {AUTHORING_BRANCH}
    """)
    indexed = json.loads(publisher.succeed(
        hub_command(
            "registry publish upload acme/containers",
            release_bearer,
            "--root /var/tmp/container-namespaced-channel-surface",
        ),
        timeout=900,
    ))["data"]
    assert indexed["state"] == "ready", indexed
    token = browser_session_token()

    namespaced_publish = json.loads(publisher.succeed(
        f"HOME=/var/lib/aos-oci-publisher {AOS} "
        "--json --progress off --color never container publish aos "
        "hub:8443/acme/containers/aos:namespaced-stable "
        "--release /var/tmp/container-final/container-release.json "
        "--release-layout /var/tmp/container-final/layout "
        "--signature-input /var/tmp/container-final/signature-input.json "
        "--registry acme/containers "
        "--registry-origin https://hub:8443 "
        f"--registry-token {shlex.quote(token)} "
        f"--hub {HUB} --token {shlex.quote(token)} "
        "--idempotency-key hub-oci-namespaced-commit",
        timeout=900,
    ))
    assert namespaced_publish["verification"] == "verified", namespaced_publish
    assert namespaced_publish["index_digest"] == signed_root, namespaced_publish
    consumer.succeed(
        f"{CURL} -fsS {OCI}/v2/acme/containers/aos/tags/list | {JQ} -e "
        + shlex.quote(
            '.name == "acme/containers/aos" '
            'and (.tags | index("namespaced")) '
            'and (.tags | index("namespaced-stable"))'
        )
    )
    consumer.succeed(
        f"{AOS} --json --progress off --color never container pull "
        "hub:8443/acme/containers/aos:namespaced --hub https://hub:8443 "
        "--platform linux/amd64 --format oci-layout "
        "--output /var/tmp/aos-namespaced-tag",
        timeout=900,
    )
    consumer.succeed(
        "${nerdctl} pull --platform linux/amd64 "
        "hub:8443/acme/containers/aos:namespaced",
        timeout=900,
    )
    consumer.succeed(
        "${nerdctl} pull --platform linux/amd64 "
        "hub:8443/acme/containers/aos:namespaced-stable",
        timeout=900,
    )
    consumer.succeed(
        f"${nerdctl} pull --platform linux/amd64 "
        f"hub:8443/acme/containers/aos@{root_digest}",
        timeout=900,
    )
    consumer.succeed(
        "${nerdctl} pull --platform linux/amd64 hub:8443/aos:namespaced",
        timeout=900,
    )
    consumer.fail(
        "${nerdctl} pull --platform linux/amd64 hub:8443/acme/missing/aos:latest"
    )
    consumer.fail(f"{CURL} -fsS {OCI}/v2/acme/containers/tags/list")

    # The private host still carries its registry-bound root route, so its
    # root URL reservation is burned. Binding it to an instance route is a
    # reviewed instance-administration decision, never an implicit takeover.
    private_generation = endpoint_generations["oci-private"]
    private_instance_add_args = (
        "--stable-id oci-private-instance "
        f"--endpoint oci-private --endpoint-generation {private_generation} "
        "--access hub-auth --default-registry acme/containers-private --enabled"
    )
    publisher.fail(hub_command(
        f"instance oci-route add plan {private_instance_add_args}",
        token,
        "--idempotency-key oci-private-instance-burned-plan",
    ))
    private_instance = reviewed(
        publisher,
        "oci-private-instance-create",
        "instance oci-route add",
        private_instance_add_args + " --bind-existing-reservation",
        token,
    )["data"]["result"]["route"]
    assert private_instance["ready"], private_instance
    assert "hub_auth" in private_instance["spec"]["access_policy"], private_instance
    reviewed(
        publisher,
        "containers-private-namespace-enable",
        "registry container namespace enable",
        "acme/containers-private",
        token,
    )
    consumer.succeed(
        "${nerdctl} pull --platform linux/amd64 "
        "192.168.50.11:8443/acme/containers-private/aos:private",
        timeout=900,
    )
    consumer.succeed(
        "${nerdctl} pull --platform linux/amd64 192.168.50.11:8443/aos:private",
        timeout=900,
    )
    consumer.fail(
        f"{CURL} -fsS {PRIVATE_OCI}/v2/acme/containers-private/aos/tags/list"
    )
    # Distribution requests require a repository-scoped OCI token, rather
    # than the Hub access token used by the CLI's credential exchange.
    private_pull_token = repository_token(
        consumer, PRIVATE_OCI, "192.168.50.11:8443",
        "acme/containers-private/aos", "pull", client_secret,
    )
    consumer.succeed(
        f"{CURL} -fsS -H {shlex.quote(f'Authorization: Bearer {private_pull_token}')} "
        f"{PRIVATE_OCI}/v2/acme/containers-private/aos/tags/list | {JQ} -e "
        + shlex.quote('.name == "acme/containers-private/aos"')
    )

    # Namespace exposure blocks catalog retirement exactly like an enabled
    # registry-bound OCI route.
    registry = json.loads(publisher.succeed(
        hub_command("registry show acme/containers", token)
    ))["data"]["registry"]
    retirement = json.loads(publisher.succeed(hub_command(
        "registry container gc plan acme/containers --retire-registry "
        f"--if-version {shlex.quote(registry['resource_version'])} "
        "--idempotency-key hub-oci-namespace-retirement-plan",
        token,
    ), timeout=240))["data"]
    assert retirement["run"]["state"] == "failed", retirement
    assert any(
        blocker["kind"] == "oci_route_enabled" for blocker in retirement["blockers"]
    ), retirement

    # Registry deletion never touches instance routes: an enabled namespace
    # refuses deletion, and deleting the registry afterwards leaves the host
    # route serving every other registry.
    reviewed(
        publisher,
        "scratch-registry-create",
        "registry create",
        "--org acme --name scratch --visibility public",
        token,
    )
    reviewed(
        publisher,
        "scratch-namespace-enable",
        "registry container namespace enable",
        "acme/scratch",
        token,
    )
    scratch = json.loads(publisher.succeed(
        hub_command("registry show acme/scratch", token)
    ))["data"]["registry"]
    blocked_delete = json.loads(publisher.succeed(hub_command(
        f"registry delete plan acme/scratch --if-version {shlex.quote(scratch['resource_version'])}",
        token,
        "--idempotency-key scratch-delete-blocked-plan",
    )))["data"]["plan"]
    publisher.fail(hub_command(
        "registry delete apply",
        token,
        f"--plan-id {shlex.quote(blocked_delete['plan_id'])} "
        f"--confirm-hash {shlex.quote(blocked_delete['confirmation_hash'])} "
        "--yes --idempotency-key scratch-delete-blocked-apply",
    ))
    publisher.succeed(hub_command("registry show acme/scratch", token))
    reviewed(
        publisher,
        "scratch-namespace-disable",
        "registry container namespace disable",
        "acme/scratch",
        token,
    )
    scratch = json.loads(publisher.succeed(
        hub_command("registry show acme/scratch", token)
    ))["data"]["registry"]
    scratch_fence = json.loads(publisher.succeed(hub_command(
        "registry container gc purge-fence plan acme/scratch "
        f"--action begin --if-version {shlex.quote(scratch['resource_version'])} "
        "--idempotency-key scratch-purge-plan",
        token,
    )))["data"]["plan"]
    publisher.succeed(hub_command(
        "registry container gc purge-fence apply "
        f"--plan-id {shlex.quote(scratch_fence['plan_id'])} "
        f"--confirm-hash {shlex.quote(scratch_fence['confirmation_hash'])} "
        f"--if-version {shlex.quote(scratch['resource_version'])} "
        "--idempotency-key scratch-purge-apply --yes",
        token,
    ))
    scratch = json.loads(publisher.succeed(
        hub_command("registry show acme/scratch", token)
    ))["data"]["registry"]
    # Deletion runs as an operation; --wait returns once it has succeeded.
    reviewed(
        publisher,
        "scratch-registry-delete",
        "registry delete",
        f"acme/scratch --if-version {shlex.quote(scratch['resource_version'])}",
        token,
        apply_args="--wait --timeout 3m",
        timeout=240,
    )
    publisher.fail(hub_command("registry show acme/scratch", token))
    surviving = json.loads(publisher.succeed(
        hub_command("instance oci-route show oci-public-instance", token)
    ))["data"]["route"]
    assert surviving["canonical_rendered_url"] == instance_url, surviving
    assert surviving["ready"], surviving
    assert surviving["resource_version"] == converted["resource_version"], surviving
    consumer.succeed(f"{CURL} -fsS {OCI}/v2/")
    consumer.succeed(
        "${nerdctl} pull --platform linux/amd64 "
        "hub:8443/acme/containers/aos:namespaced",
        timeout=900,
    )
    consumer.succeed(
        "${nerdctl} pull --platform linux/amd64 hub:8443/aos:latest",
        timeout=900,
    )

    # A disabled instance route hands /v2 back to the registry-bound root
    # route of the same host; removal requires the disabled state and keeps
    # the host reservation bound to the instance.
    private_instance = json.loads(publisher.succeed(
        hub_command("instance oci-route show oci-private-instance", token)
    ))["data"]["route"]
    publisher.fail(hub_command(
        "instance oci-route remove plan oci-private-instance "
        f"--if-version {shlex.quote(private_instance['resource_version'])}",
        token,
        "--idempotency-key oci-private-instance-remove-enabled-plan",
    ))
    private_instance = reviewed(
        publisher,
        "oci-private-instance-disable",
        "instance oci-route update",
        "oci-private-instance --disable "
        f"--if-version {shlex.quote(private_instance['resource_version'])}",
        token,
    )["data"]["result"]["route"]
    # ProtoJSON omits false booleans, so a disabled route has no flag.
    assert not private_instance["spec"].get("enabled", False), private_instance
    consumer.succeed(
        "${nerdctl} pull --platform linux/amd64 192.168.50.11:8443/aos:private",
        timeout=900,
    )
    consumer.fail(
        "${nerdctl} pull --platform linux/amd64 "
        "192.168.50.11:8443/acme/containers-private/aos:private"
    )
    reviewed(
        publisher,
        "oci-private-instance-remove",
        "instance oci-route remove",
        "oci-private-instance "
        f"--if-version {shlex.quote(private_instance['resource_version'])}",
        token,
    )
    publisher.fail(hub_command("instance oci-route show oci-private-instance", token))
    publisher.fail(hub_command(
        "instance oci-route add plan --stable-id oci-private-instance-again "
        f"--endpoint oci-private --endpoint-generation {private_generation} "
        "--access hub-auth",
        token,
        "--idempotency-key oci-private-instance-again-plan",
    ))

    # The published registry's deletion review reports its structured
    # blockers, and the apply is refused with the same breakdown.
    blocked = json.loads(publisher.succeed(hub_command(
        f"registry delete plan acme/containers --if-version {shlex.quote(registry_version)}",
        token,
        "--idempotency-key hub-oci-delete-blocked-plan",
    )))["data"]
    readiness = blocked["readiness"]
    assert readiness["verdict"] == "blocked", readiness
    assert int(readiness["blockers"]["repositories"]) > 0, readiness
    assert any(
        "OCI repositories" in reason for reason in readiness["blocking_reasons"]
    ), readiness
    status, refused_stdout, refused_stderr = publisher.execute(hub_command(
        "registry delete apply",
        token,
        " ".join([
            "--plan-id", shlex.quote(blocked["plan"]["plan_id"]),
            "--confirm-hash", shlex.quote(blocked["plan"]["confirmation_hash"]),
            "--idempotency-key hub-oci-delete-blocked-apply --yes --wait",
        ]),
    ) + " 2>&1")
    refused = (refused_stdout + refused_stderr).decode("utf-8", errors="replace")
    assert status != 0, refused
    assert "failed_precondition" in refused and "OCI repositories" in refused, refused
    publisher.succeed(hub_command("registry show acme/containers", token))

    # An empty registry whose placement was never scanned or inventoried is
    # deleted by one reviewed apply: the operation scans, fences, collects a
    # fresh empty inventory, and deletes without any other operator step.
    reviewed(
        publisher,
        "oneclick-registry-create",
        "registry create",
        "--org acme --name oneclick --visibility public",
        token,
    )
    reviewed(
        publisher,
        "oneclick-placement-create",
        "placement add",
        "registry:acme/oneclick primary --binding instance-default "
        "--prefix oneclick --kind complete --desired-state active --read enabled",
        token,
    )
    oneclick = json.loads(publisher.succeed(
        hub_command("registry show acme/oneclick", token)
    ))["data"]["registry"]
    planned = json.loads(publisher.succeed(hub_command(
        "registry delete plan acme/oneclick "
        f"--if-version {shlex.quote(oneclick['resource_version'])}",
        token,
        "--idempotency-key hub-oci-delete-oneclick-plan",
    )))["data"]
    assert planned["readiness"]["verdict"] == "automatic", planned
    assert not planned["readiness"].get("blocking_reasons"), planned
    deleted = json.loads(publisher.succeed(hub_command(
        "registry delete apply",
        token,
        " ".join([
            "--plan-id", shlex.quote(planned["plan"]["plan_id"]),
            "--confirm-hash", shlex.quote(planned["plan"]["confirmation_hash"]),
            "--idempotency-key hub-oci-delete-oneclick-apply --yes --wait --timeout 3m",
        ]),
    ), timeout=240))["data"]
    assert deleted["operation"]["operation"]["state"] == "succeeded", deleted
    assert deleted["deletion"]["phase"] == "deleted", deleted
    assert deleted["deletion"]["fence_acquired"] is True, deleted
    publisher.fail(hub_command("registry show acme/oneclick", token))
  '';
}
