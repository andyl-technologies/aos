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
    hubRuntimeConfiguration = {
      aos.security.pki.certificates = [caCertificate];
      aos.networkPolicy.allowedTCP = [443];
      aos.registry-hub =
        fixture.hubSystem.config.aos.registry-hub
        // {
          inherit deploymentId externalUrl;
          listen = "0.0.0.0:443";
          releaseReceiptKeyId = publicationKeyId;
          channelReceiptKeyId = channelKeyId;
          credentials =
            fixture.hubSystem.config.aos.registry-hub.credentials
            // {
              releaseReceiptKey = "release-fleet-publication-seed";
              channelReceiptKey = "release-fleet-channel-seed";
              releasePublicationKeys = "release-fleet-publication-keys";
              qualificationKeys = "release-fleet-qualification-keys";
              domainProbeSignerManifest = "release-fleet-probe-signers";
              tlsCertificate = "release-fleet-tls-certificate";
              tlsPrivateKey = "release-fleet-tls-private-key";
            };
        };
    };
    hubHostModule = pkgs.writeTextFile {
      name = "release-pipeline-${deploymentId}-runtime-configuration";
      destination = "/module.nix";
      text = "{...}: builtins.fromJSON ${builtins.toJSON (builtins.toJSON hubRuntimeConfiguration)}";
    };
  in
    fixture.hubSystem.extendModules {
      modules = [
        ({lib, ...}: {
          aos.registry-hub = {
            inherit deploymentId;
            externalUrl = lib.mkForce externalUrl;
            listen = lib.mkForce "0.0.0.0:443";
            releaseReceiptKeyId = publicationKeyId;
            channelReceiptKeyId = channelKeyId;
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
          aos.activation.stages.host.configuration = lib.mkForce (
            lib.remove "${fixture.hubRuntimeModule}/module.nix"
            fixture.hubSystem.config.aos.activation.stages.host.configuration
            ++ ["${hubHostModule}/module.nix"]
          );
          aos.security.pki.certificates = [caCertificate];
          aos.firewall.allowedTCP = [443];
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
        })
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
  publisherHostModule = pkgs.writeTextFile {
    name = "release-pipeline-publisher-runtime-configuration";
    destination = "/module.nix";
    text = "{...}: builtins.fromJSON ${builtins.toJSON (builtins.toJSON {
      aos.security.pki.certificates = [caCertificate];
    })}";
  };
  publisherSystem = fixture.publisherSystem.extendModules {
    modules = [
      {
        # The canonical release publisher exercises the complete AOS CLI and
        # APR surface. Keep the closure audit enforced with narrow headroom
        # above the measured ~1110 MiB closure with qualification adapters and
        # full Git's Python and Perl runtime helpers.
        aos.image.budgets = {
          maxRuntimeClosureMiB = lib.mkForce 1152;
          # The same publishing tools produce a measured ~810 MiB root image.
          maxRootMiB = lib.mkForce 864;
          # The complete compressed raw disk reaches ~890 MiB.
          maxDownloadMiB = lib.mkForce 944;
        };
        aos.security.pki.certificates = [caCertificate];
        aos.activation.stages.host.configuration = ["${publisherHostModule}/module.nix"];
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
      import json
      import shlex
      import textwrap

      AOS = "NO_PROXY='*' no_proxy='*' SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt ${pkgs.aos}/bin/aos"
      APR = "${pkgs.aos.apr}/bin/apr"
      CAT = "${pkgs.coreutils}/bin/cat"
      CURL = "${pkgs.curl}/bin/curl --noproxy '*' --cacert /etc/ssl/certs/ca-certificates.crt"
      JQ = "${pkgs.jq}/bin/jq"
      NIX_STORE = "${pkgs.nix}/bin/nix-store"
      MOUNT = "${pkgs.util-linux}/bin/mount"
      FINDMNT = "${pkgs.util-linux}/bin/findmnt"
      FIXTURE = "${releaseTool}/bin/aos-release-fleet-fixture"
      CLOSURE_INFO = "${publisherClosureInfo}"
      PACKAGES = ${builtins.toJSON (builtins.map toString matrixPackages)}
      STAGING = "https://aos.staging.andyl.org"
      PRODUCTION = "https://aos.andyl.org"
      PROBE_KEY = "${fixture.probePublicKey}"
      OPERATOR_PATH = ":".join([
          "${pkgs.coreutils}/bin", "${pkgs.gawk}/bin", "${pkgs.git}/bin",
          "${pkgs.grep}/bin", "${pkgs.sed}/bin", "${pkgs.nix}/bin",
      ])


      def add_operator_path(machine):
          execute = machine.execute
          def wrapped(command, timeout=300):
              return execute(
                  f"export PATH={shlex.quote(OPERATOR_PATH)}:$PATH NO_PROXY='*' no_proxy='*'\n" + command,
                  timeout=timeout,
              )
          machine.execute = wrapped


      for guest in (production, publisher, staging):
          add_operator_path(guest)


      def hub_command(url, subcommand, token, mutation=""):
          return (
              f"{AOS} --json hub {subcommand} --hub {shlex.quote(url)} "
              f"--token {shlex.quote(token)} {mutation}"
          )


      def reviewed(url, label, action_path, plan_args, token, apply_args="", timeout=120):
          planned = json.loads(publisher.succeed(hub_command(
              url, f"{action_path} plan {plan_args}", token,
              f"--idempotency-key {shlex.quote(label + '-plan')}",
          ), timeout=timeout))
          plan = planned["data"]["plan"]
          assert plan["effects"], plan
          apply_flags = [
              "--plan-id", shlex.quote(plan["plan_id"]),
              "--confirm-hash", shlex.quote(plan["confirmation_hash"]),
              "--yes --idempotency-key", shlex.quote(label + "-apply"),
          ]
          if apply_args:
              apply_flags.append(apply_args)
          return json.loads(publisher.succeed(hub_command(
              url, f"{action_path} apply", token,
              " ".join(apply_flags),
          ), timeout=timeout))


      def reviewed_control(url, label, plan_command, apply_command, token, timeout=120):
          planned = json.loads(publisher.succeed(hub_command(
              url, plan_command, token,
              f"--idempotency-key {shlex.quote(label + '-plan')}",
          ), timeout=timeout))
          plan = planned["data"]["plan"]
          return json.loads(publisher.succeed(hub_command(
              url, apply_command, token,
              " ".join([
                  "--plan-id", shlex.quote(plan["plan_id"]),
                  "--confirm-hash", shlex.quote(plan["confirmation_hash"]),
                  "--yes --idempotency-key", shlex.quote(label + "-apply"),
              ]),
          ), timeout=timeout))


      def console_session(url):
          # Signs in to the Hub console as root and returns its session cookie
          # and CSRF token, which approve device logins and mint session tokens.
          return publisher.succeed(textwrap.dedent(f"""
              set -eu
              headers=$(mktemp)
              page=$(mktemp)
              {CURL} -sS -D "$headers" -o /dev/null -X POST \\
                --data-urlencode 'email=fleet-root@example.test' \\
                --data-urlencode 'password=fleet-root-password' {url}/login/password
              cookie=$(sed -n 's/^set-cookie: \\([^;]*\\).*/\\1/ip' "$headers" | head -n1)
              {CURL} -sS -H "Cookie: $cookie" {url}/-/instance > "$page"
              csrf=$(sed -n 's/.*name="aos-session-csrf" content="\\([^"]*\\)".*/\\1/p' "$page" | head -n1)
              test -n "$cookie" && test -n "$csrf"
              printf '%s\\n%s\\n' "$cookie" "$csrf"
          """), timeout=120).splitlines()


      def device_login(url, config_home):
          # Runs the real `aos hub login` device ceremony and approves it as
          # root, leaving a renewable profile for `url` active in config_home.
          cookie, csrf = console_session(url)
          publisher.succeed(textwrap.dedent(f"""
              set -eu
              mkdir -p {config_home}
              output=$(mktemp)
              AOS_CONFIG_HOME={config_home} {AOS} hub login --hub {url} >"$output" 2>&1 &
              login=$!
              code=
              for attempt in $(seq 1 600); do
                code=$(grep -Eo '[A-Z0-9]{{4}}-[A-Z0-9]{{4}}' "$output" | head -n1 || true)
                test -n "$code" && break
                kill -0 "$login" 2>/dev/null || {{ cat "$output" >&2; exit 1; }}
                sleep 0.1
              done
              test -n "$code" || {{ kill "$login"; cat "$output" >&2; exit 1; }}
              {CURL} -fsS -o /dev/null -X POST -H {shlex.quote("Cookie: " + cookie)} \\
                -H 'Origin: {url}' --data-urlencode {shlex.quote("csrf=" + csrf)} \\
                --data-urlencode "user_code=$code" --data-urlencode 'decision=approve' \\
                {url}/activate
              wait "$login" || {{ cat "$output" >&2; exit 1; }}
              cat "$output"
          """), timeout=180)
          whoami = json.loads(publisher.succeed(
              f"AOS_CONFIG_HOME={config_home} {AOS} --json hub whoami --hub {url}"
          ))
          assert whoami["data"]["email"] == "fleet-root@example.test", whoami


      def initialize_hub(machine, url, suffix):
          machine.succeed(textwrap.dedent(f"""
              systemctl stop aos-hub.service
              printf '%s\\n' 'fleet-root-password' | \\
                ${pkgs.systemd}/bin/systemd-run --pipe --wait --collect \\
                  --uid=aos-hub --gid=aos-hub \\
                  ${pkgs.aos-hub}/bin/aos-hub --root /var/lib/aos-hub init \\
                    --root-email fleet-root@example.test --root-password-stdin
              install -d -o aos-hub -g aos-hub -m 0750 /var/lib/aos-hub/storage/andyl
              systemctl start aos-hub.service
          """), timeout=180)
          machine.succeed("systemctl is-active --quiet aos-hub.service")
          machine.wait_until_succeeds(f"{CURL} -fsS {url}/healthz", timeout=120)
          machine.succeed(
              f'test "$({CURL} -fsS {url}/.well-known/aos-deployment)" = fleet-{suffix}-v1'
          )
          return machine.succeed(textwrap.dedent(f"""
              set -eu
              headers=/tmp/hub-login.headers
              page=/tmp/hub-console.html
              {CURL} -sS -D "$headers" -o /dev/null -X POST \\
                --data-urlencode 'email=fleet-root@example.test' \\
                --data-urlencode 'password=fleet-root-password' {url}/login/password
              cookie=$(sed -n 's/^set-cookie: \\([^;]*\\).*/\\1/ip' "$headers" | head -n1)
              {CURL} -sS -H "Cookie: $cookie" {url}/-/instance > "$page"
              csrf=$(sed -n 's/.*name="aos-session-csrf" content="\\([^"]*\\)".*/\\1/p' "$page" | head -n1)
              {CURL} -fsS -X POST -H "Cookie: $cookie" -H 'Origin: {url}' \\
                -H "x-aos-csrf: $csrf" -H 'x-aos-console-route: /-/instance' \\
                {url}/-/auth/session-token | {JQ} -er .accessToken
          """), timeout=120).strip()


      def configure_registry(url, token, suffix, trust):
          reviewed(url, f"{suffix}-org", "org create", "--slug andyl --display-name 'Andyl release fleet'", token)
          org = json.loads(publisher.succeed(hub_command(url, "org show andyl", token)))["data"]["organization"]
          scope = org["stable_id"]
          reviewed(url, f"{suffix}-network", "network-policy grant", f"instance:public --consumer-scope {shlex.quote(scope)}", token)
          reviewed(url, f"{suffix}-binding", "binding grant", f"instance:default --consumer-scope {shlex.quote(scope)}", token)
          reviewed_control(url, f"{suffix}-controller-account", "org service-account create plan andyl fleet-controller", "org service-account create apply", token)
          reviewed_control(
              url, f"{suffix}-controller-role",
              f"org member set-role plan --principal-kind service_account --principal andyl/fleet-controller --scope {shlex.quote(scope)} --role owner --if-version absent",
              "org member set-role apply", token,
          )
          issued = reviewed_control(
              url, f"{suffix}-controller-token",
              f"access-token issue plan {shlex.quote(scope)} --owner service_account:andyl/fleet-controller --permission endpoint.read --permission endpoint.manage --ttl-secs 3600 --comment fleet-release-controller",
              "access-token issue apply", token,
          )
          secret = issued["data"]["result"]["secret"]
          grant = json.loads(publisher.succeed(
              f"{CURL} -fsS -X POST -H 'Content-Type: application/x-www-form-urlencoded' "
              f"-H 'Authorization: Bearer {secret}' --data-urlencode "
              f"'grant_type=urn:aos:params:oauth:grant-type:provisioning-token' {url}/oauth2/token"
          ))
          controller_token = grant["access_token"]
          reviewed(url, f"{suffix}-registry", "registry create", f"--org andyl --name main --visibility public --trust-key {shlex.quote(trust)}", token)
          reviewed(url, f"{suffix}-placement", "placement add", "registry:andyl/main primary --binding instance-default --prefix registries/main --kind complete --desired-state active --read enabled", token)
          placement = json.loads(publisher.succeed(hub_command(url, "placement show registry:andyl/main primary", token)))["data"]["placement"]
          reviewed(url, f"{suffix}-scan", "placement scan", f"registry:andyl/main primary --if-version {shlex.quote(placement['resource_version'])}", token, apply_args="--wait --timeout 2m", timeout=180)
          placement = json.loads(publisher.succeed(hub_command(url, "placement show registry:andyl/main primary", token)))["data"]["placement"]
          reviewed(url, f"{suffix}-promote-placement", "placement promote", f"registry:andyl/main primary --if-version {shlex.quote(placement['resource_version'])}", token)
          hostname = url.removeprefix("https://")
          reviewed(url, f"{suffix}-domain", "domain add", f"{hostname} --org andyl", token)
          endpoint_id = f"fleet-{suffix}-endpoint"
          reviewed(
              url, f"{suffix}-endpoint", "endpoint add",
              f"{url} --stable-id {endpoint_id} --org andyl --network-policy instance:public@1 --ingress hub --listener-provider hub-native --listener-resource-id aos-hub.service --tls-provider hub-managed --certificate-ref credential:release-fleet-tls-certificate --probe-provider native-file --probe-signer-secret-ref fleet-probe-v1 --probe-public-key {PROBE_KEY}",
              token,
          )
          endpoint = json.loads(publisher.succeed(hub_command(url, f"endpoint show {endpoint_id}", token)))["data"]["endpoint"]
          generation = int(endpoint["desired_generation"])
          observation = {
              "stableId": endpoint_id,
              "expectedObservationVersion": endpoint["resource_version"],
              "controllerLeaseId": f"fleet-{suffix}-lease",
              "controllerGeneration": 1,
              "observation": {
                  "observedGeneration": generation,
                  "boundaryRevision": endpoint["desired"]["boundary_revision"],
                  "state": "healthy", "listenerObserved": True, "tlsObserved": True,
              },
          }
          publisher.succeed(
              f"{CURL} -fsS -X POST -H 'Content-Type: application/json' -H 'Connect-Protocol-Version: 1' "
              f"-H 'Authorization: Bearer {controller_token}' --data {shlex.quote(json.dumps(observation))} "
              f"{url}/aos.hub.v1.DeliveryControllerService/ReportEndpoint"
          )
          reviewed(url, f"{suffix}-route", "route add", f"registry:andyl/main --stable-id fleet-{suffix}-route --endpoint {endpoint_id}@{generation} --base-path /andyl/main --mode hub-proxy --placement primary --serves git --serves cache --serves web --access public", token)
          routes = json.loads(publisher.succeed(hub_command(url, "route list registry:andyl/main", token)))["data"]["routes"]
          route = next(item for item in routes if item["stable_id"] == f"fleet-{suffix}-route")
          reviewed(url, f"{suffix}-enable-route", "route enable", f"fleet-{suffix}-route --if-version {shlex.quote(route['resource_version'])}", token)
          for audience in ("git", "nix_cache", "web"):
              reviewed(url, f"{suffix}-canonical-{audience}", "route canonical", f"registry:andyl/main fleet-{suffix}-route --audience {audience}", token)


      staging_token = initialize_hub(staging, STAGING, "staging")
      production_token = initialize_hub(production, PRODUCTION, "production")

      publisher.succeed(textwrap.dedent(f"""
          set -eu
          mkdir -p /run/aos-host-store
          {MOUNT} -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,ro aos-host-store /run/aos-host-store
          while IFS= read -r store_path; do
            test -e "$store_path" && continue
            source_path="/run/aos-host-store/$(basename "$store_path")"
            if [ -d "$source_path" ]; then
              mkdir "$store_path"
              {MOUNT} --bind "$source_path" "$store_path"
            elif [ -f "$source_path" ]; then
              touch "$store_path"
              {MOUNT} --bind "$source_path" "$store_path"
            elif [ -L "$source_path" ]; then
              ln -s "$(readlink "$source_path")" "$store_path"
            else
              exit 1
            fi
          done < "/run/aos-host-store/$(basename {CLOSURE_INFO})/store-paths"
          {NIX_STORE} --load-db < "/run/aos-host-store/$(basename {CLOSURE_INFO})/registration"
          {FINDMNT} -rn -t 9p -o OPTIONS /run/aos-host-store | grep -qw ro
      """), timeout=180)
      for path in PACKAGES:
          publisher.succeed(f"{NIX_STORE} --check-validity {shlex.quote(path)}")
          publisher.fail(f"touch {shlex.quote(path)}/must-remain-read-only")

      trust = publisher.succeed(textwrap.dedent(f"""
          set -eu
          export HOME=/var/lib/aos-release-publisher USER=publisher
          mkdir -p "$HOME"
          generated=$({APR} keys generate initial --registry main 2>&1)
          printf '%s\\n' "$generated" | awk '/Public key:/ {{print $NF; exit}}'
      """), timeout=120).strip()
      configure_registry(STAGING, staging_token, "staging", trust)
      configure_registry(PRODUCTION, production_token, "production", trust)

      publisher.succeed(textwrap.dedent(f"""
          set -eu
          export HOME=/var/lib/aos-release-publisher USER=publisher NIX_REMOTE=""
          export NIX_CONF_DIR="$HOME/.config/nix"
          mkdir -p "$NIX_CONF_DIR" /var/tmp/nars
          printf 'experimental-features = nix-command\\nsandbox = false\\nbuild-users-group =\\n' > "$NIX_CONF_DIR/nix.conf"
          git config --global user.name 'Fleet Release Publisher'
          git config --global user.email 'release-publisher@example.test'
          key="$HOME/.config/apm/keys/main-initial.key"
          {APR} create main --trust-key {shlex.quote(trust)} --trust-key-id initial --key "$key"
          for path in {' '.join(PACKAGES)}; do
            {NIX_STORE} --dump "$path" > "/var/tmp/nars/$(basename "$path").nar"
          done
      """), timeout=600)
      SOURCE_REGISTRY = "/var/lib/aos-release-publisher/.local/share/apm/registries/main"

      # Both Hubs hold the registry's topology row and nothing else: a
      # release cannot read a base from either, so it is the registry's first.
      for url, token in ((STAGING, staging_token), (PRODUCTION, production_token)):
          listed = json.loads(publisher.succeed(
              hub_command(url, "registry publish list andyl/main", token)
          ))
          assert not listed["data"].get("publications"), listed

      # Staging is reached only through an approved device-login profile.
      HUB_CONFIG_HOME = "/var/lib/aos-release-publisher/hub-config"
      device_login(STAGING, HUB_CONFIG_HOME)
      OPERATOR = f"AOS_CONFIG_HOME={HUB_CONFIG_HOME} AOS_ROOT=/var/tmp/release-source {AOS}"

      release_key = "/var/tmp/release-trust/release.pub"
      qualification_key = "/var/tmp/release-trust/qualification.pub"
      staging_key = "/var/tmp/staging.pub"
      production_key = "/var/tmp/production.pub"
      channel_key = "/var/tmp/channel.pub"
      CONFIG = "/var/tmp/release-config/maintainer.toml"
      WORK = "/var/tmp/release-work"
      maintainer_config = textwrap.dedent(f"""
          schema_version = "aos.release.maintainer-config/v1"
          work_root = "/var/tmp/release-work-root"
          fitness_root = "/var/tmp/release-fitness-attestations"
          registry = "andyl/main"
          protected_branch = "master"
          contributor_authorization = "/var/tmp/release-config/authorization.json"
          retention_policy = "/var/tmp/release-config/fleet-retention-v1.md"
          restricted_operator_policy = "/var/tmp/release-config/operator.md"

          [git]
          name = "AOS Release Fleet"
          email = "release-fleet@example.test"

          # No token_credential: the active `aos hub login` profile for this
          # origin authenticates every staging operation.
          [surfaces.staging]
          kind = "hub"
          origin = "{STAGING}"
          identity = "fleet-staging-v1"
          receipt_keys = ["staging-publication-v1={staging_key}"]

          [surfaces.production]
          kind = "hub"
          origin = "{PRODUCTION}"
          identity = "fleet-production-v1"
          receipt_keys = ["production-publication-v1={production_key}"]
          token_credential = "/var/tmp/release-config/production-token"

          [signer]
          executable = "{FIXTURE}"
          provider_revision = "fleet-provider-v1"

          [signer.roles.release-evidence]
          key_id = "release-evidence-v1"
          public_key = "/var/tmp/release-config/release-evidence-v1.pub"
          verification_identity = "fleet-release-evidence-authority"
      """)
      publisher.succeed(textwrap.dedent(f"""
          set -eu
          mkdir -p /var/tmp/release-config /var/tmp/release-source {WORK}
          cd /var/tmp/release-config
          printf '%s\\n' '{{"authorized":true}}' > authorization.json
          printf '# Fleet retention\\n' > fleet-retention-v1.md
          printf '# Fleet operator policy\\n' > operator.md
          printf '%s\\n' 'fleet-release-evidence-v1' > release-evidence-v1.pub
          printf '%s\\n' {shlex.quote(production_token)} > production-token
          chmod 0600 production-token
          printf '%s' {shlex.quote(maintainer_config)} > maintainer.toml
          printf '[]\\n' > images.json
          # The fleet carries no AOS source checkout: `new` reuses the
          # contract already exported into its work directory, exactly as a
          # resumed `new` does, and --request-only stops before the
          # Nix-evaluated planning leaf.
          printf '%s\\n' 'throw "the release fleet has no AOS source checkout"' \\
            > /var/tmp/release-source/default.nix
          {FIXTURE} contract {WORK}/contract.json
      """), timeout=120)

      def new(flags, expect_success=True):
          command = (
              f"{OPERATOR} maintain release new --config {CONFIG} --work {WORK} "
              "--registry andyl/main --version 2026.9.0-rc.1 --release-id aos-2026.9.0-rc.1 "
              f"--images /var/tmp/release-config/images.json --request-only {flags}"
          )
          status, stdout, stderr = publisher.execute(command + " 2>&1", timeout=300)
          output = (stdout + stderr).decode("utf-8", errors="replace")
          print(output)
          assert (status == 0) == expect_success, output
          return output

      # The ordinary path refuses an unbootstrapped staging surface and names
      # the first-release input instead of inventing a base.
      refused = new("", expect_success=False)
      assert "--first-release --source-registry" in refused, refused

      # A dirty authoring clone cannot supply the first base.
      publisher.succeed(f"touch {SOURCE_REGISTRY}/stray")
      refused = new(f"--first-release --source-registry {SOURCE_REGISTRY}", expect_success=False)
      assert "not clean" in refused, refused
      publisher.succeed(f"rm {SOURCE_REGISTRY}/stray")

      print("==> planning the registry's first release from its root commit")
      new(f"--first-release --source-registry {SOURCE_REGISTRY}")
      request = json.loads(publisher.succeed(f"{CAT} {WORK}/request.json"))
      base_commit = publisher.succeed(f"git -C {SOURCE_REGISTRY} rev-parse HEAD").strip()
      assert len(base_commit) == 64, base_commit
      assert request["first_release"] is True, request
      assert request["registry_base_commit"] == base_commit, request
      assert request["registry_base_generation"] == 0, request

      # The base surface is the clone's root commit as a static origin.
      publisher.succeed(textwrap.dedent(f"""
          set -eu
          export HOME=/var/lib/aos-release-publisher USER=publisher
          mkdir -p /var/tmp/base-surface
          {APR} origin upload --registry main --upload-url file:///var/tmp/base-surface
      """), timeout=300)
      head = publisher.succeed(f"{CAT} /var/tmp/base-surface/HEAD").strip()
      assert head.startswith("ref: "), head
      head_ref = head.removeprefix("ref: ")
      refs = publisher.succeed(f"{CAT} /var/tmp/base-surface/info/refs").splitlines()
      served = next(line.split("\t", 1)[0] for line in refs if line.split("\t", 1)[1] == head_ref)
      assert served == base_commit, (served, base_commit)

      nar_paths = [f"/var/tmp/nars/{path.rsplit('/', 1)[1]}.nar" for path in PACKAGES]
      publisher.succeed(
          " ".join([
              FIXTURE, "prepare", "/var/tmp/base-surface", "/var/tmp/release-surface",
              "/var/tmp/release-predecessor", "/var/tmp/release-trust", f"{WORK}/request.json",
              *map(shlex.quote, nar_paths),
          ]),
          timeout=300,
      )
      publisher.succeed(textwrap.dedent(f"""
          printf '%s\\n' '/RckOFqgx1tk+3jNYC+h2ZH96/drE8WO1wLqyDXp9hg=' > {staging_key}
          printf '%s\\n' 'Zr5+Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo=' > {production_key}
          printf '%s\\n' 'C1E62bSSQBXKCQLtB5BE06xdvsIwbwaUjBDajrbjny0=' > {channel_key}
      """))

      BUNDLE = "/var/tmp/release-surface"
      PLAN = f"{BUNDLE}/release-plan.json"
      DESTINATION = "production/candidate"
      TRUSTED = f"--trusted-key release-evidence-v1={release_key}"
      QUALIFICATION_KEY = f"--qualification-key qualification-v1={qualification_key}"
      STAGING_RECEIPT_KEY = f"staging-publication-v1={staging_key}"
      PRODUCTION_RECEIPT_KEY = f"production-publication-v1={production_key}"

      def bootstrap(environment, output, expect_success=True):
          intent = f"/var/tmp/bootstrap-{environment}-intent.json"
          publisher.succeed(
              f"test -e {intent} || {FIXTURE} bootstrap-intent {PLAN} {environment} {intent}"
          )
          command = (
              f"{OPERATOR} maintain release step bootstrap --plan {PLAN} "
              f"--registry-surface /var/tmp/base-surface --environment {environment} "
              f"--signed-intent {intent} --approval-key release-evidence-v1={release_key} "
              f"--config {CONFIG} --output {output}"
          )
          status, stdout, stderr = publisher.execute(command + " 2>&1", timeout=900)
          printed = (stdout + stderr).decode("utf-8", errors="replace")
          print(printed)
          assert (status == 0) == expect_success, printed
          return printed

      # Signed intents bind this exact plan, so the base goes to staging
      # first, then production; neither surface accepts a second base.
      print("==> bootstrapping the approved base on staging, then production")
      for environment in ("staging", "production"):
          output = f"/var/tmp/bootstrap-{environment}"
          bootstrap(environment, output)
          evidence = json.loads(publisher.succeed(f"{CAT} {output}/bootstrap-evidence.json"))
          assert evidence["default_commit"] == base_commit, evidence
          assert evidence["environment"] == environment, evidence
      repeated = bootstrap("production", "/var/tmp/bootstrap-repeat", expect_success=False)
      assert "already contains a publication" in repeated, repeated
      refused = new(f"--first-release --source-registry {SOURCE_REGISTRY}", expect_success=False)
      assert "without any publication" in refused, refused

      # The functional profile of production/candidate demands fresh
      # storage-restore, alert-delivery, authority-recovery, and hub-restore
      # attestations bound to the production Hub, the plan's signer roster,
      # and the live identities the fixture reports for these flags.
      fitness_flags = json.loads(publisher.succeed(
          f"{FIXTURE} fitness {PLAN} /var/tmp/release-fitness-attestations"
      ))
      FITNESS = " ".join([
          "--fitness /var/tmp/release-fitness-attestations",
          f"--tooling-digest {fitness_flags['tooling_digest']}",
          f"--alert-config-digest {fitness_flags['alert_config_digest']}",
          f"--hub-schema {fitness_flags['hub_schema']}",
      ])

      # Both publications upload and publicly read back a complete
      # registry/cache snapshot. Cold two-vCPU Hub guests need explicit
      # headroom for that production-shaped object count; the narrower
      # qualification executors retain their separate 15-minute bound.
      # Staging publication authenticates through the login profile.
      print("==> publishing the signed bundle to staging/candidate")
      publisher.succeed(textwrap.dedent(f"""
          set -eu
          {AOS} maintain release step verify {BUNDLE} {TRUSTED}
          {OPERATOR} maintain release step publish --to staging/candidate --bundle {BUNDLE} \\
            --journal /var/tmp/release-trust/release-journal.jsonl {TRUSTED} \\
            --receipt-key {STAGING_RECEIPT_KEY} \\
            --config {CONFIG} --output /var/tmp/staging-candidate
      """), timeout=1800)

      def qualify(phase, publication, receipt_key, output, common="", collect=""):
          # The release-evidence authority reviews the exact retained report
          # before the qualification authority signs it. `collect` flags
          # apply only while observations are gathered.
          command = textwrap.dedent(f"""
          {AOS} maintain release step qualify-run --to {DESTINATION} --phase {phase} \\
            --bundle {BUNDLE} --publication-receipt {publication} {TRUSTED} \\
            --receipt-key {receipt_key} \\
            --executor x86_64-linux={FIXTURE} --executor aarch64-linux={FIXTURE} \\
            --executor x86_64-darwin={FIXTURE} --executor aarch64-darwin={FIXTURE} \\
            --executor-identity x86_64-linux=fleet-executor-x86_64-linux \\
            --executor-identity aarch64-linux=fleet-executor-aarch64-linux \\
            --executor-identity x86_64-darwin=fleet-executor-x86_64-darwin \\
            --executor-identity aarch64-darwin=fleet-executor-aarch64-darwin \\
            --executor-timeout-seconds 120 \\
            --authority-executable {FIXTURE} \\
            --authority-key qualification-v1={qualification_key} \\
            --authority-verification-identity fleet-qualification-authority \\
            --executor-nonce {'3' * 64} --authority-nonce {'4' * 64} \\
            --qualified-at now {common}
          """).strip()
          publisher.succeed(command + f" {collect} --prepare-only --output {output}-prepared", timeout=600)
          publisher.succeed(f"{FIXTURE} review {PLAN} "
                            f"{output}-prepared/qualification-report.json {output}-review.json")
          publisher.succeed(command + f" --report-input {output}-prepared/qualification-report.json "
                            f"--review-receipt {output}-review.json --output {output}", timeout=300)

      # The staging phase observes the staging Hub's exact bytes for the
      # production destination; its image claims update from the retained
      # qualification-snapshot predecessor.
      print("==> collecting, reviewing, and signing staging-phase qualification")
      qualify("staging", "/var/tmp/staging-candidate/receipt.json", STAGING_RECEIPT_KEY,
              "/var/tmp/staging-qualification",
              collect="--predecessor-bundle /var/tmp/release-predecessor")

      print("==> publishing to production/candidate with staging continuity and fitness")
      publisher.succeed(textwrap.dedent(f"""
          {AOS} maintain release step publish --to {DESTINATION} --bundle {BUNDLE} \\
            --journal /var/tmp/staging-candidate/release-journal.jsonl {TRUSTED} \\
            --receipt-key {PRODUCTION_RECEIPT_KEY} \\
            --predecessor-receipt /var/tmp/staging-candidate/receipt.json \\
            --predecessor-receipt-key {STAGING_RECEIPT_KEY} \\
            --evidence /var/tmp/staging-qualification {QUALIFICATION_KEY} \\
            {FITNESS} \\
            --token {shlex.quote(production_token)} --output /var/tmp/production-candidate
      """), timeout=1800)

      # The functional profile rolls out in a single 256-partition ring and
      # records `complete` right after that ring's public read-back; it has no
      # complete-phase qualification and no completion approval.
      print("==> qualifying and advancing the single production/candidate ring")
      qualify("rollout", "/var/tmp/production-candidate/receipt.json", PRODUCTION_RECEIPT_KEY,
              "/var/tmp/rollout-qualification",
              common="--ring 1 --prior-generation 0 "
                     "--journal /var/tmp/production-candidate/release-journal.jsonl")
      publisher.succeed(textwrap.dedent(f"""
          {AOS} maintain release step channel advance --to {DESTINATION} --ring 1 --prior-generation 0 \\
            --bundle {BUNDLE} --journal /var/tmp/production-candidate/release-journal.jsonl \\
            --publication-receipt /var/tmp/production-candidate/receipt.json {TRUSTED} \\
            --receipt-key {PRODUCTION_RECEIPT_KEY} \\
            --channel-receipt-key production-channel-v1={channel_key} \\
            --qualification /var/tmp/rollout-qualification {QUALIFICATION_KEY} \\
            {FITNESS} \\
            --token {shlex.quote(production_token)} --output /var/tmp/production-rollout
      """), timeout=1800)

      status = publisher.succeed(
          f"{AOS} maintain release step status --journal /var/tmp/production-rollout/release-journal.jsonl "
          f"--plan {PLAN}"
      ).splitlines()
      assert "State: finalized" in status, status
      assert "staging/candidate: published" in status, status
      assert "production/candidate: complete" in status, status

      report = json.loads(publisher.succeed(
          f"{JQ} -c . /var/tmp/staging-qualification/qualification-report.json"
      ))
      assert report["schema_version"] == "aos.release.qualification-report/v1", report
      assert report["destination"] == DESTINATION and report["phase"] == "staging", report
      assert len(report["evidence"]) == 14, report
      assert len(report["claims"]) == 4, report
      assert all(claim["achieved_assurance"] == "A2" and claim["disposition"] == "passed"
                 and claim["environment_digest"] for claim in report["claims"]), report
      assert {item["platform"] for item in report["evidence"]} == {
          None, "x86_64-linux", "aarch64-linux", "x86_64-darwin", "aarch64-darwin",
      }, report
      rollout_report = json.loads(publisher.succeed(
          f"{JQ} -c . /var/tmp/rollout-qualification/qualification-report.json"
      ))
      assert rollout_report["destination"] == DESTINATION, rollout_report
      assert rollout_report["phase"] == "rollout", rollout_report
      assert [item["policy_id"] for item in rollout_report["evidence"]] == ["rollout-health"], rollout_report
      channel_page = publisher.succeed(f"{CURL} -fsS {PRODUCTION}/andyl/main/-/channels/candidate")
      assert "aos-2026.9.0-rc.1" in channel_page, channel_page
      channel_rpc = json.loads(publisher.succeed(
          f"{CURL} -fsS -X POST -H 'Content-Type: application/json' -H 'Connect-Protocol-Version: 1' "
          f"--data '{{\"slug\":\"andyl/main\",\"name\":\"candidate\"}}' "
          f"{PRODUCTION}/aos.hub.v1.ChannelService/GetChannel"
      ))
      assert channel_rpc["channel"]["name"] == "candidate", channel_rpc
      assert channel_rpc["channel"]["frontier"] == "aos-2026.9.0-rc.1", channel_rpc
      assert len(channel_rpc["channel"]["partitions"]) == 256, channel_rpc

      # Exercise the new release operational porcelain and bundle-bound
      # journal verification against the live workdir and published artifacts.
      listed = json.loads(publisher.succeed(
          f"{AOS} --json maintain release list --config {CONFIG}"
      ))
      assert listed["work_root"] == "/var/tmp/release-work-root", listed
      assert isinstance(listed["releases"], list), listed

      images_template = json.loads(publisher.succeed(
          f"{AOS} maintain release template images"
      ))
      assert isinstance(images_template, list) and images_template, images_template

      publisher.succeed(
          f"{AOS} maintain release step verify {BUNDLE} {TRUSTED} "
          "--journal /var/tmp/production-rollout/release-journal.jsonl"
      )
      publisher.succeed(textwrap.dedent("""
          sed 's/"plan_digest":"[^"]*"/"plan_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"/' \
            /var/tmp/production-rollout/release-journal.jsonl \
            > /var/tmp/foreign-journal.jsonl
      """))
      publisher.fail(
          f"{AOS} maintain release step verify {BUNDLE} {TRUSTED} "
          "--journal /var/tmp/foreign-journal.jsonl"
      )
    '';
}
