"""Native Hub canonical release-pipeline acceptance test driver.

Nix store paths and fixture constants (AOS_PKG, AOS_HUB_PKG, APR_PKG,
CLOSURE_INFO, COREUTILS_PKG, CURL_PKG, GAWK_PKG, GIT_PKG, GREP_PKG, JQ_PKG,
NIX_PKG, PACKAGES, PROBE_KEY, RELEASE_TOOL_PKG, SED_PKG, SYSTEMD_PKG,
UTIL_LINUX_PKG) are injected by tests/fleet/native-hub-release-pipeline.nix
before this file is concatenated into the fleet testScript.
"""

import json
import shlex
import textwrap

AOS = f"NO_PROXY='*' no_proxy='*' SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt {AOS_PKG}/bin/aos"
APR = f"{APR_PKG}/bin/apr"
CAT = f"{COREUTILS_PKG}/bin/cat"
CURL = f"{CURL_PKG}/bin/curl --noproxy '*' --cacert /etc/ssl/certs/ca-certificates.crt"
JQ = f"{JQ_PKG}/bin/jq"
NIX_STORE = f"{NIX_PKG}/bin/nix-store"
MOUNT = f"{UTIL_LINUX_PKG}/bin/mount"
FINDMNT = f"{UTIL_LINUX_PKG}/bin/findmnt"
FIXTURE = f"{RELEASE_TOOL_PKG}/bin/aos-release-fleet-fixture"
STAGING = "https://aos.staging.andyl.org"
PRODUCTION = "https://aos.andyl.org"
OPERATOR_PATH = ":".join([
    f"{COREUTILS_PKG}/bin", f"{GAWK_PKG}/bin", f"{GIT_PKG}/bin",
    f"{GREP_PKG}/bin", f"{SED_PKG}/bin", f"{NIX_PKG}/bin",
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
          {SYSTEMD_PKG}/bin/systemd-run --pipe --wait --collect \\
            --uid=aos-hub --gid=aos-hub \\
            {AOS_HUB_PKG}/bin/aos-hub --root /var/lib/aos-hub init \\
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
    if suffix == "staging":
        reviewed(
            url,
            f"{suffix}-oci-route",
            "route add",
            f"registry:andyl/main --stable-id fleet-{suffix}-oci-route --endpoint {endpoint_id}@{generation} --base-path {shlex.quote('')} --mode hub-proxy --placement primary --serves oci --access public",
            token,
        )
        routes = json.loads(publisher.succeed(hub_command(url, "route list registry:andyl/main", token)))["data"]["routes"]
        oci_route = next(item for item in routes if item["stable_id"] == f"fleet-{suffix}-oci-route")
        reviewed(url, f"{suffix}-enable-oci-route", "route enable", f"fleet-{suffix}-oci-route --if-version {shlex.quote(oci_route['resource_version'])}", token)
        reviewed(url, f"{suffix}-canonical-oci", "route canonical", f"registry:andyl/main fleet-{suffix}-oci-route --audience oci", token)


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
        "--registry andyl/main --version 2026.9.0-rc.1 --release-id release-2026.9.0-rc.1 "
        f"--images /var/tmp/release-config/images.json --request-only {flags}"
    )
    status, output, _stderr = publisher.execute(command + " 2>&1", timeout=300)
    output = output.decode("utf-8", errors="replace")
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
    status, printed, _stderr = publisher.execute(command + " 2>&1", timeout=900)
    printed = printed.decode("utf-8", errors="replace")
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
assert len(report["evidence"]) == 13, report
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
channels = json.loads(publisher.succeed(
    f"{CURL} -fsS {PRODUCTION}/andyl/main/-/api/channels"
))
candidate = next(item for item in channels if item["name"] == "candidate")
assert candidate["frontier"] == "release-2026.9.0-rc.1", candidate
channel_page = publisher.succeed(
    f"{CURL} -fsS '{PRODUCTION}/andyl/main/-/channels/candidate?bucket=00'"
)
assert "release-2026.9.0-rc.1" in channel_page, channel_page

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

# Verify OCI layout inspection and live Hub publication on read-only hardlinked
# files (mirroring immutable release-bundle hardlinks) while keeping writable
# hardlinked layouts rejected fail-closed.
print("==> verifying OCI layout publication on read-only hardlinked files")
publisher.succeed(textwrap.dedent("""
    set -eu
    src=/var/tmp/oci-hardlink-source
    ro=/var/tmp/oci-hardlink-ro
    rw=/var/tmp/oci-hardlink-rw
    rm -rf "$src" "$ro" "$rw"
    mkdir -p "$src/blobs/sha256" "$ro/blobs/sha256" "$rw/blobs/sha256"

    # Empty 1024-byte POSIX tar archive (two zero blocks) as a minimal layer blob.
    dd if=/dev/zero bs=1024 count=1 status=none > "$src/layer.tar"
    layer_digest=$(sha256sum "$src/layer.tar" | awk '{print $1}')
    layer_size=$(stat -c %s "$src/layer.tar")
    mv "$src/layer.tar" "$src/blobs/sha256/$layer_digest"

    config_json=$(printf '{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}' "$layer_digest")
    printf '%s' "$config_json" > "$src/config.json"
    config_digest=$(sha256sum "$src/config.json" | awk '{print $1}')
    config_size=$(stat -c %s "$src/config.json")
    mv "$src/config.json" "$src/blobs/sha256/$config_digest"

    manifest_json=$(printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:%s","size":%s},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:%s","size":%s}]}' \
      "$config_digest" "$config_size" "$layer_digest" "$layer_size")
    printf '%s' "$manifest_json" > "$src/manifest.json"
    manifest_digest=$(sha256sum "$src/manifest.json" | awk '{print $1}')
    manifest_size=$(stat -c %s "$src/manifest.json")
    mv "$src/manifest.json" "$src/blobs/sha256/$manifest_digest"

    printf '{"imageLayoutVersion":"1.0.0"}' > "$src/oci-layout"
    printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:%s","size":%s,"platform":{"architecture":"amd64","os":"linux"}}]}' \
      "$manifest_digest" "$manifest_size" > "$src/index.json"

    for rel in oci-layout index.json "blobs/sha256/$layer_digest" "blobs/sha256/$config_digest" "blobs/sha256/$manifest_digest"; do
      chmod 0444 "$src/$rel"
      ln "$src/$rel" "$ro/$rel"
      test "$(stat -c %h "$ro/$rel")" -ge 2
      test "$(stat -c %a "$ro/$rel")" = "444"
    done

    cp -a "$src"/. "$rw"/
    chmod 0644 "$rw/index.json"
    ln "$rw/index.json" /var/tmp/oci-hardlink-rw-alias
"""), timeout=120)
publisher.succeed(
    f"{AOS} --json --progress off --color never container inspect /var/tmp/oci-hardlink-ro"
)
publisher.succeed(
    f"AOS_CONFIG_HOME={HUB_CONFIG_HOME} {AOS} --json --progress off --color never "
    f"container push /var/tmp/oci-hardlink-ro aos.staging.andyl.org/andyl/main/release-fleet:v1 "
    f"--registry-origin {STAGING}",
    timeout=300,
)
publisher.succeed(
    f"{AOS} --json --progress off --color never container inspect "
    f"aos.staging.andyl.org/andyl/main/release-fleet:v1 --registry-origin {STAGING}",
    timeout=120,
)
publisher.fail(
    f"{AOS} --json --progress off --color never container inspect /var/tmp/oci-hardlink-rw"
)
