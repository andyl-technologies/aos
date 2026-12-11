# Fleet test script extracted from tests/fleet/config-image-generation-axes.nix.
# Embedded via builtins.readFile after fixture and tool path exports.

import base64
import json
import re
import textwrap

PROFILE = "/var/lib/profiles/system"
IMAGE_STATE = "/var/lib/profiles/image/state.json"


def image_state(machine):
    return json.loads(machine.succeed(f"cat {IMAGE_STATE}"))


def current_config(machine):
    number = json.loads(machine.succeed(
        f"{RUNTIME} deployment-current --profile {PROFILE} --committed-during-recovery"
    ))["generation"]
    assert isinstance(number, int) and number > 0, number
    marker = json.loads(machine.succeed(f"cat {PROFILE}/gen-{number}/native-deployment.json"))
    descriptor = json.loads(machine.succeed(f"cat {PROFILE}/gen-{number}/evaluation.json"))
    assert marker["profile_generation"] == number, marker
    assert descriptor["schema"] == "aos.package.evaluation-input", descriptor
    return {"current": number, "marker": marker, "descriptor": descriptor}, {"number": number, **marker, **descriptor}


def generation_attestation(machine, number):
    machine.succeed("systemctl restart aos-image-boot-commit.service", timeout=300)
    record = json.loads(machine.succeed(
        f"cat {PROFILE}/gen-{number}/gen-attestation.json"
    ))
    marker = json.loads(machine.succeed(f"cat {PROFILE}/gen-{number}/native-deployment.json"))
    assert record["schema"] == "aos.package.generation-attestation", record
    assert record["profile_generation"] == number, record
    assert record["sequence"] == marker["sequence"] and record["content"] == marker["content"], record
    assert record["quote_status"] == "quoted", record
    assert record["quote"], record
    return record


def assert_live(machine, hostname, value):
    machine.succeed(f'test "$(cat /etc/hostname)" = {hostname}')
    machine.succeed(f'test "$(cat /etc/config-generation-axis)" = {value}')
    machine.succeed("systemctl is-active --quiet aos-test-agent.service")
    machine.succeed("systemctl is-active --quiet multi-user.target")


def configure_registry(machine, public_key):
    machine.succeed(textwrap.dedent(f"""
        set -eu
        HOME=/tmp USER=root {APM} registry --system add \
          git://registry:9418/sysreg \
          --name sysreg \
          --tag 1.0.0 \
          --trust-key '{public_key}'
        HOME=/tmp USER=root {APM} update --system --registry sysreg
    """), timeout=180)


def stage_candidate(machine):
    _, before = current_config(machine)
    before_boot = machine.succeed("cat /proc/sys/kernel/random/boot_id").strip()
    machine.succeed(
        f"HOME=/tmp PATH={GIT_PKG}/bin:{NIX_PKG}/bin:$PATH "
        f"{APM} image upgrade --yes", timeout=1800
    )
    staged = image_state(machine)
    assert staged["running"] == 1, staged
    number = staged["pending"]
    assert number is not None, staged
    candidates = [record for record in staged["generations"] if record["number"] == number]
    assert len(candidates) == 1, staged
    candidate = candidates[0]
    assert candidate["module_library"]["store_path"].startswith("/nix/store/"), candidate
    assert candidate["module_library"]["nar_size"] > 0, candidate
    assert candidate["evaluation_descriptor"].startswith("/nix/store/"), candidate
    # Native submission may publish rollout policy; it preserves the
    # operator role and the selected evaluator library during staging.
    _, after = current_config(machine)
    assert after["library"] == before["library"], (before, after)
    assert machine.succeed("cat /proc/sys/kernel/random/boot_id").strip() == before_boot
    return before, number


target.wait_until_succeeds("systemctl is-active --quiet aos-activate.service", timeout=300)
assert_live(target, "axis-one", "one")
initial_state, initial = current_config(target)
initial_attestation = generation_attestation(target, initial["number"])
running_initial = next(record for record in image_state(target)["generations"] if record["number"] == 1)
assert initial["library"].startswith(running_initial["module_library"]["store_path"] + "/"), (initial, running_initial)

encoded = base64.b64encode(SECOND_SOURCE.encode()).decode()
target.succeed("mkdir -p /run/config-axis-two")
target.succeed(f"printf '%s' {encoded} | base64 -d > /run/config-axis-two/host.nix")
image_before_switch = image_state(target)
boot_before_switch = target.succeed("cat /proc/sys/kernel/random/boot_id").strip()
target.succeed(
    f"{APM} switch --worktree /run/config-axis-two --eval-root /run/config-axis-two-eval", timeout=300
)
second_state, second = current_config(target)
assert second["number"] != initial["number"], (initial, second)
assert second["library"] == initial["library"], (initial, second)
assert second["runtimeConfiguration"] != initial["runtimeConfiguration"], (initial, second)
assert image_state(target) == image_before_switch
assert target.succeed("cat /proc/sys/kernel/random/boot_id").strip() == boot_before_switch
assert_live(target, "axis-two", "two")
second_attestation = generation_attestation(target, second["number"])
assert second_attestation["activation_id"] != initial_attestation["activation_id"]

# Rollback creates a new checked publication of the exact retained source.
target.succeed(f"{APM} config rollback --generation {initial['number']}", timeout=300)
direct_state, direct = current_config(target)
assert direct["number"] not in (initial["number"], second["number"]), direct
assert direct["content"] == initial["content"], (direct, initial)
assert direct_state["descriptor"] == initial_state["descriptor"], (direct_state, initial_state)
assert image_state(target) == image_before_switch
assert target.succeed("cat /proc/sys/kernel/random/boot_id").strip() == boot_before_switch
assert_live(target, "axis-one", "one")
refreshed_attestation = generation_attestation(target, direct["number"])
assert refreshed_attestation["content"] == initial_attestation["content"]
assert refreshed_attestation["activation_id"] != initial_attestation["activation_id"]
assert refreshed_attestation["sequence"] > initial_attestation["sequence"]

# Publish one real candidate dm-verity image and its authenticated UKI facts.
registry.wait_for_unit("aos-registry-server-gitd.service", timeout=180)
registry.wait_until_succeeds(
    "systemctl is-active --quiet aos-pkg-test-static-cache-server.target",
    timeout=180,
)
registry.wait_until_succeeds(
    "systemctl is-active --quiet aos-nix-db.service", timeout=180
)
registry.succeed(textwrap.dedent(f"""
    set -eu
    export HOME=/tmp
    export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=test@test
    export GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=test@test
    export NIX_REMOTE=""
    export NIX_CONF_DIR=/tmp/nix-conf
    export PATH="{SBSIGNTOOLS_PKG}/bin:{BINUTILS_PKG}/bin:{SYSTEMD_PKG}/lib/systemd:$PATH"
    mkdir -p "$NIX_CONF_DIR"
    printf 'experimental-features = nix-command\nsandbox = false\nbuild-users-group =\n' \
      > "$NIX_CONF_DIR/nix.conf"

    {NIX_PKG}/bin/nix-store --check-validity '{CANDIDATE_TOP}'
    {NIX_PKG}/bin/nix-store --check-validity '{CANDIDATE_IMAGE}'
    KEYGEN=$({APR} keys generate release --registry sysreg 2>&1)
    printf '%s\n' "$KEYGEN"
    PUBKEY=$(printf '%s\n' "$KEYGEN" | awk '/Public key:/ {{print $NF; exit}}')
    test -n "$PUBKEY"
    KEY=$HOME/.config/apm/keys/sysreg-release.key
    {APR} create sysreg \
      --trust-key "$PUBKEY" \
      --trust-key-id release \
      --key "$KEY"
    REG_DIR=$HOME/.local/share/apm/registries/sysreg
    DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
    ORIGIN=/var/lib/aos-registry-server/registries/sysreg
    git init --bare --object-format=sha256 "$ORIGIN"
    git -C "$ORIGIN" symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
    git -C "$REG_DIR" remote add origin "$ORIGIN"
    mkdir -p "$HOME/.config/apm/registries.d"
    {{
      printf '%s\n' '[registry]' 'name = "sysreg"'
      printf 'url = "file://%s"\n' "$REG_DIR"
      printf '\n%s\n' '[registry.signing_keys]'
      printf 'release = "%s"\n' "$KEY"
    }} > "$HOME/.config/apm/registries.d/sysreg.toml"

    if ! {APR} --json publish '{CANDIDATE_TOP}' \
      --name aos \
      --version 9999.0.0-generation-axes-candidate \
      --description 'Two-axis native image fixture' \
      --license MIT \
      --maintainer test \
      --sysroot \
      --image-payload '{CANDIDATE_IMAGE}' \
      --image-disk '{CANDIDATE_IMAGE_DISK}' \
      --image-info '{CANDIDATE_IMAGE_INFO}' --image-format raw \
      --image-contract-schema aos.image.metadata/v1 \
      --no-ca \
      --registry sysreg \
      --key-id release \
      --no-commit > /tmp/publish.json; then
      cat /tmp/publish.json >&2
      exit 1
    fi
    echo "$DEFAULT_BRANCH" > /tmp/sysreg-branch
    echo "$PUBKEY" > /tmp/sysreg-pubkey
"""), timeout=1200)

publication = json.loads(registry.succeed("cat /tmp/publish.json"))
images = publication.get("images", [])
assert len(images) == 1, images
contract = images[0]["delivery"]["artifact_contract"]
assert contract["schema"] == "aos.image.metadata/v1", contract
assert contract["document"]["store_path"] == CANDIDATE_IMAGE_INFO, contract
assert contract["artifacts"]["store_path"] == CANDIDATE_IMAGE, contract
metadata_bytes = registry.succeed(f"cat '{CANDIDATE_IMAGE_INFO}'")
metadata = json.loads(metadata_bytes)
assert metadata["schema_version"] == contract["schema"], metadata
digest = registry.succeed(f"{COREUTILS_PKG}/bin/sha256sum '{CANDIDATE_IMAGE_INFO}'").split()[0]
assert digest == contract["document"]["sha256"], contract
for slot in ("a", "b"):
    normal = metadata["efi"]["normal_" + slot]
    assert re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", normal["expected_ready_pcr11"]), normal
    assert normal["artifact"]["size_bytes"] > 0, normal
registry.succeed(textwrap.dedent(f"""
    set -eu
    export HOME=/tmp
    export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=test@test
    export GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=test@test
    export NIX_REMOTE=""
    export NIX_CONF_DIR=/tmp/nix-conf
    export PATH="{SBSIGNTOOLS_PKG}/bin:{BINUTILS_PKG}/bin:{SYSTEMD_PKG}/lib/systemd:$PATH"
    REG_DIR=$HOME/.local/share/apm/registries/sysreg
    DEFAULT_BRANCH=$(cat /tmp/sysreg-branch)
    ORIGIN=/var/lib/aos-registry-server/registries/sysreg
    KEY=$HOME/.config/apm/keys/sysreg-release.key
    {APR} verify --registry sysreg
    git -C "$REG_DIR" add -A
    git -C "$REG_DIR" \
      -c gpg.format=ssh \
      -c gpg.ssh.program='{OPENSSH_PKG}/bin/ssh-keygen' \
      -c user.signingkey="$KEY" \
      commit -S -m 'publish: configuration native image fixtures'
    # The cache server has a private mount namespace. Stop it before
    # mounting the publication disk so the restarted service sees the
    # mounted tree rather than the directory it replaced.
    systemctl stop aos-pkg-test-static-cache-server.target
    mkdir -p /var/lib/sysreg-cache
    {E2FSPROGS_PKG}/sbin/mkfs.ext4 -F -q /dev/sda
    {UTIL_LINUX_PKG}/bin/mount /dev/sda /var/lib/sysreg-cache
    mkdir -p /var/lib/sysreg-cache/tmp
    export XDG_CACHE_HOME=/var/lib/sysreg-cache
    export TMPDIR=/var/lib/sysreg-cache/tmp
    {APR} release 1.0.0 \
      --registry sysreg \
      --key-id release \
      --jobs 1 \
      --cache-url http://registry:8000/sysreg-cache/apm/registry-static/sysreg \
      --cache-priority 46 \
      --upload-url file:///var/lib/sysreg-cache/apm/registry-static/sysreg
    chmod -R a+rX /var/lib/sysreg-cache
    systemctl start aos-pkg-test-static-cache-server.target
    systemctl is-active --quiet test-static-cache-server.socket
    git -C "$REG_DIR" push origin "$DEFAULT_BRANCH" --tags
    # Resolve ownership through the daemon's idmapped state directory.
    git_pid=$(systemctl show -p MainPID --value aos-registry-server-gitd.service)
    test "$git_pid" -gt 0
    git_owner=$(id -u aos-gitd):$(id -g aos-gitd)
    {UTIL_LINUX_PKG}/bin/nsenter --target "$git_pid" --mount --root --wd=/ {COREUTILS_PKG}/bin/chown -R "$git_owner" "$ORIGIN"
"""), timeout=1800)
public_key = registry.succeed("cat /tmp/sysreg-pubkey").strip()
configure_registry(target, public_key)
# Publish and physically stage a distinct authenticated image. This
# fixture uses the same repository library; library-change replay is
# exercised separately by native immutable-source integration tests.
staged_target_config, target_candidate = stage_candidate(target)
target.reboot(timeout=600)
target.wait_until_succeeds("systemctl is-active --quiet multi-user.target", timeout=600)
target.wait_until_succeeds("systemctl is-active --quiet aos-image-boot-commit.service", timeout=300)
booted_images = image_state(target)
assert booted_images["running"] == target_candidate, booted_images
assert booted_images.get("pending") is None, booted_images
rebound_state, rebound = current_config(target)
running_image = next(record for record in booted_images["generations"] if record["number"] == target_candidate)
assert running_image["toplevel"] != running_initial["toplevel"], (running_image, running_initial)
assert running_image["module_library"] == running_initial["module_library"], (running_image, running_initial)
assert rebound["library"] == staged_target_config["library"], rebound
assert_live(target, "axis-one", "one")
for source in second["configuration"] + second["runtimeConfiguration"] + [second["library"]]:
    target.succeed(f"test -e {source}")

# A physical image transition leaves historical evaluator/source identity
# intact. Rollback replays the retained descriptor into a new publication.
boot_before_cross = target.succeed("cat /proc/sys/kernel/random/boot_id").strip()
target.succeed(f"{APM} config rollback --generation {second['number']}", timeout=300)
cross_state, cross = current_config(target)
assert cross["number"] not in (initial["number"], second["number"]), cross
assert cross["content"] == second["content"], (cross, second)
assert cross_state["descriptor"] == second_state["descriptor"], (cross_state, second_state)
assert target.succeed("cat /proc/sys/kernel/random/boot_id").strip() == boot_before_cross
assert image_state(target) == booted_images
assert_live(target, "axis-two", "two")
cross_attestation = generation_attestation(target, cross["number"])
assert cross_attestation["image"]["toplevel"] == running_image["toplevel"], cross_attestation
assert cross_attestation["evaluation"] == second_state["descriptor"], cross_attestation
