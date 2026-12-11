# Fleet test script extracted from tests/fleet/install-from-image.nix.
# Embedded via builtins.readFile after fixture and tool path exports.

import json
import re
import textwrap

SB_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


def efivar_byte(name):
    path = f"/sys/firmware/efi/efivars/{name}-{SB_GUID}"
    out = target.succeed(f"od -An -tu1 -j4 -N1 {path}").strip()
    return int(out)


# 1+2. INSTALL + BOOT
# Reaching this point already proves a lot: the driver's agent
# handshake + system-ready gate ran against a machine that booted
# the stock raw image via OVMF/sd-boot/UKI, whose initrd partitioned
# and formatted the disk and activated the aos-test-agent package at
# first boot.
target.succeed("systemctl is-active multi-user.target")

# The install layout exists: root-a ships in the image, systemd-repart
# carved swap + var in the trailing free space. (A
# reserved root-b slot is future A/B work — see modules/services/repart.nix.)
for label in ("root-a", "swap", "var"):
    target.succeed(f"test -e /dev/disk/by-partlabel/{label}")

# The root is a read-only erofs image — the immutable base. It ships
# sized-to-fit in the image and is NEVER resized (repart only adds/grows
# the trailing partitions); all mutable state lives on /var. Confirm it
# is mounted read-only erofs and stayed small.
mounts = target.succeed("cat /proc/mounts")
assert re.search(r"^\S+ / erofs ro\b", mounts, re.M), (
    f"root not mounted as read-only erofs:\n{mounts}"
)
blocks, bsize = map(int, target.succeed(
    "stat -f -c '%b %S' /"
).split())
fs_bytes = blocks * bsize
assert fs_bytes < ROOT_SIZE_MIB * 1024 * 1024, (
    f"erofs root is {fs_bytes} bytes; expected the small immutable base"
)

# /var is the repart-created partition, mounted by partlabel.
var_dev = target.succeed(
    "readlink -f /dev/disk/by-partlabel/var"
).strip()
assert f"{var_dev} /var " in mounts, (
    f"/var not mounted from {var_dev}:\n{mounts}"
)

# /var took the rest of the disk: with a small immutable erofs root,
# the writable Nix store overlay + state get the freed space. The disk
# is DISK_SIZE_MIB MiB; /var must be the bulk of it.
vblocks, vbsize = map(int, target.succeed(
    "stat -f -c '%b %S' /var"
).split())
var_bytes = vblocks * vbsize
assert var_bytes > 10 * 1024 * 1024 * 1024, (
    f"/var is {var_bytes} bytes; expected it to fill the disk"
)

# First boot seeded the system profile at gen-1.
gen = target.succeed("readlink /var/lib/profiles/system/current").strip()
assert gen == "gen-1", f"expected gen-1 after install, got {gen!r}"

# Enroll the image's disposable test keys before the upgrade. APM does
# not check the candidate's Secure Boot signer; enforcing firmware does,
# so the reboot below proves the staged UKI is accepted by the db.
assert efivar_byte("SetupMode") == 1
keys = SECURE_BOOT_TEST_KEYS
efi_update = (
    f"PATH={UTIL_LINUX_PKG}/bin:$PATH "
    f"{EFITOOLS_PKG}/bin/efi-updatevar"
)
for variable in ("db", "KEK", "PK"):
    target.succeed(
        f"{efi_update} -f {keys}/{variable}.auth {variable} 2>&1"
    )
target.reboot(timeout=600)
target.wait_until_succeeds(
    "systemctl is-active --quiet multi-user.target", timeout=420
)
assert efivar_byte("SecureBoot") == 1

# Producer: publish a package + the gen-2 system
# Same producer block as apm-registry-upgrade.nix, plus a regular
# (non-sysroot) bc package for the `apm install` leg.
registry.wait_for_unit("aos-registry-server-gitd.service", timeout=120)
registry.wait_for_unit("aos-pkg-aos-registry-server-firewall.service", timeout=120)
registry.wait_until_succeeds(
    "systemctl is-active aos-pkg-aos-registry-server.target", timeout=120
)
registry.wait_until_succeeds(
    "systemctl is-active aos-pkg-test-static-cache-server.target", timeout=120
)
registry.wait_until_succeeds(
    "systemctl is-active test-static-cache-server.socket", timeout=120
)
registry.wait_until_succeeds(
    "systemctl is-active aos-nix-db.service", timeout=120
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
    printf 'experimental-features = nix-command\\nsandbox = false\\nbuild-users-group =\\n' \\
      > "$NIX_CONF_DIR/nix.conf"

    # Privileged sysroot provenance must name a registry-roster signer.
    {APR} keys generate release --registry sysreg \\
      > /tmp/sysreg-keygen.out 2>&1
    PUBLIC_KEY=$({GAWK_PKG}/bin/awk '/Public key:/ {{print $NF; exit}}' /tmp/sysreg-keygen.out)
    SIGNING_KEY=$HOME/.config/apm/keys/sysreg-release.key
    {APR} create sysreg \\
      --trust-key "$PUBLIC_KEY" --trust-key-id release --key "$SIGNING_KEY"
    mkdir -p "$HOME/.config/apm/registries.d"
    cat > "$HOME/.config/apm/registries.d/sysreg.toml" <<EOF
    [registry]
    name = "sysreg"
    url = "file://$HOME/.local/share/apm/registries/sysreg"

    [registry.signing_keys]
    release = "$SIGNING_KEY"
    EOF
    REG_DIR=$HOME/.local/share/apm/registries/sysreg
    DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
    ORIGIN=/var/lib/aos-registry-server/registries/sysreg
    git init --bare --object-format=sha256 "$ORIGIN"
    git -C "$ORIGIN" symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
    git -C "$REG_DIR" remote add origin "$ORIGIN"

    {APR} publish '{BC_PKG}' \\
      --name bc \\
      --version 1.0.0 \\
      --description 'install-from-image package fixture' \\
      --license BSD-3-Clause \\
      --maintainer test \\
      --registry sysreg \\
      --key-id release \\
      --no-commit

    if ! {APR} --json publish '{SERVER2_TOP}' \\
      --name aos \\
      --version test-2 \\
      --description 'install-from-image system fixture' \\
      --license MIT \\
      --maintainer test \\
      --sysroot \\
      --image-payload '{SERVER2_IMAGE}' \\
      --image-disk '{SERVER2_IMAGE_DISK}' \\
      --image-info '{SERVER2_IMAGE_INFO}' --image-format raw \\
      --image-contract-schema aos.image.metadata/v1 \\
      --no-ca \\
      --registry sysreg \\
      --key-id release \\
      --no-commit > /tmp/publish-system.json; then
      cat /tmp/publish-system.json >&2
      exit 1
    fi
    {APR} verify --registry sysreg

    {APR} cache generate \\
      --registry sysreg \\
      --output /var/lib/sysreg-cache \\
      --cache-url http://registry:8000/sysreg-cache \\
      --priority 46 \\
      --no-commit
    chmod -R a+rX /var/lib/sysreg-cache

    git -C "$REG_DIR" add -A
    git -C "$REG_DIR" commit -m 'release: install fixtures'
    git -C "$REG_DIR" tag v1.0.0
    git -C "$REG_DIR" push origin "$DEFAULT_BRANCH" --tags
    # StateDirectory may use an idmapped mount. Set ownership in the
    # daemon's view so Git sees its own UID rather than the host mapping.
    git_pid=$(systemctl show -p MainPID --value aos-registry-server-gitd.service)
    test "$git_pid" -gt 0
    git_owner=$(id -u aos-gitd):$(id -g aos-gitd)
    {UTIL_LINUX_PKG}/bin/nsenter --target "$git_pid" --mount --root --wd=/ \\
      {COREUTILS_PKG}/bin/chown -R "$git_owner" "$ORIGIN"
    echo "$DEFAULT_BRANCH" > /tmp/sysreg-branch
"""), timeout=1200)

# The publication must catalog exactly one provider-owned image whose
# contract binds the candidate's metadata document and raw payload.
publication = json.loads(registry.succeed("cat /tmp/publish-system.json"))
images = publication.get("images", [])
assert len(images) == 1, images
contract = images[0]["delivery"]["artifact_contract"]
assert contract["schema"] == "aos.image.metadata/v1", contract
assert contract["document"]["store_path"] == SERVER2_IMAGE_INFO, contract
assert contract["artifacts"]["store_path"] == SERVER2_IMAGE, contract
info_digest = registry.succeed(
    f"{COREUTILS_PKG}/bin/sha256sum '{SERVER2_IMAGE_INFO}'"
).split()[0]
assert contract["document"]["sha256"] == info_digest, contract

branch = registry.succeed("cat /tmp/sysreg-branch").strip()

# The image has no merged /usr/bin — host tools are reached by
# store path (the agent only carries coreutils/bash/systemd on
# its PATH).
target.wait_until_succeeds(
    f"{CURL} -sf --max-time 5 "
    "http://registry:8000/sysreg-cache/nix-cache-info",
    timeout=60,
)

# 3. UPDATE — registry add + metadata sync, pure porcelain
target.succeed(
    f"HOME=/tmp USER=root PATH={GIT_MINIMAL_PKG}/bin:{NIX_PKG}/bin:$PATH {APM} registry add --no-verify "
    f"git://registry:9418/sysreg --name sysreg --branch {branch} 2>&1",
    timeout=120,
)
target.succeed(
    f"HOME=/tmp USER=root PATH={GIT_MINIMAL_PKG}/bin:{NIX_PKG}/bin:$PATH {APM} update --registry sysreg 2>&1",
    timeout=120,
)
out = target.succeed(
    f"HOME=/tmp USER=root PATH={GIT_MINIMAL_PKG}/bin:{NIX_PKG}/bin:$PATH {APM} search bc 2>&1",
    timeout=60,
)
assert "bc" in out, f"apm search did not surface bc: {out!r}"

# 4. INSTALL a package — closure must come off the wire
target.fail(f"{NIX_PKG}/bin/nix-store --check-validity '{BC_PKG}'")
out = target.succeed(
    f"HOME=/tmp USER=root PATH={GIT_MINIMAL_PKG}/bin:{NIX_PKG}/bin:$PATH {APM} install bc "
    "--registry sysreg --yes 2>&1",
    timeout=600,
)
assert "Downloading" in out, (
    f"apm install did not download anything: {out!r}"
)
out = target.succeed(
    f"HOME=/tmp USER=root PATH={GIT_MINIMAL_PKG}/bin:{NIX_PKG}/bin:$PATH {APM} list --installed 2>&1"
)
assert "bc" in out, f"bc missing from apm list: {out!r}"
target.succeed(
    "/var/lib/profiles/per-user/root/current/bin/bc --version"
)

# 5. UPGRADE the system, then reboot into it
# Register and sync the durable system catalog through the packaged CLI
# before the offline upgrade resolver selects a candidate.
target.succeed(
    f"HOME=/tmp USER=root PATH={NIX_PKG}/bin:$PATH "
    f"{APM} registry --system add --no-verify "
    f"git://registry:9418/sysreg --name sysreg --priority 500 --branch {branch}",
    timeout=120,
)
target.succeed(
    f"HOME=/tmp USER=root PATH={NIX_PKG}/bin:$PATH "
    f"{APM} update --system --registry sysreg 2>&1",
    timeout=120,
)

out = target.succeed(
    f"HOME=/tmp PATH={GIT_MINIMAL_PKG}/bin:{NIX_PKG}/bin:$PATH {APM} image upgrade --dry-run 2>&1",
    timeout=120,
)
assert "test-2" in out, f"dry-run did not surface test-2: {out!r}"

# Download and authenticate the closure and raw image, then stage them
# into the inactive slot. Configuration remains on generation 1 until
# the candidate boots and re-evaluates the retained host inputs.
out = target.succeed(
    f"HOME=/tmp PATH={GIT_MINIMAL_PKG}/bin:{NIX_PKG}/bin:$PATH {APM} image upgrade --yes 2>&1",
    timeout=1800,
)
print("=== apm image upgrade output ===\n" + out)
assert "Downloading" in out, (
    f"system upgrade did not download the generation delta: {out!r}"
)
assert "staged in slot B" in out, out

gen = target.succeed("readlink /var/lib/profiles/system/current").strip()
assert gen == "gen-1", f"configuration changed before reboot: {gen!r}"
osrel = target.succeed("cat /etc/os-release")
assert "VERSION_ID=0.1.0" in osrel, osrel
image = json.loads(target.succeed(
    "cat /var/lib/profiles/image/state.json"
))
assert image["pending"] == 2, image

# Reboot through the full UEFI path. First-boot evaluation activates the
# retained host configuration, then boot assessment blesses the image.
target.reboot(timeout=600)
target.wait_until_succeeds(
    "systemctl is-active --quiet aos-image-boot-commit.service",
    timeout=420,
)
target.wait_until_succeeds(
    "systemctl is-active --quiet multi-user.target", timeout=420
)

gen = target.succeed("readlink /var/lib/profiles/system/current").strip()
assert gen == "gen-2", f"generation reverted across reboot: {gen!r}"
osrel = target.succeed("cat /etc/os-release")
assert "VERSION_ID=test-2" in osrel, (
    f"booted system is not the upgraded generation:\n{osrel}"
)
image = json.loads(target.succeed(
    "cat /var/lib/profiles/image/state.json"
))
assert image["running"] == 2, image
assert image["default"] == 2, image
assert image.get("pending") is None, image
target.succeed(
    "/var/lib/profiles/per-user/root/current/bin/bc --version"
)
failed = target.succeed("systemctl --failed --no-legend").strip()
if failed:
    print("--- failed units after reboot ---")
    print(failed)
    for line in failed.splitlines():
        fields = line.split()
        unit = fields[1] if fields and fields[0] == "*" else fields[0]
        print(f"--- journalctl -u {unit} -b ---")
        print(target.succeed(
            f"journalctl -u {unit} -b --no-pager -n 120 2>&1 || true"
        ))
assert not failed, f"failed units after reboot: {failed!r}"
