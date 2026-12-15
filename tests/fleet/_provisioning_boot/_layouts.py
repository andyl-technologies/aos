# Fallback, multi-disk, and mirrored storage layout checks for provisioning-boot.
# Embedded via builtins.readFile after _common.py.

# A host with no operator input takes the schema-default arm and records
# that choice in the durable GPT marker.
fallback.succeed("systemctl is-active multi-user.target")
fallback.succeed(
    "test -e /dev/disk/by-partlabel/aos-provenance-fallback-v1"
)
fallback.succeed("test ! -e /run/aos-metadata")
fallback_failed = fallback.succeed(
    "systemctl --failed --no-legend"
).strip()
assert not fallback_failed, (
    f"failed units on fallback provisioning boot: {fallback_failed!r}"
)

# A committed fallback machine has no host.nix by definition, but it
# still re-evaluates the schema-default arm from retained stage evidence.
fallback.reboot()
fallback.wait_until_succeeds(
    "systemctl is-active multi-user.target", timeout=120
)
fallback.succeed("test -s /run/aos/manifest.json")

# The real renderer and repart implementation handle a second stable
# device in the same first-boot transaction. The whole-machine marker
# remains on the root disk while the data partition lands on the
# virtio serial-backed disk.
multidisk.succeed("systemctl is-active multi-user.target")
multidisk.succeed(
    "test -e /dev/disk/by-partlabel/aos-provenance-operator-v1"
)
data_dev = part_device(multidisk, "data")
data_parent = multidisk.succeed(
    f"{LSBLK} -ndo PKNAME {data_dev}"
).strip()
stable_data_parent = multidisk.succeed(
    "readlink -f /dev/disk/by-id/virtio-aos-data"
).strip().rsplit("/", 1)[-1]
assert data_parent == stable_data_parent, (
    f"data partition parent {data_parent!r} is not extra disk "
    f"{stable_data_parent!r}"
)
multidisk.succeed("test ! -e /run/aos-metadata")

# An additional desired partition on the extra disk produces pending
# repart work without mutating it, exercising the live divergence
# predicate against a layout with enough free space for a valid plan.
multidisk.succeed(
    "mkdir -p /run/aos-divergent && "
    "printf '%s\\n' '[Partition]' "
    "'Type=11111111-2222-4333-8444-555555555555' "
    "'Label=divergence-probe' 'SizeMinBytes=512M' 'SizeMaxBytes=512M' "
    "> /run/aos-divergent/10-probe.conf"
)
multidisk.succeed(
    f"result=$({SYSTEMD_REPART} "
    f"--definitions=/run/aos-divergent --dry-run=yes --empty=allow "
    f"--json=short /dev/{stable_data_parent}); "
    f"printf '%s\\n' \"$result\" | {JQ} -e "
    f"'any(.[]; .activity != \"unchanged\")' >/dev/null"
)

# Both mirrors were created in the first-boot transaction: the system
# state runs on /dev/md/var, the data volume on /dev/md/data mounted by
# its filesystem label, and every member is a linux-raid partition. The
# provenance marker committed only after the arrays existed.
LINUX_RAID = "a19d880f-05fc-4d3b-a006-743f0f84911e"


def storage_diagnostics():
    # Collected before an assertion fails so a broken layout explains
    # itself: unit state, kernel md state, udev symlinks, and the
    # journal lines of the units that assemble and mount the volumes.
    return mirrored.succeed(
        "systemctl --failed --no-legend; echo ---; cat /proc/mdstat;"
        " echo ---; ls -l /dev/md /dev/disk/by-label 2>&1; echo ---;"
        " journalctl -b --no-pager -o cat -u srv-data.mount"
        " -u 'dev-disk-by\\x2dlabel-data.device' -u aos-storage-topology"
        " 2>&1 | tail -40"
    )


def assert_mirrored_layout(label):
    mirrored.succeed("systemctl is-active multi-user.target")
    mounts = mirrored.succeed("cat /proc/mounts")
    md_var = mirrored.succeed("readlink -f /dev/md/var").strip()
    md_data = mirrored.succeed("readlink -f /dev/md/data").strip()
    assert f"{md_var} /var ext4" in mounts, (
        f"{label}: /var not on md/var:\n{mounts}\n{storage_diagnostics()}"
    )
    assert f"{md_data} /srv/data xfs" in mounts, (
        f"{label}: /srv/data not on md/data as xfs:\n{mounts}\n{storage_diagnostics()}"
    )
    for name, level, members in (("var", "raid1", 2), ("data", "raid1", 2)):
        detail = mirrored.succeed(f"{MDADM} --detail /dev/md/{name}")
        assert f"Raid Level : {level}" in detail, detail
        assert f"Raid Devices : {members}" in detail, detail
        assert f"Name : aos:{name}" in detail, detail
    failed = mirrored.succeed("systemctl --failed --no-legend").strip()
    assert not failed, f"{label}: failed units: {failed!r}"


assert_mirrored_layout("first boot")
mirrored.succeed("test -e /dev/disk/by-partlabel/aos-provenance-operator-v1")
mirrored.succeed("test ! -e /dev/disk/by-partlabel/aos-provisioning-pending-v1")
for label in ("var", "var-mirror", "data-a", "data-b"):
    member = part_device(mirrored, label)
    member_type = mirrored.succeed(f"{LSBLK} -no PARTTYPE {member}").strip().lower()
    assert member_type == LINUX_RAID, f"{label} has type {member_type!r}"
topology_log = mirrored.succeed(
    "journalctl -b -u aos-storage-topology.service --no-pager --output=cat"
)
assert "creating raid1 array var" in topology_log, topology_log
assert "creating raid1 array data" in topology_log, topology_log
assert "committed aos-provenance-operator-v1" in topology_log, topology_log
mirrored.succeed("test -s /var/lib/aos-provisioning/desired/storage-arrays")
volumes = mirrored.succeed("cat /run/aos-metadata/storage-volumes")
assert "data\tarray\t/dev/md/data\tdata\tnone\txfs" in volumes, volumes
assert "var\tarray\t/dev/md/var\tvar\tnone\text4" in volumes, volumes
mirrored.succeed("echo probe > /srv/data/probe && sync")

# Later boots assemble the committed arrays from their superblocks
# whether or not the plan is available, and the plan-backed boot reports
# the arrays as coherent.
mirrored.reboot()
mirrored.wait_until_succeeds("systemctl is-active multi-user.target", timeout=120)
assert_mirrored_layout("reboot")
mirrored.succeed('test "$(cat /run/aos-metadata/storage-coherence)" = coherent')
mirrored.succeed('test "$(cat /srv/data/probe)" = probe')
topology_log = mirrored.succeed(
    "journalctl -b -u aos-storage-topology.service --no-pager --output=cat"
)
assert "creating" not in topology_log, topology_log
assert "array var is active" in topology_log, topology_log

mirrored.reboot_without_metadata()
mirrored.wait_until_succeeds("systemctl is-active multi-user.target", timeout=120)
assert_mirrored_layout("metadata outage")
mirrored.succeed('test "$(cat /run/aos-metadata/storage-coherence)" = unavailable')
mirrored.succeed('test "$(cat /srv/data/probe)" = probe')
