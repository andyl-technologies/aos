# Understand and operate `host.nix`

`host.nix` is the machine-owned Nix module delivered at boot, separate from the
immutable system variant (what ships in the image) and platform instance facts
(what the hypervisor/cloud reports).

First boot projects and commits `aos.provisioning.storage` once in the initrd;
stage 2 then acquires declared packages (`aos.apm.desiredPackages`), evaluates
the complete module graph, runs journaled effects (including mounting the EROFS
`/etc` lower), and commits one numbered native system-profile generation.

## Supported form and boot lifecycle

Provide a self-contained literal Nix module (prefer a plain attribute set over
a function; images supporting `aos.config-bundle/v1` also accept an authorized
source bundle with relative imports):

```nix
{
  aos.provisioning.storage.partitions.var.sizeMin = "8G";
}
```

```text
metadata transport -> authorize host.nix
  -> initrd: strict closed `aos.provisioning.storage` projection -> commit storage once
  -> switch_root -> stage 2: acquire `aos.apm.desiredPackages` -> evaluate full graph
  -> run journaled effects (EROFS /etc lower, files, services) -> publish system generation
```

- Initrd fails before any disk mutation on unknown or mistyped provisioning
  fields; package-owned host options are deferred until stage 2.
- Stage 2 publishes the profile's `current` pointer only after effects commit;
  interrupted work recovers before applying any later change.

## Choose a delivery channel

Offline media takes precedence over DMI-based cloud detection (AWS IMDSv2, GCP,
Azure, DigitalOcean, OpenStack; unrecognized platforms default to bare metal).

| Channel | Module path | Detached signature |
| --- | --- | --- |
| AOS metadata drive, label `AOS-META` (also supports `/facts.json`) | `/host.nix` | `/host.nix.sig` |
| NoCloud drive, label `cidata` | `/user-data` | `/user-data.sig` |
| OpenStack config drive, label `config-2` | `/openstack/latest/user_data` | `/openstack/latest/user_data.sig` |
| QEMU `fw_cfg` (`-fw_cfg name=opt/org.andyl/host-nix,file=host.nix`) | `opt/org.andyl/host-nix` | `opt/org.andyl/host-nix.sig` |
| AWS | Native user-data (literal Nix or JSON pointer) | Pointer `sig_url` only |
| GCP, Azure, DigitalOcean, OpenStack | Native user-data (literal Nix) | Not available via native metadata |

`AOS-META` fits the 11-character FAT volume label limit (USB sticks work); AOS
refuses to boot from provisioning input if multiple attached devices share the
label. Build an ISO with `xorriso`:

```sh
mkdir -p metadata && cp host.nix metadata/host.nix
xorriso -as mkisofs -V AOS-META -o metadata.iso metadata
```

When AWS user-data exceeds inline limits, supply a strict JSON pointer (use an
offline config drive on clouds without detached-signature support when signed
mode is required):

```json
{
  "host_nix_url": "https://config.example/hosts/web-01.nix",
  "sha256": "LOWERCASE_HEX_SHA256",
  "sig_url": "https://config.example/hosts/web-01.nix.sig"
}
```

## Choose the trust policy

The image selects the trust mode:

- **Platform trust (default):** `aos.config.evalAtBoot.trust = "platform"`
  trusts control of the selected metadata channel (protect offline media
  attachment as a privileged operation).
- **Signed trust:** Bake dedicated Ed25519 operator keys into the system
  variant (prefix must match the attribute name; multiple entries support
  rotation overlap):

```nix
{...}: {
  imports = [./server.nix];

  aos.config.evalAtBoot.trust = "signed";
  aos.apm.configKeys.ops = [
    "ops:Ed25519:AAAAC3NzaC1lZDI1NTE5AAAA_REPLACE_WITH_PUBLIC_KEY"
  ];
}
```

Sign the exact `host.nix` bytes in the `aos-config` SSHSIG namespace (producing
`host.nix.sig`; any whitespace change invalidates the signature):

```sh
ssh-keygen -Y sign -f /secure/path/aos-config-ed25519 -n aos-config host.nix
```

On first boot with operator input, signed mode fails closed on missing keys or
invalid signatures (with no input, fallback storage defaults apply). After
provisioning commits, unavailable or unauthorized new input is ignored and the
active configuration stays in place.

## Storage schema

Default intent creates `swap` (fixed 2 GiB) and `var` (4 GiB min, grows to fill
boot disk). Every extra disk referenced via `device = "/dev/disk/by-id/..."`
(`device = null` selects the `root-a` disk) must already carry a GPT table
(`sudo sgdisk --clear /dev/disk/by-id/...`); AOS preflights all devices before
any mutation.

### Partition, array, filesystem, and mount options

| Option / Layer | Rules and defaults |
| --- | --- |
| `partitions.<name>` | `device` (`null` = boot disk, else `/dev/disk/by-id/...`), `label`, `type` (`linux-generic`), `sizeMin`/`sizeMax`, `grow` (at most one per disk; disable on `var` before assigning elsewhere), `weight`, `priority`, `format`, `uuid` (optional deterministic GPT UUID), `encryption` (`"none"` or `"tpm2"`). |
| `arrays.<name>` | MD metadata 1.2 (homehost `aos`): `level` (`raid0`/`raid1` min 2, `raid10`/`raid5` min 3, `raid6` min 4), `members` (keep member `format = null`), `format` (`ext4`/`xfs`/`null`), `encryption`. Array name is the filesystem label and must not collide with partition labels. |
| `format` | `ext4` (default, 16-byte label, required for `/var`), `xfs` (12-byte label, data volumes), `vfat` (11-byte label, plain exchange partitions). ZFS is selected via `aos.profiles.bareMetalZfs` ([support tiers](support-status.md#filesystem-support-tiers)). |
| `encryption = "tpm2"` | Measured-boot images only (`encryption = "none"` is rejected on `/var` when measured boot is enabled). Sealed data volumes format on first enforcing Secure Boot; escrow `/run/aos-volume-recovery/<name>.key` off-host. |
| `aos.filesystems.volumes.<name>` | Stage-2 mount by label (`mountPoint` under `/srv` or `/var`, optional `mountOptions`). Wanted (not required) by `local-fs.target`, so missing/unsealed volumes do not block boot. `var` is initrd-mounted and cannot be listed here. |

### Composed partitions, separate disk, and encrypted mount example

```nix
{
  aos.provisioning.storage.partitions = {
    swap = { sizeMin = "8G"; sizeMax = "8G"; };
    var = { sizeMin = "16G"; sizeMax = "16G"; grow = false; };
    backup = {
      label = "backup";
      type = "linux-generic";
      sizeMin = "50G";
      sizeMax = "50G";
      format = "ext4";
      uuid = "d6fd9d6e-6a1c-4e56-b37d-08e0b21da97f";
      priority = 1000;
    };
    data = {
      device = "/dev/disk/by-id/wwn-0x5000c500REPLACE_ME";
      label = "data";
      sizeMin = "100G";
      sizeMax = null;
      format = "xfs";
      grow = true;
      encryption = "tpm2";
    };
  };

  aos.filesystems.volumes.data = {
    mountPoint = "/srv/data";
    mountOptions = [ "nosuid" "nodev" "noatime" ];
  };
}
```

### Mirror the system state

`/var` can live on an MD RAID1 array (`/dev/md/var`, label `var`; LUKS2-sealed
automatically on measured-boot images). The boot disk supplies `var`; extra
disks supply peer members (`format = null`, sized to smallest member). Image
slots and ESP stay on the boot disk; the recovery console does not yet open a
mirrored `/var` ([recovery](recovery.md#hosts-with-a-mirrored-var)).

```nix
{
  aos.provisioning.storage = {
    partitions = {
      var = { sizeMin = "64G"; sizeMax = "64G"; grow = false; };
      var-mirror = {
        device = "/dev/disk/by-id/nvme-REPLACE_ME_2";
        sizeMin = "64G";
        sizeMax = "64G";
      };
      data-a = { device = "/dev/disk/by-id/nvme-REPLACE_ME_3"; sizeMin = "1T"; grow = true; };
      data-b = { device = "/dev/disk/by-id/nvme-REPLACE_ME_4"; sizeMin = "1T"; grow = true; };
    };

    arrays = {
      var = { level = "raid1"; members = [ "var" "var-mirror" ]; };
      data = {
        level = "raid1";
        members = [ "data-a" "data-b" ];
        format = "xfs";
        encryption = "tpm2";
      };
    };
  };

  aos.filesystems.volumes.data.mountPoint = "/srv/data";
}
```

## Enable persistent home directories

`/root` is always bound from `/var/roothome`. Other accounts (UID `>= 1000`)
get persistent homes under `aos.homes.directory` (default `/var/home`, bound to
`/home`, mode `0700`, seeded once from `aos.homes.skel`) only when
`aos.homes.enable = true` (leave disabled on single-purpose servers):

```nix
{pkgs, ...}: {
  aos.homes.enable = true;

  aos.users.groups.alice = { gid = 1000; members = []; };
  aos.users.users.alice = {
    uid = 1000;
    group = "alice";
    shell = "${pkgs.bash}/bin/bash";
    description = "Workstation user";
  };

  environment.etc."ssh/authorized_keys/alice" = {
    text = "ssh-ed25519 AAAA_REPLACE_ME alice@example.com\n";
    mode = "0600";
  };

  # Optional: place homes on a dedicated TPM2-sealed volume:
  aos.provisioning.storage.partitions.home = {
    sizeMin = "64G"; sizeMax = "64G"; encryption = "tpm2";
  };
  aos.filesystems.volumes.home.mountPoint = "/var/home";
}
```

Reimaging or recreating `/var` removes all home directories; back them up as
host state. For unattended USB media installation, `aos.provisioning.install`
erases `targetDevice` (`/dev/disk/by-id/...`) only when `mode = "unattended"`
on [USB installer media](installation.md#install-from-a-usb-stick) (ignored on
normal first boot).

## Immutability, inspection, and boot diagnostics

First boot commits a provenance marker freezing the storage plan. On later
boots, AOS reports `coherent` (no pending changes), `divergent` (validation
failed, pending work, or missing array), or `unavailable` (no valid current
plan). Never delete provisioning markers by hand; to change a committed disk
layout, back up data and reimage.

```sh
# Boot controller logs (initrd -> receiver -> stage-2 host controller)
journalctl -b \
  -u aos-ability-initrd-controller.service \
  -u aos-ability-host-receiver.service \
  -u aos-ability-host-controller.service

# Transient initrd plan & durable provisioning record
cat /run/aos/storage-provisioning/provisioning-plan.json
cat /var/lib/aos-provisioning/audit.json
cat /var/lib/aos-provisioning/initial-plan.json

# Active native system profile and journals
apm config status
readlink /var/lib/profiles/system/current
```

Generation/effect journals live under `/var/lib/profiles/system/deployment` and
configuration lowers under `/var/lib/aos/configuration-lowers`.

## Understand the runtime boundary

A single module (in boot-delivered `host.nix` or applied interactively via
`apm config` / `apm switch` — see [Configure an AOS host](configuration.md) and
[Manage machine-wide packages](packages.md#manage-machine-wide-packages)) can
select a package and configure its service together:

```nix
{
  aos.apm.desiredPackages = ["tailscale"];
  aos.services.tailscale.enable = true;
}
```

Stage 2 / `apm config apply` acquires declared packages through authenticated
registries before evaluating package-owned options and commits both in one
generation (`apm config apply --dry-run` reports missing acquisitions without
fetching). Runtime `apm config` commands never rewrite the boot metadata
source.

- **Cloud SSH keys:** normalized into `host.facts.ssh_authorized_keys` as pure
  data; they never grant SSH access unless a trusted module explicitly projects
  them into `environment.etc."ssh/authorized_keys/USER"`.
- **Secrets:** kept out of the Nix value graph; `host.nix` carries only opaque
  `secretRef` handles resolved during activation (system credentials,
  desired-TOML, TPM2 credstore, mode `0600`; see
  [Manage secrets on AOS](secrets.md)).
