# lib/testing/fleet.nix — Multi-VM test orchestrator (QEMU-only).
#
# Each machine boots through the selected platform's production initrd path.
# Per-machine identity and test transport configuration are baked into the
# image through `extendModules`. Tests may additionally
# attach a read-only `AOS-META` ISO to exercise the production
# cloud-metadata provisioning path.
# Inter-VM L2 is QEMU's `-netdev socket,mcast=…` transport — host-local
# UDP multicast carrying Ethernet frames — so no host bridge or tap setup
# is required. CAP_NET_ADMIN is not needed.
#
# Drivers: QEMU only. Single-VM tests use Firecracker via mkVMTest in
# lib/testing/vm.nix; the two harnesses are deliberately segregated by
# transport (vsock vs. virtio-serial) and don't share driver state.
#
# This module exposes two builders:
#   - `mkFleetTest spec`              — sandboxed test with PING/SHUTDOWN
#                                       agent orchestration. Used by
#                                       `aos test fleet <suite>`.
#   - `mkFleetTestInteractive {…}`    — outside-sandbox launcher with a
#                                       second user-mode NIC + hostfwd:22
#                                       and an SSH-key baked into the image
#                                       /etc. Reachable via
#                                       `aos test fleet <suite> --interactive
#                                                  --ssh-authorized-key …`.
#
# `mkFleetTest`'s returned derivation also carries a `.driverInteractive`
# attribute that, when applied to a pubkey string, produces the matching
# interactive build — analogous to nixpkgs' `passthru.driverInteractive`.
{
  pkgs,
  lib,
}: let
  vmLib = import ./vm.nix {inherit pkgs lib;};
  fleetMachines = import ./_fleet-machines.nix {inherit pkgs lib vmLib;};
  inherit (fleetMachines) mkMachinesWithIndex mkHostsEntries mkMachineBuilds;

  uriEncode = lib.uriEncode;
  dataUrl = content: "data:,${uriEncode content}";

  mkFleetTestInteractive = import ./_fleet-interactive.nix {
    inherit pkgs lib mkMachinesWithIndex mkHostsEntries mkMachineBuilds;
  };

  # ============================================================
  # mkFleetTest — sandboxed test launcher (the original entry point).
  # ============================================================
  mkFleetTest = spec: let
    # spec is already validated against fleetSpecType by the discoverer
    # — including the per-machine `packages` enum-against-`config.aos.packages`.
    inherit (spec) name testScript timeout machines;
    bootTimeout = spec.bootTimeout or null;
    systemReadyTimeout = spec.systemReadyTimeout or null;

    machinesWithIndex = mkMachinesWithIndex machines;
    hostsEntries = mkHostsEntries machinesWithIndex;
    machineBuilds = mkMachineBuilds {inherit machinesWithIndex hostsEntries;};

    # Driver manifest. One entry per fleet machine; transport pinned to
    # qemu. The driver consumes this JSON and starts each VM in order,
    # then exposes each machine to the testScript as a Python global
    # named after `mb.name` (e.g. controlplane, worker). Per-machine RAM
    # comes from the spec's `memoryMiB` (default 2 GiB), and CPU count from
    # `vcpuCount` (default 2).
    manifest =
      {
        inherit name timeout;
      }
      // (lib.optionalAttrs (bootTimeout != null) {boot_timeout = bootTimeout;})
      // (lib.optionalAttrs (systemReadyTimeout != null) {
        system_ready_timeout = systemReadyTimeout;
      })
      // {
        machines =
          builtins.map (
            mb:
              {
                inherit (mb) name mac ip;
                transport = "qemu";
                memory_mib = mb.memoryMiB;
                vcpu_count = mb.vcpuCount;
                # vTPM: when set, the driver launches a
                # per-machine swtpm and wires QEMU's tpm-tis to it.
                tpm = mb.tpm;
                expect_agent = mb.expectAgent;
                extra_disks = mb.extraDisks;
                host_store_mount = mb.hostStoreMount;
                filter_unicast = mb.filterUnicast;
                swtpm_bin = "${pkgs.swtpm}/bin/swtpm";
              }
              // (
                if mb.bootMode == "installer"
                then {
                  boot = "image";
                  # The installer writes this blank disk from the USB media.
                  disk = null;
                  disk_serial = "aos-install-target";
                  disk_size_mib = mb.imageDiskMiB;
                  fw_cfg = null;
                  firmware_code = "${pkgs.edk2}/FV/OVMF_CODE.fd";
                  firmware_vars = "${pkgs.edk2}/FV/OVMF_VARS.fd";
                  metadata = null;
                }
                else if mb.bootMode == "image"
                then {
                  boot = "image";
                  disk = "${builtins.toString mb.image}/${mb.imageName}";
                  disk_size_mib = mb.imageDiskMiB;
                  # Identity is baked into the image /etc, so no fw_cfg channel.
                  fw_cfg = null;
                  firmware_code = "${pkgs.edk2}/FV/OVMF_CODE.fd";
                  firmware_vars = "${pkgs.edk2}/FV/OVMF_VARS.fd";
                  metadata =
                    if mb.metadataISO == null
                    then null
                    else "${builtins.toString mb.metadataISO}/metadata.iso";
                }
                else
                  {
                    boot = "kernel";
                    kernel = builtins.toString mb.kernel;
                    initrd = "${builtins.toString mb.initrd}/initrd.img";
                    disk = "${builtins.toString mb.disk}/disk.img";
                    kernel_params = mb.kernelParams;
                    metadata =
                      if mb.metadataISO == null
                      then null
                      else "${builtins.toString mb.metadataISO}/metadata.iso";
                  }
                  // (lib.optionalAttrs (mb.varProvisioning == "repart") {
                    # Base disk ships no /var; grow the per-run copy by this
                    # many MiB so the selected platform can create /var on
                    # first boot (driver: aos_test_driver/qemu.py).
                    var_size_mib = mb.varSizeMiB;
                  })
              )
          )
          machineBuilds;
      };
    manifestFile = pkgs.writeTextFile {
      name = "aos-fleet-test-${name}-manifest.json";
      text = builtins.toJSON manifest;
      destination = "/manifest.json";
    };
    testPyFile = pkgs.writeTextFile {
      name = "aos-fleet-test-${name}-test.py";
      text = testScript;
      destination = "/test.py";
    };

    # The host-side glue is now thin: write manifest + test.py into
    # $TMPDIR, exec aos-test-driver, copy logs into $out. Per-machine
    # QEMU argv (including the mcast localaddr=127.0.0.1 pin) lives in
    # aos_test_driver/qemu.py.
    qemuDriverScript = ''
      set -eu

      # AOS build libs can conflict with QEMU's runtime linker.
      unset LD_LIBRARY_PATH

      cp ${manifestFile}/manifest.json "$TMPDIR/manifest.json"
      cp ${testPyFile}/test.py         "$TMPDIR/test.py"

      ${pkgs.aos-test-driver}/bin/aos-test-driver \
        --manifest "$TMPDIR/manifest.json" \
        --test     "$TMPDIR/test.py"

      mkdir -p "$out"
      for log in "$TMPDIR"/*-serial.log "$TMPDIR"/*-qemu.log; do
        [ -f "$log" ] && cp "$log" "$out/"
      done
      echo PASS > "$out/result"
    '';

    testDrv = pkgs.mkDerivation {
      pname = "aos-fleet-test-${name}";
      version = "0";
      src = null;

      buildDeps = [
        pkgs.coreutils
        pkgs.qemu
        pkgs.socat
        pkgs.python3
        pkgs.aos-test-driver
        # sgdisk — the driver relocates the GPT backup header after
        # growing an image-boot machine's per-run disk copy.
        pkgs.gptfdisk
      ];

      phases = [
        {
          name = "test";
          script = qemuDriverScript;
        }
      ];

      requiredSystemFeatures = ["kvm"];
    };
    # Expose the exact systems baked into the VM images for identity checks.
    machineSystems = builtins.listToAttrs (
      map (machine: {
        inherit (machine) name;
        value = machine.system;
      })
      machineBuilds
    );
  in
    # Attach `driverInteractive` as a function on the test derivation —
    # mirrors nixpkgs' `passthru.driverInteractive` shape, but applied
    # directly so callers don't need to reach through `passthru`.
    # Build via:
    #   nix-build -E '((import ./. {}).checks.fleet.<suite>.driverInteractive) "ssh-..."'
    testDrv
    // {
      # Expose the exact generated inputs for inspection without booting a VM.
      testScript = testPyFile;
      manifest = manifestFile;
      effectiveSystems = machineSystems;
      inherit machineSystems;
      driverInteractive = sshAuthorizedKey:
        mkFleetTestInteractive {inherit spec sshAuthorizedKey;};
    };
in {
  inherit mkFleetTest mkFleetTestInteractive uriEncode dataUrl;
}
