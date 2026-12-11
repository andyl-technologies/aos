# lib/testing/_fleet-interactive.nix — Outside-sandbox interactive fleet launcher.
#
# Same kernel/initrd/disk closure as `mkFleetTest`, but the effective image
# additionally bakes a root pubkey + DHCP on the user-mode NIC, and the
# launcher script attaches a second virtio-net NIC with
# `-netdev user,hostfwd=tcp:127.0.0.1:$PORT-:22` so the host can reach each
# guest's sshd.
#
# Build product is `bin/run-fleet-interactive` — a self-contained shell script
# with absolute store-path references for qemu, socat, coreutils. Designed to
# run outside the Nix sandbox; the aos CLI builds the derivation in-sandbox
# and `exec`s the script.
#
# No agent orchestration, no PING/SHUTDOWN. The user drives the VMs; the
# launcher prints an SSH command table and `wait`s for SIGINT.
{
  pkgs,
  lib,
  mkMachinesWithIndex,
  mkHostsEntries,
  mkMachineBuilds,
}: {
  spec,
  sshAuthorizedKey,
}: let
  inherit (spec) name machines;

  machinesWithIndex = mkMachinesWithIndex machines;
  hostsEntries = mkHostsEntries machinesWithIndex;
  machineBuilds = mkMachineBuilds {
    inherit machinesWithIndex hostsEntries sshAuthorizedKey;
    development = false;
  };

  # SSH host port = $AOS_FLEET_SSH_BASE + machine index, resolved at
  # launcher runtime (default 2222). Listening on 127.0.0.1 only. An
  # eval-time constant collided with whatever already holds :2222 on a
  # shared host; the env override keeps the launcher usable anywhere
  # without a rebuild.
  sshPort = mb: ''$(( AOS_FLEET_SSH_BASE + ${toString mb.index} ))'';

  # Per-machine launch fragment, spliced into the launcher.
  # Mirrors mkFleetTest's per-machine block, with two changes:
  #   - Adds a second `-netdev user,hostfwd=...` + `-device virtio-net-pci`
  #     for host->guest SSH on 127.0.0.1:$PORT.
  #   - Keeps the virtio-serial agent port and chardev. The host never
  #     connects to the agent socket in interactive mode, so the guest
  #     agent blocks indefinitely on read — quiet, no journal spam,
  #     no respawn loop. Removing the port would put the agent into
  #     "no transport found" -> restart-on-failure every second.
  perMachineLaunch =
    lib.concatMapStringsSep "\n" (
      mb:
        if mb.bootMode != "kernel"
        then
          throw ''
            fleet '${name}': interactive mode does not support image-boot
            machines yet — drive the sandboxed test, or boot the image by
            hand per docs/maintainers/source-build-quickstart.md.
          ''
        else ''
          echo ""
          echo "==> Starting machine: ${mb.name} (ip=${mb.ip} mac=${mb.mac} ssh-port=${toString (sshPort mb)})"

          AGENT_SOCK_${mb.name}="$FLEET_DIR/${mb.name}-agent.sock"
          SERIAL_SOCK_${mb.name}="$FLEET_DIR/${mb.name}-serial.sock"
          SERIAL_LOG_${mb.name}="$FLEET_DIR/${mb.name}-serial.log"
          QEMU_LOG_${mb.name}="$FLEET_DIR/${mb.name}-qemu.log"

          cp --reflink=auto --sparse=always "${mb.disk}/disk.img" "$FLEET_DIR/${mb.name}-disk.img"
          chmod u+w "$FLEET_DIR/${mb.name}-disk.img"
          ${lib.optionalString (mb.metadataISO != null) ''
            cp "${mb.metadataISO}/metadata.iso" "$FLEET_DIR/${mb.name}-metadata.iso"
            chmod u+w "$FLEET_DIR/${mb.name}-metadata.iso"
          ''}

          VMLINUZ_${mb.name}=$(ls "${mb.kernel}/boot/vmlinuz-"* | head -1)
          INITRD_${mb.name}="${mb.initrd}/initrd.img"

          echo "  Kernel:   ''${VMLINUZ_${mb.name}}"
          echo "  Initrd:   ''${INITRD_${mb.name}}"
          echo "  Disk:     $FLEET_DIR/${mb.name}-disk.img"
          ${lib.optionalString (mb.metadataISO != null) ''
            echo "  Metadata: $FLEET_DIR/${mb.name}-metadata.iso"
          ''}

          "${pkgs.socat}/bin/socat" -u UNIX-LISTEN:"''${SERIAL_SOCK_${mb.name}}",reuseaddr,fork \
                                        OPEN:"''${SERIAL_LOG_${mb.name}}",creat,append &
          DRAIN_PIDS+=($!)
          SOCK_WAIT=0
          while [ ! -S "''${SERIAL_SOCK_${mb.name}}" ]; do
            sleep 0.05
            SOCK_WAIT=$((SOCK_WAIT + 1))
            if [ "$SOCK_WAIT" -gt 100 ]; then
              echo "ERROR: ${mb.name} serial drain socket did not appear within 5s" >&2
              exit 1
            fi
          done

          # The user-mode netdev (eth1) is added *after* the mcast netdev
          # (eth0) so PCI bus ordering puts the fleet NIC first under
          # `net.ifnames=0`. eth1 takes a DHCP lease from QEMU's built-in
          # 10.0.2.0/24 server; QEMU forwards 127.0.0.1:$PORT on the host
          # to :22 in the guest.
          "${pkgs.qemu}/bin/qemu-system-x86_64" \
            "''${QEMU_ACCEL_ARGS[@]}" \
            -m ${toString mb.memoryMiB} \
            -smp ${toString mb.vcpuCount} \
            -nographic \
            -kernel "''${VMLINUZ_${mb.name}}" \
            -initrd "''${INITRD_${mb.name}}" \
            -append ${lib.escapeShellArg (lib.concatStringsSep " " mb.kernelParams)} \
            -drive file="$FLEET_DIR/${mb.name}-disk.img",format=raw,if=virtio \
            ${lib.optionalString mb.hostStoreMount ''
            -fsdev local,id=aos_host_store,path=/nix/store,security_model=none,readonly=on \
            -device virtio-9p-pci,fsdev=aos_host_store,mount_tag=aos-host-store \
          ''}
            ${lib.optionalString (mb.metadataISO != null) ''
            -drive id=metadata,file="$FLEET_DIR/${mb.name}-metadata.iso",if=none,format=raw,readonly=on \
            -device virtio-scsi-pci,id=scsi0 \
            -device scsi-cd,drive=metadata,bus=scsi0.0 \
          ''}
            -device virtio-serial \
            -device virtserialport,chardev=agent,name=aos.test.agent \
            -chardev socket,id=agent,path="''${AGENT_SOCK_${mb.name}}",server=on,wait=off \
            -chardev socket,id=ttyS0,path="''${SERIAL_SOCK_${mb.name}}",server=off \
            -serial chardev:ttyS0 \
            -netdev socket,id=fleet,mcast="$MCAST_GROUP:$MCAST_PORT",localaddr=127.0.0.1 \
            -device virtio-net-pci,netdev=fleet,mac=${mb.mac} \
            -netdev user,id=usernet,hostfwd=tcp:127.0.0.1:${toString (sshPort mb)}-:22 \
            -device virtio-net-pci,netdev=usernet,mac=${mb.debugMac} \
            -no-reboot \
              > "''${QEMU_LOG_${mb.name}}" 2>&1 &
          QEMU_PID_${mb.name}=$!
          QEMU_PIDS+=($!)
          sleep 0.2
          if ! kill -0 "''${QEMU_PID_${mb.name}}" 2>/dev/null; then
            echo "ERROR: QEMU for ${mb.name} exited immediately!" >&2
            cat "''${QEMU_LOG_${mb.name}}" 2>/dev/null || true
            exit 1
          fi
        ''
    )
    machineBuilds;

  sshTable =
    lib.concatMapStringsSep "\n" (mb: ''
      printf '    %-20s ssh -p %d -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1\n' \
        '${mb.name}:' ${toString (sshPort mb)}
    '')
    machineBuilds;

  # Path-list of per-machine serial logs, for the post-launch tail-f hint.
  serialLogHints =
    lib.concatMapStringsSep "\n" (mb: ''
      printf '    %-20s tail -f %s\n' '${mb.name}:' "$FLEET_DIR/${mb.name}-serial.log"
    '')
    machineBuilds;

  launcherScript =
    builtins.replaceStrings
    [
      "@bash@"
      "@name@"
      "@coreutils@"
      "@socat@"
      "@qemu@"
      "@perMachineLaunch@"
      "@sshTable@"
      "@serialLogHints@"
    ]
    [
      "${pkgs.bash}"
      name
      "${pkgs.coreutils}"
      "${pkgs.socat}"
      "${pkgs.qemu}"
      perMachineLaunch
      sshTable
      serialLogHints
    ]
    (builtins.readFile ./_fleet-launcher.sh);
in
  # Interactive launchers execute on the host, outside the sandbox's cache
  # mapping, so their image inputs must remain ordinary store artifacts.
  assert builtins.all (machine: !(lib.hasSuffix "-recipe" machine.disk.name)) machineBuilds;
    pkgs.mkDerivation {
      pname = "aos-fleet-interactive-${name}";
      version = "0";
      src = null;

      buildDeps = [pkgs.coreutils];

      # The output is the launcher script, executed outside the sandbox
      # after the build; its embedded store paths (qemu, disks, kernels,
      # metadata ISOs) are the product. The default nuke-references scrub
      # would rewrite them to dummy hashes and the launcher would try to
      # copy from a non-existent dummy /nix/store path at runtime.
      dontNukeRefs = true;

      LAUNCHER_SCRIPT = launcherScript;

      phases = [
        {
          name = "build";
          script = ''
            mkdir -p $out/bin
            printf '%s\n' "$LAUNCHER_SCRIPT" > $out/bin/run-fleet-interactive
            chmod +x $out/bin/run-fleet-interactive
          '';
        }
      ];
    }
