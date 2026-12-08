##! aos-sandbox-base-image — Read-only rootfs directory for AOS local sandboxes
##! with guest systemd PID 1, multi-user accounts, and in-sandbox nix-daemon.
##!
##! Produces a plain read-only merged-usr rootfs directory directly at `$out` so
##! its path satisfies `Spec.validStorePath` (`["", "nix", "store", name]`) with
##! zero EROFS packaging and zero loop devices. The image declares its required
##! `/nix/store` runtime closures in `/etc/aos-sandbox-roots` (systemd, nix,
##! bash, coreutils, grep, sed, findutils, util-linux), which Nix tracks
##! natively and `aos-sbx-store` bind-mounts read-only into each sandbox's local
##! `/nix/store` while seeding the sandbox-local SQLite Nix DB before guest
##! systemd boots.
{
  mkDerivation,
  bash,
  coreutils,
  findutils,
  grep,
  nix,
  sed,
  systemd,
  util-linux,
}: let
  version = "0.2.0";
  baseRoots = [
    systemd
    nix
    bash
    coreutils
    grep
    sed
    findutils
    util-linux
  ];
in
  mkDerivation {
    pname = "aos-sandbox-base-image";
    inherit version;
    src = null;
    dontPatchELF = true;
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
      ];
      target = [];
      role = "public-package";
    };
    buildDeps = [
      bash
      coreutils
    ];
    runtimeDeps = baseRoots;
    phases = [
      {
        name = "install";
        script = ''
          set -eu
          rm -rf "$out"
          root="$out"
          mkdir -p \
            "$root/usr/bin" \
            "$root/usr/local/bin" \
            "$root/usr/lib/systemd" \
            "$root/etc/nix" \
            "$root/etc/systemd/system-generators" \
            "$root/etc/systemd/system/sysinit.target.wants" \
            "$root/etc/systemd/system/sockets.target.wants" \
            "$root/etc/systemd/system/multi-user.target.wants" \
            "$root/dev" \
            "$root/proc" \
            "$root/sys" \
            "$root/run" \
            "$root/tmp" \
            "$root/var/tmp" \
            "$root/var/empty" \
            "$root/work" \
            "$root/nix/store" \
            "$root/nix/var/nix/daemon-socket" \
            "$root/nix/var/nix/builds" \
            "$root/root" \
            "$root/home/sandbox"
          chmod 1777 "$root/tmp" "$root/var/tmp"
          chmod 0555 "$root/var/empty"

          # Merged-usr layout matching systemd's default service PATH and zero taint.
          ln -s usr/bin "$root/bin"
          ln -s usr/bin "$root/sbin"
          ln -s bin "$root/usr/sbin"
          ln -s usr/lib "$root/lib"
          ln -s ../run "$root/var/run"

          # Declare base-image store closures mounted read-only by `aos-sbx-store`.
          cat > "$root/etc/aos-sandbox-roots" << 'EOF'
          ${systemd}
          ${nix}
          ${bash}
          ${coreutils}
          ${grep}
          ${sed}
          ${findutils}
          ${util-linux}
          EOF

          # Wire guest systemd as `/usr/lib/systemd/systemd` (`/lib/systemd/systemd`) and `/sbin/init`.
          ln -s "${systemd}/lib/systemd/systemd" "$root/usr/lib/systemd/systemd"
          ln -s /lib/systemd/systemd "$root/usr/bin/init"

          # Symlink core POSIX userland, systemd CLI, and Nix CLI into `/usr/bin` (`/bin`).
          ln -s "${bash}/bin/bash" "$root/usr/bin/bash"
          ln -s bash "$root/usr/bin/sh"

          for tool_dir in \
            "${coreutils}/bin" \
            "${grep}/bin" \
            "${sed}/bin" \
            "${findutils}/bin" \
            "${util-linux}/bin" \
            "${systemd}/bin" \
            "${nix}/bin"
          do
            for bin in "$tool_dir"/*; do
              [ -e "$bin" ] || continue
              name="$(basename "$bin")"
              [ -e "$root/usr/bin/$name" ] && continue
              ln -s "$bin" "$root/usr/bin/$name"
            done
          done

          # Multi-user guest accounts: root, systemd-journal, sandbox (UID 1000),
          # nixbld1..32 (UID 30001..30032, GID 30000), and nobody.
          cat > "$root/etc/passwd" << 'EOF'
          root:x:0:0:root:/root:/bin/bash
          systemd-journal:x:190:190:systemd-journal:/:/bin/false
          sandbox:x:1000:1000:sandbox:/home/sandbox:/bin/bash
          nobody:x:65534:65534:nobody:/:/bin/false
          EOF

          nixbld_members=""
          i=1
          while [ "$i" -le 32 ]; do
            uid=$((30000 + i))
            printf 'nixbld%d:x:%d:30000:Nix build user %d:/var/empty:/bin/false\n' \
              "$i" "$uid" "$i" >> "$root/etc/passwd"
            if [ -n "$nixbld_members" ]; then
              nixbld_members="$nixbld_members,nixbld$i"
            else
              nixbld_members="nixbld$i"
            fi
            i=$((i + 1))
          done

          cat > "$root/etc/group" << EOF
          root:x:0:
          systemd-journal:x:190:
          sandbox:x:1000:
          nixbld:x:30000:$nixbld_members
          nogroup:x:65534:
          EOF

          cat > "$root/etc/nsswitch.conf" << 'EOF'
          passwd: files
          group: files
          hosts: files dns
          EOF

          cat > "$root/etc/hosts" << 'EOF'
          127.0.0.1 localhost
          ::1 localhost
          EOF

          cat > "$root/etc/os-release" << 'EOF'
          NAME="AOS Sandbox"
          ID=aos-sandbox
          VERSION_ID="0.2"
          PRETTY_NAME="AOS Sandbox Base Image"
          EOF

          # Interactive login profile and bash configuration with sandbox-aware prompt.
          cat > "$root/etc/profile" << 'EOF'
          export PATH="/run/current-system/sw/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
          if [ -z "''${XDG_RUNTIME_DIR:-}" ]; then
            _uid="$(id -u 2>/dev/null || true)"
            if [ -n "$_uid" ] && [ -d "/run/user/$_uid" ]; then
              export XDG_RUNTIME_DIR="/run/user/$_uid"
            fi
            unset _uid
          fi
          if [ -n "''${BASH_VERSION:-}" ]; then
            if [ -f /etc/bash.bashrc ]; then
              . /etc/bash.bashrc
            fi
            if [ -f "$HOME/.bashrc" ]; then
              . "$HOME/.bashrc"
            fi
          fi
          EOF

          cat > "$root/etc/bash.bashrc" << 'EOF'
          case $- in
            *i*) ;;
            *) return ;;
          esac
          _sbx_host="''${AOS_SANDBOX_NAME:-$(hostname 2>/dev/null || echo sandbox)}"
          PS1="\u@''${_sbx_host}:\w\$ "
          unset _sbx_host
          EOF

          # Empty machine-id mountpoint so guest systemd initializes a fresh ephemeral ID.
          : > "$root/etc/machine-id"

          # In-sandbox Nix configuration: multi-user daemon with nixbld build users
          # and mandatory per-derivation mount/net/pid sub-sandboxing (`sandbox = true`).
          cat > "$root/etc/nix/nix.conf" << 'EOF'
          build-users-group = nixbld
          sandbox = true
          sandbox-fallback = false
          experimental-features = nix-command flakes
          trusted-users = root
          allowed-users = *
          EOF

          cat > "$root/etc/systemd/system.conf" << 'EOF'
          [Manager]
          DefaultEnvironment="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
          DefaultTimeoutStartSec=30s
          DefaultTimeoutStopSec=15s
          EOF

          cat > "$root/etc/systemd/journald.conf" << 'EOF'
          [Journal]
          Storage=volatile
          RuntimeMaxUse=16M
          Audit=no
          EOF

          # Minimal, container-native guest systemd unit graph.
          u="$root/etc/systemd/system"

          cat > "$u/local-fs-pre.target" << 'EOF'
          [Unit]
          Description=Preparation for Local File Systems
          DefaultDependencies=no
          EOF

          cat > "$u/local-fs.target" << 'EOF'
          [Unit]
          Description=Local File Systems
          DefaultDependencies=no
          After=local-fs-pre.target
          EOF

          cat > "$u/sandbox-setup.service" << 'EOF'
          [Unit]
          Description=Initialize sandbox guest user directories
          DefaultDependencies=no
          After=local-fs.target
          Before=sysinit.target sockets.target

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          ExecStart=/bin/sh -c 'mkdir -p /home/sandbox /var/tmp /var/empty /run/user/0 /run/user/1000 /nix/var/nix/daemon-socket /nix/var/nix/builds && chmod 1777 /var/tmp && chmod 0755 /root /home /home/sandbox && chown 1000:1000 /home/sandbox && chmod 0700 /run/user/0 /run/user/1000 && chown 0:0 /run/user/0 && chown 1000:1000 /run/user/1000 && chmod 0555 /var/empty'
          EOF

          cat > "$u/systemd-journald.socket" << 'EOF'
          [Unit]
          Description=Journal Sockets
          DefaultDependencies=no
          Before=sockets.target
          IgnoreOnIsolate=yes

          [Socket]
          ListenDatagram=/run/systemd/journal/socket
          ListenStream=/run/systemd/journal/stdout
          PassCredentials=yes
          PassSecurity=yes
          Service=systemd-journald.service
          SocketMode=0666
          DeferTrigger=yes
          EOF

          cat > "$u/systemd-journald-dev-log.socket" << 'EOF'
          [Unit]
          Description=Journal Socket (/dev/log)
          DefaultDependencies=no
          Before=sockets.target
          IgnoreOnIsolate=yes

          [Socket]
          ListenDatagram=/run/systemd/journal/dev-log
          PassCredentials=yes
          PassSecurity=yes
          Service=systemd-journald.service
          SocketMode=0666
          Symlinks=/dev/log
          DeferTrigger=yes
          EOF

          cat > "$u/systemd-journald.service" << 'EOF'
          [Unit]
          Description=Journal Service
          DefaultDependencies=no
          Requires=systemd-journald.socket
          After=systemd-journald.socket systemd-journald-dev-log.socket
          Before=sysinit.target
          IgnoreOnIsolate=yes

          [Service]
          ExecStart=${systemd}/lib/systemd/systemd-journald
          FileDescriptorStoreMax=4224
          Type=notify-reload
          Restart=always
          RestartSec=0
          RuntimeDirectory=systemd/journal
          RuntimeDirectoryPreserve=yes
          Sockets=systemd-journald.socket systemd-journald-dev-log.socket
          StandardOutput=null
          EOF

          cat > "$u/nix-daemon.socket" << 'EOF'
          [Unit]
          Description=Nix Daemon Socket (in-sandbox)
          DefaultDependencies=no
          After=sandbox-setup.service
          Before=sockets.target shutdown.target
          Conflicts=shutdown.target

          [Socket]
          ListenStream=/nix/var/nix/daemon-socket/socket
          SocketMode=0666

          [Install]
          WantedBy=sockets.target
          EOF

          cat > "$root/usr/bin/aos-sandbox-nix-daemon" << 'EOF'
          #!/bin/sh
          set -eu

          # Unmount all container-userns /proc/* submounts inside nix-daemon's
          # PrivateMounts=yes namespace (including /proc/kmsg and
          # /proc/sys/kernel/random/boot_id) so Linux's mnt_already_visible()
          # permits per-derivation CLONE_NEWPID procfs mounts (`sandbox = true`).
          # Other sandbox processes keep their masked /proc view untouched.
          for pass in 1 2; do
            for m in $(sed -n 's|^[^ ]* [^ ]* [^ ]* [^ ]* \(/proc/[^ ]*\) .*|\1|p' /proc/self/mountinfo | sort -ru); do
              umount -l "$m" 2>/dev/null || true
            done
          done
          rem="$(sed -n 's|^[^ ]* [^ ]* [^ ]* [^ ]* \(/proc/[^ ]*\) .*|\1|p' /proc/self/mountinfo || true)"
          if [ -n "$rem" ]; then
            echo "aos-sandbox-nix-daemon: remaining /proc submounts: $rem" >&2
          fi

          # Spawn nix-daemon in an identity-mapped child user namespace (0..65535) so
          # per-derivation CLONE_NEWNET build sandboxes can bring up loopback `lo`
          # while CAP_NET_ADMIN remains absent on the sandbox's outer network namespace
          # and all seccomp filters (including NETLINK_NETFILTER denial) stay enforced.
          fifo="/run/nix-daemon-userns.fifo"
          rm -f "$fifo"
          mkfifo -m 0600 "$fifo"

          unshare -U --keep-caps /bin/sh -c 'read _ < "$1"; rm -f "$1"; export LISTEN_PID=$$; exec "$2" --daemon' _ "$fifo" "${nix}/bin/nix-daemon" &
          child=$!

          self_ns="$(readlink /proc/$$/ns/user)"
          i=0
          while [ "$i" -lt 200 ]; do
            child_ns="$(readlink "/proc/$child/ns/user" 2>/dev/null || true)"
            if [ -n "$child_ns" ] && [ "$child_ns" != "$self_ns" ]; then
              break
            fi
            sleep 0.01
            i=$((i + 1))
          done

          printf '0 0 65536\n' > "/proc/$child/uid_map"
          printf '0 0 65536\n' > "/proc/$child/gid_map"
          printf 'go\n' > "$fifo"

          trap 'kill -TERM "$child" 2>/dev/null || true' TERM INT
          wait "$child"
          EOF
          chmod 0755 "$root/usr/bin/aos-sandbox-nix-daemon"

          cat > "$u/nix-daemon.service" << 'EOF'
          [Unit]
          Description=Nix Daemon (in-sandbox)
          Requires=nix-daemon.socket
          After=nix-daemon.socket

          [Service]
          ExecStart=/usr/bin/aos-sandbox-nix-daemon
          PrivateMounts=yes
          KillMode=control-group
          TasksMax=infinity
          LimitNOFILE=1048576
          Environment=NIX_REMOTE=
          Environment=PATH=${nix}/bin:/usr/bin:/bin
          EOF

          cat > "$u/sysinit.target" << 'EOF'
          [Unit]
          Description=System Initialization
          DefaultDependencies=no
          Requires=local-fs.target
          After=local-fs.target
          EOF

          cat > "$u/sockets.target" << 'EOF'
          [Unit]
          Description=Socket Units
          DefaultDependencies=no
          EOF

          cat > "$u/basic.target" << 'EOF'
          [Unit]
          Description=Basic System
          DefaultDependencies=no
          Requires=sysinit.target
          After=sysinit.target
          Wants=sockets.target
          After=sockets.target
          EOF

          cat > "$u/multi-user.target" << 'EOF'
          [Unit]
          Description=Multi-User System
          DefaultDependencies=no
          Requires=basic.target
          After=basic.target
          AllowIsolate=yes
          EOF

          cat > "$u/shutdown.target" << 'EOF'
          [Unit]
          Description=System Shutdown
          DefaultDependencies=no
          EOF

          cat > "$u/umount.target" << 'EOF'
          [Unit]
          Description=Unmount All Filesystems
          DefaultDependencies=no
          EOF

          cat > "$u/final.target" << 'EOF'
          [Unit]
          Description=Final Step
          DefaultDependencies=no
          After=shutdown.target umount.target
          EOF

          cat > "$u/systemd-poweroff.service" << 'EOF'
          [Unit]
          Description=System Power Off
          DefaultDependencies=no
          Requires=shutdown.target umount.target final.target
          After=shutdown.target umount.target final.target
          SuccessAction=poweroff-force
          EOF

          cat > "$u/poweroff.target" << 'EOF'
          [Unit]
          Description=System Power Off
          DefaultDependencies=no
          Requires=systemd-poweroff.service
          After=systemd-poweroff.service
          AllowIsolate=yes
          EOF

          ln -s multi-user.target "$u/default.target"
          ln -s poweroff.target "$u/sigpwr.target"
          ln -s poweroff.target "$u/halt.target"
          ln -s poweroff.target "$u/reboot.target"
          ln -s poweroff.target "$u/exit.target"

          ln -s ../sandbox-setup.service "$u/sysinit.target.wants/sandbox-setup.service"
          ln -s ../systemd-journald.service "$u/sysinit.target.wants/systemd-journald.service"
          ln -s ../systemd-journald.socket "$u/sockets.target.wants/systemd-journald.socket"
          ln -s ../systemd-journald-dev-log.socket "$u/sockets.target.wants/systemd-journald-dev-log.socket"
          ln -s ../nix-daemon.socket "$u/sockets.target.wants/nix-daemon.socket"
        '';
      }
    ];
    meta = {
      description = "Read-only merged-usr rootfs directory with guest systemd PID 1 and in-sandbox nix-daemon for AOS local sandboxes";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  }
