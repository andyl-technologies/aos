##! aos-sandbox-base-image — Read-only rootfs directory for AOS local sandboxes
##! with guest systemd PID 1, native AOS abilities/APM runtime, multi-user
##! accounts, and in-sandbox nix-daemon.
##!
##! Produces a plain read-only merged-usr rootfs directory directly at `$out` so
##! its path satisfies `Spec.validStorePath` (`["", "nix", "store", name]`) with
##! zero EROFS packaging and zero loop devices. Embeds an authenticated native
##! AOS container deployment bundle (`aos.initSystem.container = true`, built
##! through `lib.evalPackageModules` and `deployment-bundle.nix`) so sandboxes
##! activate D-Bus, services, configuration files, users/groups, and hot
##! runtime updates (`apm config`, `apm switch`, `apm install`, `apm rollback`)
##! through the exact same abilities/effects engine as bare-metal and
##! containerized AOS.
{
  lib,
  stdenv,
  mkDerivation,
  writeTextFile,
  hostPackages,
  aos-configuration-provider,
  aos-filesystem-provider,
  aos-host-policy,
  aos-init-provider,
  aos-package-runtime,
  apm,
  bash,
  ca-certificates,
  coreutils,
  dbus,
  findutils,
  gcc-libs,
  glibc,
  grep,
  nix,
  sed,
  systemd,
  util-linux,
}: let
  version = "0.3.0";

  packageRoots = lib.uniqueBy builtins.toString [
    glibc
    gcc-libs
    ca-certificates
    bash
    coreutils
    findutils
    grep
    sed
    util-linux
    nix
    systemd
    dbus
    apm
    aos-package-runtime
  ];

  packageModules = lib.uniqueBy builtins.toString (
    packageRoots
    ++ [
      aos-filesystem-provider
      aos-configuration-provider
      aos-init-provider
      aos-host-policy
    ]
  );

  startupExecutable = builtins.unsafeDiscardStringContext "${aos-package-runtime}/bin/aos-package-runtime";
  systemdExecutable = builtins.unsafeDiscardStringContext "${systemd}/lib/systemd/systemd";

  sandboxInitConfiguration = writeTextFile {
    name = "aos-sandbox-native-init-configuration";
    text = ''
      {lib, ...}: {
        aos.initSystem.container = true;
        aos.initSystem.containerStartupExecutable = "${startupExecutable}";
        aos.journald.storage = lib.mkDefault "volatile";
        aos.journald.maxUseBytes = lib.mkDefault 16777216;
        aos.abilities.initSystem.operations.install.effects.default.input = {
          executable = lib.mkDefault "${systemdExecutable}";
          arguments = lib.mkDefault [];
        };
        # Keep the container/sandbox root profile and merged-usr `/usr/bin` on
        # login PATH alongside any per-user APM profile.
        aos.abilities.configuration.operations.file.effects.login-package-path.input.content = lib.mkForce '''
          # Resolve the current account rather than inheriting a caller's USER.
          aos_login_user=$(${coreutils}/bin/id -un)
          case "$aos_login_user" in
            ""|*/*|.|..|root)
              export PATH="/run/wrappers/bin:/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/var/lib/profiles/system/current/bin:/var/lib/profiles/system/current/sbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
              ;;
            *)
              export PATH="/run/wrappers/bin:/var/lib/profiles/per-user/$aos_login_user/current/bin:/var/lib/profiles/per-user/$aos_login_user/current/sbin:/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/var/lib/profiles/system/current/bin:/var/lib/profiles/system/current/sbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
              ;;
          esac
          unset aos_login_user
        ''';
      }
    '';
  };

  osRelease = {
    name = "aos";
    version = "0.1.0";
  };
  scope = ["profile" "/var/lib/profiles/per-user/root"];
  packageArtifacts = lib.packageModules.payloads packageRoots;
  configuration = [(builtins.toString sandboxInitConfiguration)];

  preparedInput = lib.build.evaluationInput {
    inherit lib scope configuration osRelease packageArtifacts;
    pkgs = hostPackages;
    packages = packageModules;
    runtimeConfiguration = [];
    system = stdenv.hostPlatform.system;
  };

  evaluatedDeployment = lib.evalPackageModules {
    inherit osRelease scope packageArtifacts;
    enforceOsRequirements = true;
    packages = packageModules;
    operatorModules = configuration;
    runtimeModules = [];
    evaluationInput = preparedInput;
    evaluationInputs = [lib.packageModuleLibrary preparedInput];
  };

  deploymentBundle = (import ../containers/_aos-oci-backend/deployment-bundle.nix) {
    inherit lib scope osRelease configuration packageArtifacts;
    pkgs = hostPackages;
    packages = packageModules;
    withProfileRecords = true;
    evaluationInput = preparedInput;
    graph = evaluatedDeployment._withoutProvenance evaluatedDeployment.config.aos.activation.graph;
    retire = evaluatedDeployment.config.aos.activation.retire;
    system = stdenv.hostPlatform.system;
  };

  baseRoots = lib.uniqueBy builtins.toString (
    packageRoots
    ++ packageModules
    ++ deploymentBundle.nativeDeploymentParts
    ++ deploymentBundle.nativeEvaluationInputs
    ++ [
      deploymentBundle
      lib.packageModuleLibrary
    ]
  );

  bakedRootList = lib.concatStringsSep "\n" (map builtins.toString (packageRoots ++ [deploymentBundle]));
  sandboxRootsList = lib.concatStringsSep "\n" (map builtins.toString baseRoots);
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
            "$root/usr/lib/aos-container" \
            "$root/etc/nix" \
            "$root/etc/dbus-1/system.d" \
            "$root/etc/profile.d" \
            "$root/etc/ssl/certs" \
            "$root/etc/pki/tls/certs" \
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
            "$root/var/cache/apm" \
            "$root/var/lib/apm" \
            "$root/var/lib/aos/config/modules.d" \
            "$root/var/lib/aos/evaluation" \
            "$root/var/lib/dbus" \
            "$root/var/roothome" \
            "$root/var/home" \
            "$root/work" \
            "$root/nix/store" \
            "$root/nix/var/nix/daemon-socket" \
            "$root/nix/var/nix/builds" \
            "$root/nix/var/nix/gcroots/aos-profiles/per-user/root" \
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
          ln -s /nix/var/nix/gcroots/aos-profiles "$root/var/lib/profiles"

          # Authenticated native container deployment bundle and CA certificates.
          ln -s "${deploymentBundle}" "$root/usr/lib/aos-container/native-deployment"
          cp "${ca-certificates}/etc/ssl/certs/ca-bundle.crt" "$root/etc/ssl/certs/aos-ca-certificates.crt"
          ln -s /etc/ssl/certs/aos-ca-certificates.crt "$root/etc/ssl/certs/ca-certificates.crt"
          ln -s /etc/ssl/certs/aos-ca-certificates.crt "$root/etc/ssl/certs/ca-bundle.crt"
          ln -s /etc/ssl/certs/aos-ca-certificates.crt "$root/etc/pki/tls/certs/ca-bundle.crt"

          # Declare all base-image store closures mounted read-only by `aos-sbx-store`.
          cat > "$root/etc/aos-sandbox-roots" << 'EOF'
          ${sandboxRootsList}
          EOF

          cat > "$root/usr/lib/aos-container/baked-roots" << 'EOF'
          ${bakedRootList}
          EOF

          # Phase-1 native container setup helper invoked by `aos-sbx-init` before
          # `execve`ing guest systemd (and callable via `--setup-only` by APM).
          # Uses the exact `.aos-container-init.lock` / `.aos-container-ready`
          # protocol while skipping `nix-store --load-db` because `aos-sbx-store`
          # already seeded the sandbox-local Nix database on the host.
          cat > "$root/usr/lib/aos-container/setup" << 'EOF'
          #!${bash}/bin/bash
          set -euo pipefail

          export PATH="${nix}/bin:${coreutils}/bin:${findutils}/bin:${util-linux}/bin:/usr/bin:/bin"
          export AOS_RUNTIME="container"
          export NIX_REMOTE="local"
          unset AOS_CONTAINER_READ_ONLY

          state_dir="/nix/var/nix"
          gcroots_dir="$state_dir/gcroots"
          profile_gcroots="$gcroots_dir/aos-profiles"
          init_lock="$state_dir/.aos-container-init.lock"
          ready_marker="$state_dir/.aos-container-ready"

          mkdir -p \
            "$gcroots_dir/aos-container-baked" \
            "$profile_gcroots/per-user/root" \
            /var/cache/apm \
            /var/lib/apm/container-runtime \
            /var/lib/aos/config/modules.d \
            /var/lib/aos/evaluation \
            /var/lib/dbus \
            /var/roothome \
            /var/home \
            /run/dbus \
            /run/user/0 \
            /run/user/1000 \
            /etc/dbus-1/system.d \
            /etc/profile.d \
            /home/sandbox \
            /var/tmp \
            /var/empty \
            /root/.cache/apm \
            /root/.config/apm \
            /root/.local/share/apm/registries \
            /root/.local/share/apm/remote \
            /root/.local/state/apm

          chmod 1777 /var/tmp
          chmod 0755 /root /home /home/sandbox
          chown 1000:1000 /home/sandbox
          chmod 0700 /run/user/0 /run/user/1000
          chown 0:0 /run/user/0
          chown 1000:1000 /run/user/1000
          chmod 0555 /var/empty

          exec 9<> "$init_lock"
          chmod 0600 "$init_lock"
          flock -x 9
          rm -f -- "$ready_marker"

          while IFS= read -r baked_root || [ -n "$baked_root" ]; do
            [ -n "$baked_root" ] || continue
            root_name="''${baked_root##*/}"
            ln -sfn "$baked_root" "$gcroots_dir/aos-container-baked/$root_name"
          done < /usr/lib/aos-container/baked-roots

          "${aos-package-runtime}/bin/aos-package-runtime" container-startup \
            --image-input /usr/lib/aos-container/native-deployment \
            --state-directory /var/lib/apm/container-runtime >/dev/null

          pid1_stat=$(< /proc/1/stat)
          pid1_fields_text="''${pid1_stat##*) }"
          read -r -a pid1_fields <<< "$pid1_fields_text"
          pid1_start_time="''${pid1_fields[19]}"

          ready_fresh=$(mktemp "$state_dir/.aos-container-ready.fresh.XXXXXXXXXX")
          printf 'schema=aos.container.ready/v1\npid1_start_time=%s\n' \
            "$pid1_start_time" > "$ready_fresh"
          chmod 0444 "$ready_fresh"
          mv --no-copy -T "$ready_fresh" "$ready_marker"

          flock -u 9
          exec 9>&-
          EOF
          chmod 0755 "$root/usr/lib/aos-container/setup"

          # Wire guest systemd as `/usr/lib/systemd/systemd` (`/lib/systemd/systemd`) and `/sbin/init`.
          ln -s "${systemd}/lib/systemd/systemd" "$root/usr/lib/systemd/systemd"
          ln -s /lib/systemd/systemd "$root/usr/bin/init"

          # Symlink core POSIX userland, systemd CLI, D-Bus, APM, and Nix CLI into `/usr/bin` (`/bin`).
          ln -s "${bash}/bin/bash" "$root/usr/bin/bash"
          ln -s bash "$root/usr/bin/sh"
          ln -s "${apm}/bin/apm" "$root/usr/bin/apm"

          for tool_dir in \
            "${coreutils}/bin" \
            "${grep}/bin" \
            "${sed}/bin" \
            "${findutils}/bin" \
            "${util-linux}/bin" \
            "${systemd}/bin" \
            "${dbus}/bin" \
            "${nix}/bin"
          do
            for bin in "$tool_dir"/*; do
              [ -e "$bin" ] || continue
              name="$(basename "$bin")"
              [ -e "$root/usr/bin/$name" ] && continue
              ln -s "$bin" "$root/usr/bin/$name"
            done
          done

          # Multi-user guest accounts: root, sandbox (UID 1000), nixbld1..32
          # (UID 30001..30032, GID 30000), and nobody. System service accounts
          # (`messagebus`, `systemd-*`) are managed natively by AOS identity effects.
          cat > "$root/etc/passwd" << 'EOF'
          root:x:0:0:root:/root:/bin/bash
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
          sandbox:x:1000:
          nixbld:x:30000:$nixbld_members
          nogroup:x:65534:
          EOF

          cat > "$root/etc/shadow" << 'EOF'
          root:!:19000:0:99999:7:::
          sandbox:!:19000:0:99999:7:::
          EOF
          chmod 0600 "$root/etc/shadow"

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
          NAME="aos"
          ID=aos
          VERSION="0.1.0"
          VERSION_ID="0.1.0"
          PRETTY_NAME="aos 0.1.0 (AOS Sandbox)"
          AOS_CONTAINER=1
          AOS_SYSTEM=${stdenv.hostPlatform.system}
          AOS_STATE_VERSION=1
          AOS_PACKAGE_MODULE_LIBRARY=${lib.packageModuleLibrary}
          EOF

          # Interactive login profile and bash configuration with sandbox-aware prompt.
          cat > "$root/etc/profile" << 'EOF'
          export AOS_RUNTIME="container"
          export SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt"
          export NIX_SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt"
          export PATH="/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/run/current-system/sw/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
          if [ -z "''${XDG_RUNTIME_DIR:-}" ]; then
            _uid="$(id -u 2>/dev/null || true)"
            if [ -n "$_uid" ] && [ -d "/run/user/$_uid" ]; then
              export XDG_RUNTIME_DIR="/run/user/$_uid"
            fi
            unset _uid
          fi
          if [ -d /etc/profile.d ]; then
            for _f in /etc/profile.d/*.sh; do
              [ -r "$_f" ] && . "$_f"
            done
            unset _f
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
          DefaultEnvironment="AOS_RUNTIME=container" "PATH=/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
          DefaultTimeoutStartSec=30s
          DefaultTimeoutStopSec=15s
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

          cat > "$root/usr/lib/aos-container/apply-host-config" << 'EOF'
          #!${bash}/bin/bash
          set -euo pipefail

          export PATH="${apm}/bin:${nix}/bin:${coreutils}/bin:${findutils}/bin:/usr/bin:/bin"
          export AOS_RUNTIME="container"
          export NIX_REMOTE="local"
          unset AOS_CONTAINER_READ_ONLY

          config_dir="/run/host/config"
          worktree="/var/lib/aos/config/modules.d"
          stamp="/var/lib/apm/sandbox-config-adopted.sha256"

          [ -d "$config_dir" ] || exit 0

          mapfile -t host_files < <(LC_ALL=C find "$config_dir" -maxdepth 1 -type f -name '*.nix' | LC_ALL=C sort)
          [ "''${#host_files[@]}" -gt 0 ] || exit 0

          read -r digest _ < <(
            for f in "''${host_files[@]}"; do
              printf '%s\0' "$(basename "$f")"
              cat "$f"
              printf '\0'
            done | sha256sum
          )

          if [ -f "$stamp" ] && [ "$(cat "$stamp" 2>/dev/null || true)" = "$digest" ]; then
            exit 0
          fi

          mkdir -p "$worktree" /var/lib/apm

          # Prune host-layered modules removed from `/run/host/config` while
          # preserving any interactive runtime modules added inside the sandbox.
          for existing in "$worktree"/00-host-*.nix; do
            [ -e "$existing" ] || continue
            base="$(basename "$existing")"
            if [ ! -f "$config_dir/$base" ]; then
              apm config remove --worktree "$worktree" "$base"
            fi
          done

          for f in "''${host_files[@]}"; do
            base="$(basename "$f")"
            if [ -e "$worktree/$base" ]; then
              apm config replace --worktree "$worktree" "$base" "$f"
            else
              apm config add --worktree "$worktree" --name "$base" "$f"
            fi
          done

          apm config apply --worktree "$worktree"

          stamp_tmp=$(mktemp "$stamp.fresh.XXXXXXXXXX")
          printf '%s\n' "$digest" > "$stamp_tmp"
          chmod 0644 "$stamp_tmp"
          mv --no-copy -T "$stamp_tmp" "$stamp"
          EOF
          chmod 0755 "$root/usr/lib/aos-container/apply-host-config"

          cat > "$u/aos-sandbox-config.service" << 'EOF'
          [Unit]
          Description=Adopt host-layered AOS sandbox Nix configuration
          After=aos-container-startup.service dbus.service
          Wants=aos-container-startup.service
          Before=multi-user.target
          ConditionDirectoryNotEmpty=/run/host/config

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          TimeoutStartSec=5min
          Environment=AOS_RUNTIME=container
          ExecStart=/usr/lib/aos-container/apply-host-config

          [Install]
          WantedBy=multi-user.target
          EOF

          ln -s ../sandbox-setup.service "$u/sysinit.target.wants/sandbox-setup.service"
          ln -s ../systemd-journald.service "$u/sysinit.target.wants/systemd-journald.service"
          ln -s ../systemd-journald.socket "$u/sockets.target.wants/systemd-journald.socket"
          ln -s ../systemd-journald-dev-log.socket "$u/sockets.target.wants/systemd-journald-dev-log.socket"
          ln -s ../nix-daemon.socket "$u/sockets.target.wants/nix-daemon.socket"
          ln -s ../aos-sandbox-config.service "$u/multi-user.target.wants/aos-sandbox-config.service"
        '';
      }
    ];
    meta = {
      description = "Read-only merged-usr rootfs directory with guest systemd PID 1 and in-sandbox nix-daemon for AOS local sandboxes";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  }
