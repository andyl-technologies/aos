##! aos-sandbox-guest — Native AOS guest integration package for local sandboxes.
##!
##! Provides the sandbox guest helper scripts (`aos-sandbox-nix-daemon`,
##! `sandbox-setup`, `apply-host-config`, `host-config-ctl`) and the native AOS
##! package module (`_aos-sandbox-guest/module.nix`) declaring guest identities, configuration
##! files, container-native systemd units, and bootstrap services through the
##! standard AOS abilities/effects layer.
{
  lib,
  mkDerivation,
  aos-configuration-provider,
  aos-host-policy,
  apm,
  bash,
  coreutils,
  dbus,
  findutils,
  nix,
  sed,
  service-management,
  systemd,
  util-linux,
}:
mkDerivation {
  pname = "aos-sandbox-guest";
  version = "0.1.0";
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

  module = ./_aos-sandbox-guest;
  moduleDeps = [
    service-management
    systemd
    aos-configuration-provider
    aos-host-policy
    dbus
  ];

  buildDeps = [
    bash
    coreutils
  ];
  runtimeDeps = [
    bash
    coreutils
    findutils
    sed
    util-linux
    nix
    apm
    systemd
  ];

  phases = [
    {
      name = "install";
      script = ''
        set -eu
        mkdir -p "$out/bin" "$out/libexec/aos-sandbox-guest"

        cat > "$out/bin/aos-sandbox-nix-daemon" << 'EOF'
        #!${bash}/bin/bash
        set -eu

        export PATH="${util-linux}/bin:${coreutils}/bin:${sed}/bin:${nix}/bin:/usr/bin:/bin"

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

        unshare -U --keep-caps ${bash}/bin/bash -c 'read _ < "$1"; rm -f "$1"; export LISTEN_PID=$$; exec "$2" --daemon' _ "$fifo" "${nix}/bin/nix-daemon" &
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
        chmod 0755 "$out/bin/aos-sandbox-nix-daemon"

        cat > "$out/libexec/aos-sandbox-guest/sandbox-setup" << 'EOF'
        #!${bash}/bin/bash
        set -eu
        export PATH="${coreutils}/bin:/usr/bin:/bin"

        mkdir -p \
          /home/sandbox \
          /var/tmp \
          /var/empty \
          /run/user/0 \
          /run/user/1000 \
          /nix/var/nix/daemon-socket \
          /nix/var/nix/builds
        chmod 1777 /tmp /var/tmp
        chmod 0755 /root /home /home/sandbox
        chown 1000:1000 /home/sandbox
        chmod 0700 /run/user/0 /run/user/1000
        chown 0:0 /run/user/0
        chown 1000:1000 /run/user/1000
        chmod 0555 /var/empty
        if [ -f /etc/shadow ]; then
          chmod 0600 /etc/shadow
        fi
        EOF
        chmod 0755 "$out/libexec/aos-sandbox-guest/sandbox-setup"

        cat > "$out/libexec/aos-sandbox-guest/apply-host-config" << 'EOF'
        #!${bash}/bin/bash
        set -euo pipefail

        export PATH="${apm}/bin:${nix}/bin:${coreutils}/bin:${findutils}/bin:/usr/bin:/bin"
        export AOS_RUNTIME="container"
        export NIX_REMOTE="local"
        unset AOS_CONTAINER_READ_ONLY

        config_dir="/run/host/config/modules"
        if [ ! -d "$config_dir" ]; then
          config_dir="/run/host/config"
        fi
        worktree="/var/lib/aos/config/modules.d"
        stamp="/var/lib/apm/sandbox-config-adopted.sha256"

        [ -d "$config_dir" ] || exit 0

        mapfile -t host_files < <(LC_ALL=C find "$config_dir" -maxdepth 1 -type f -name '*.nix' | LC_ALL=C sort)
        if [ "''${#host_files[@]}" -eq 0 ]; then
          removed=0
          for existing in "$worktree"/00-host-*.nix; do
            [ -e "$existing" ] || continue
            apm config remove --worktree "$worktree" "$(basename "$existing")"
            removed=1
          done
          if [ "$removed" -eq 1 ]; then
            apm config apply --worktree "$worktree"
          fi
          rm -f "$stamp"
          exit 0
        fi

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
        chmod 0755 "$out/libexec/aos-sandbox-guest/apply-host-config"

        cat > "$out/libexec/aos-sandbox-guest/host-config-ctl" << 'EOF'
        #!${bash}/bin/bash
        set -euo pipefail

        export PATH="${apm}/bin:${nix}/bin:${coreutils}/bin:/usr/bin:/bin"
        export AOS_RUNTIME="container"
        export NIX_REMOTE="local"
        unset AOS_CONTAINER_READ_ONLY

        worktree="/var/lib/aos/config/modules.d"
        apm_global=()

        while [ "$#" -gt 0 ]; do
          case "$1" in
            --json)
              apm_global+=(--json)
              shift
              ;;
            *)
              break
              ;;
          esac
        done

        subcmd="''${1:-}"
        if [ -z "$subcmd" ]; then
          echo "host-config-ctl: missing subcommand" >&2
          exit 2
        fi
        shift

        case "$subcmd" in
          status|list|diff|apply|discard)
            exec apm "''${apm_global[@]}" config "$subcmd" --worktree "$worktree" "$@"
            ;;
          remove)
            if [ "$#" -lt 1 ]; then
              echo "host-config-ctl: remove requires <name>" >&2
              exit 2
            fi
            name="$1"
            shift
            exec apm "''${apm_global[@]}" config remove --worktree "$worktree" "$name" "$@"
            ;;
          rollback)
            exec apm "''${apm_global[@]}" config rollback "$@"
            ;;
          add)
            if [ "$#" -lt 1 ]; then
              echo "host-config-ctl: add requires <name>" >&2
              exit 2
            fi
            name="$1"
            shift
            mkdir -p "$worktree"
            tmp="$(mktemp /tmp/aos-host-config-ctl.XXXXXXXXXX)"
            trap 'rm -f "$tmp"' EXIT
            cat > "$tmp"
            apm "''${apm_global[@]}" config add --worktree "$worktree" --name "$name" "$tmp" "$@"
            ;;
          replace)
            if [ "$#" -lt 1 ]; then
              echo "host-config-ctl: replace requires <name>" >&2
              exit 2
            fi
            name="$1"
            shift
            mkdir -p "$worktree"
            tmp="$(mktemp /tmp/aos-host-config-ctl.XXXXXXXXXX)"
            trap 'rm -f "$tmp"' EXIT
            cat > "$tmp"
            apm "''${apm_global[@]}" config replace --worktree "$worktree" "$name" "$tmp" "$@"
            ;;
          *)
            echo "host-config-ctl: unknown subcommand '$subcmd'" >&2
            exit 2
            ;;
        esac
        EOF
        chmod 0755 "$out/libexec/aos-sandbox-guest/host-config-ctl"
      '';
    }
  ];

  meta = {
    description = "Native AOS guest integration package for local sandboxes";
    homepage = "https://github.com/andyl/andyl-os";
    license = "Apache-2.0";
  };
}
