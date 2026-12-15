##! aos-sandbox-guest — Native AOS guest integration package for local sandboxes.
##!
##! Provides the sandbox guest helper scripts (`sandbox-setup`,
##! `apply-host-config`, `host-config-ctl`) and the native AOS package module
##! (`_aos-sandbox-guest/module.nix`) declaring guest identities, configuration
##! files, container-native systemd units, and bootstrap services through the
##! standard AOS abilities/effects layer. Guest Nix invocations route through
##! the host `aos-build-broker` at `/run/host/build.sock` (zero guest
##! `nix-daemon`).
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
  service-management,
  systemd,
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
    nix
    apm
    systemd
  ];

  phases = [
    {
      name = "install";
      script = ''
        set -eu
        mkdir -p "$out/libexec/aos-sandbox-guest"

        cat > "$out/libexec/aos-sandbox-guest/sandbox-setup" << 'EOF'
        #!${bash}/bin/bash
        set -eu
        export PATH="${coreutils}/bin:/usr/bin:/bin"

        mkdir -p \
          /home/sandbox \
          /var/tmp \
          /var/empty \
          /run/user/0 \
          /run/user/1000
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
        if [ -S /run/host/build.sock ]; then
          export NIX_REMOTE="unix:///run/host/build.sock"
        else
          export NIX_REMOTE="local"
        fi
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
        if [ -S /run/host/build.sock ]; then
          export NIX_REMOTE="unix:///run/host/build.sock"
        else
          export NIX_REMOTE="local"
        fi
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
