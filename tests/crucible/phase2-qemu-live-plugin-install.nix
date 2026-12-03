{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase2.qemuLivePluginInstall",
  liveWhitebox ? import ./phase2-qemu-live-whitebox-doorbell.nix {inherit pkgs lib;},
}: let
  runtimeInputs = [pkgs.coreutils pkgs.grep liveWhitebox];
  runtimeScript = ''
    set -eu
    cd "$TMPDIR"

    install_result=${liveWhitebox}/install-off-result
    grep -Fxq PASS "$install_result"
    grep -Fxq 'gate=gate:plugin-install-lifecycle' "$install_result"
    grep -Fxq 'plugin_loaded=rust-control-cdylib' "$install_result"
    grep -Fxq 'time_authority=rust-plugin' "$install_result"
    grep -Fxq 'setup_ack_ready=true' "$install_result"
    grep -Fxq 'handshake_slot=0' "$install_result"
    grep -Eq '^handshake_proto_version=[0-9]+$' "$install_result"
    grep -Eq '^handshake_abi_version=[0-9]+$' "$install_result"
    grep -Eq '^handshake_node_count=[1-9][0-9]*$' "$install_result"
    grep -Eq '^shmem_region_len=[1-9][0-9]*$' "$install_result"
    grep -Fxq 'boot_barrier_ceiling_enforced=true' "$install_result"
    grep -Eq '^completed_icount=[1-9][0-9]*$' "$install_result"
    grep -Eq '^execution_fingerprint=[0-9a-f]{64}$' "$install_result"
    grep -Fxq 'run_control_silent=true' "$install_result"
    grep -Fxq 'plugin_quit_consumed=true' "$install_result"
    grep -Fxq 'orderly_child_exit=true' "$install_result"
    grep -Fxq 'time_authority_is_rust_plugin=true' "$install_result"
    grep -Fxq 'whitebox=off' "$install_result"

    mkdir -p "$out"
    cat "$install_result" > "$out/result"
    {
      printf 'attr_path=%s\n' '${attrPath}'
      printf 'scope=rust-plugin-install-lifecycle-live-not-fingerprint-migration\n'
      printf 'plugins_loaded=rust-control-plugin-only\n'
      printf 'time_authority=rust-plugin-sim-shmem-dispatch\n'
      printf 'host_resource_authority=cgroup-v2,project-quota,unprivileged-child\n'
      printf 'lifecycle=handshake-scmrights-shmem-setupack-bootbarrier-run-silent-quit-exit\n'
    } >> "$out/result"
  '';
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-live-plugin-install";
    version = "0";
    src = null;

    buildDeps = runtimeInputs;

    phases = [
      {
        name = "retain-authoritative-install-run";
        script = runtimeScript;
      }
    ];
  }
