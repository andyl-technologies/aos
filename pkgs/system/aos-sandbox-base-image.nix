##! aos-sandbox-base-image — Default read-only rootfs directory for AOS local
##! sandboxes with guest systemd PID 1, native AOS abilities/APM runtime,
##! multi-user accounts, and in-sandbox nix-daemon.
##!
##! Thin wrapper over `pkgs.mkSandboxImage` sharing the OCI container evaluation,
##! facade, and initialization pipeline while declaring all guest identities,
##! configuration files, and services through `pkgs.aos-sandbox-guest`.
{mkSandboxImage}:
mkSandboxImage {
  name = "aos-sandbox-base-image";
  version = "0.4.0";
  description = "Read-only merged-usr rootfs directory with guest systemd PID 1 and in-sandbox nix-daemon for AOS local sandboxes";
}
