##! aos-sandbox-base — Default read-only root tree for AOS local sandboxes
##! with guest systemd PID 1, native AOS abilities/APM runtime, multi-user
##! accounts, and in-sandbox nix-daemon.
##!
##! Thin wrapper over `pkgs.mkSandboxBase` sharing the OCI container evaluation,
##! facade, and initialization pipeline while declaring all guest identities,
##! configuration files, and services through `pkgs.aos-sandbox-guest`.
{mkSandboxBase}:
mkSandboxBase {
  name = "aos-sandbox-base";
  version = "0.4.0";
  description = "Read-only merged-usr root tree with guest systemd PID 1 and in-sandbox nix-daemon for AOS local sandboxes";
  evidenceSources = [./aos-sandbox-base.nix];
}
