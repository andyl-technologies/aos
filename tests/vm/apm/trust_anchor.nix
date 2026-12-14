# tests/vm/apm/trust_anchor.nix — Image-baked registry trust anchor
#
# End-to-end check for the PKI root of trust: a registry config and its
# trust anchor are baked under /etc/apm (exactly the files the
# `aos.apm.registries` module generates), and a fresh consumer verifies
# and syncs the registry on first contact without any manual
# `apr trust pin`. In-band rotation then pins the roster into the
# consumer's writable trusted-keys store.
#
# Runs in a headless Firecracker microVM; the test script is PID 1 and
# may write /etc directly, standing in for the composefs /etc image.
{
  testing,
  pkgs,
  aosPkg,
}: let
  fixtures = import ./fixtures.nix {inherit pkgs aosPkg;};
  anchorDeps =
    fixtures.commonDeps
    ++ fixtures.nixRuntimeDeps
    ++ [
      pkgs.findutils
      pkgs.iproute2
      pkgs.python3
      pkgs.zstd
    ];
in {
  trust-anchor = testing.mkVMTest {
    name = "apm-trust-anchor";
    rootfsDeps = anchorDeps;
    memory = 2048;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${fixtures.setupNixEnv}
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_trust-anchor.bash;
  };
}
