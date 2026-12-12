# tests/vm/apm/kernel.nix - Immutable system transition option contracts.
#
# The production system lifecycle stages a complete authenticated A/B image;
# it cannot replace only the running kernel or userspace. This test executes
# every public and retained compatibility transition flag and proves invalid
# combinations fail before registry or profile state is consulted. Successful
# staging and reboot behavior is owned by the image-backed fleet lifecycle.
{
  testing,
  apm,
  pkgs,
}: {
  system-transition-options = testing.mkVMTest {
    name = "apm-system-transition-options";
    rootfsDeps = [
      apm
      pkgs.coreutils
      pkgs.grep
    ];

    testScript =
      ''
        APM="${apm}/bin/apm"
      ''
      + builtins.readFile ./_kernel.bash;
  };
}
