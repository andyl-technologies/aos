##! Bazel — build tool (default = Bazel 9)
{
  mkDerivation,
  lib,
  bazel-9,
}:
# Keep mkDerivation in the argument set so pkgs/default.nix stamps
# catalogName = "bazel" onto this alias while reusing the already-evaluated
# bazel-9 derivation instead of re-evaluating the bootstrap graph.
assert builtins.isFunction mkDerivation;
  bazel-9.overrideAttrs (_: {
    # The versioned package owns this maintenance unit; the alias does not.
    update = null;
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
  })
