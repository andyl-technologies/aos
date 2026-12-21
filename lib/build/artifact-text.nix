##! Writes companion documents without introducing compiler payload references.
{
  bash,
  coreutils,
  system,
}: {
  name,
  text,
  destination,
  releasePolicySource ? null,
}:
assert builtins.match "/.+" destination != null;
  builtins.derivation (
    {
      inherit name system text destination;
      builder = "${bash}/bin/bash";
      args = [
        "--noprofile"
        "--norc"
        "-euc"
        (
          ''
            target="$out$destination"
            ${coreutils}/bin/mkdir -p "$(${coreutils}/bin/dirname "$target")"
            ${coreutils}/bin/cp "$textPath" "$target"
          ''
          + (
            if releasePolicySource == null
            then ""
            else ''
              policy="$releasePolicySource/nix-support/aos-release-policy"
              if [ ! -f "$policy" ]; then
                echo "missing release policy: $policy" >&2
                exit 1
              fi
              ${coreutils}/bin/mkdir -p "$out/nix-support"
              ${coreutils}/bin/cp "$policy" "$out/nix-support/aos-release-policy"
            ''
          )
        )
      ];
      passAsFile = ["text"];
      preferLocalBuild = true;
      allowSubstitutes = false;
    }
    // (
      if releasePolicySource == null
      then {}
      else {inherit releasePolicySource;}
    )
  )
