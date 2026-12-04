##! uutils shadow — Rust account and group management tools.
{
  lib,
  mkCargoPackage,
  fetchCargoDeps,
  fetchurl,
  linux-pam,
  libxcrypt,
}:
import ./_uutils-package.nix {
  inherit lib mkCargoPackage fetchCargoDeps fetchurl;
} {
  repo = "shadow";
  version = "0.5.1";
  tag = "0.5.1";
  srcHash = "sha256-D6hi+4xCXLznR8hueD/9B+x4cHgSBCB+QhJaGCVNkWE=";
  cargoHash = "sha256-hDwHivfVulgXhh1dvteuAxlONadgolZ2MbJUF8BtA7Y=";
  platformSupport = lib.packagePlatform.presets.linuxPublic;
  description = "Rust account and group management tools";
  mainProgram = "shadow-rs";
  toolCheck = self: {
    command = ''
      applets=$(${self}/bin/shadow-rs --list)
      case "$applets" in
        *passwd*useradd*userdel*) printf 'shadow-applets\n' ;;
        *) exit 1 ;;
      esac
    '';
    expectedOutput = "shadow-applets";
  };
  extraAttrs = {
    cargoFlags = "--bin shadow-rs";
    buildFeatures = ["pam"];
    runtimeDeps = [linux-pam libxcrypt];
    postInstall = ''
      cargo tree --offline --depth 1 --edges normal,build --features pam \
        --format '{p}' --prefix none \
        | sed -n '1d; s/^uu_\([^ ]*\) .*/\1/p' \
        | while read -r utility; do
            ln -s shadow-rs "$out/bin/$utility"
          done

      test -L "$out/bin/passwd"
      test -L "$out/bin/useradd"
      test -L "$out/bin/groupadd"
    '';
  };
}
