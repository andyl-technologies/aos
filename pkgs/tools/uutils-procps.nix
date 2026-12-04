##! uutils procps — Rust process utilities.
{
  lib,
  mkCargoPackage,
  fetchCargoDeps,
  fetchurl,
  pkg-config,
  systemd,
}:
import ./_uutils-package.nix {
  inherit lib mkCargoPackage fetchCargoDeps fetchurl;
} {
  repo = "procps";
  version = "0.0.1";
  revision = "b536810e8746385e1862aa8e344821854e2fea79";
  srcHash = "sha256-6euvqz5cqAWmPjj2fp/Dhp4Fgwz0nXge1wSs5CviuSA=";
  cargoHash = "sha256-p+aG606aDoNP8OxFKCCc7qEN9H5k1Q5YlPHRl6i00sc=";
  platformSupport = lib.packagePlatform.presets.linuxPublic;
  description = "Rust process utilities";
  mainProgram = "ps";
  toolCheck = self: {
    command = "${self}/bin/ps --help >/dev/null";
  };
  extraAttrs = {
    cargoFlags = "--bin procps";
    buildDeps = [pkg-config];
    runtimeDeps = [systemd];
    postInstall = ''
      cargo tree --offline --depth 1 --edges normal,build --format '{p}' --prefix none \
        | sed -n 's/^uu_\([^ ]*\) .*/\1/p' \
        | while read -r utility; do
            ln -s procps "$out/bin/$utility"
          done

      test -L "$out/bin/ps"
      test -L "$out/bin/free"
    '';
  };
}
