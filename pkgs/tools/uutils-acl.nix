##! uutils acl — Rust ACL command suite.
{
  lib,
  mkCargoPackage,
  fetchCargoDeps,
  fetchurl,
}:
import ./_uutils-package.nix {
  inherit lib mkCargoPackage fetchCargoDeps fetchurl;
} {
  repo = "acl";
  version = "0.0.1";
  revision = "f99244539cb4ac4e1f7bfa86d8084d0569992aa5";
  srcHash = "sha256-vHi2ll114gSPtGMM/5VeenvMg+VvgemVMqO0cSosoG4=";
  cargoHash = "sha256-5g3fwciZUhEi8wpPBAD8kwyNio35i5v6yT12vFKx5Ec=";
  platformSupport = lib.packagePlatform.presets.linuxPublic;
  description = "Rust ACL command suite";
  mainProgram = "getfacl";
  toolCheck = self: {
    command = ''
      printf 'probe' > /tmp/uutils-acl-probe
      entries=$(${self}/bin/getfacl -c /tmp/uutils-acl-probe)
      case "$entries" in
        *'user::rw-'*) printf 'acl-read\n' ;;
        *) exit 1 ;;
      esac
    '';
    expectedOutput = "acl-read";
  };
  extraAttrs = {
    cargoFlags = "--bin acl";
    postInstall = ''
      cargo tree --offline --depth 1 --edges normal,build --format '{p}' --prefix none \
        | sed -n 's/^uu_\([^ ]*\) .*/\1/p' \
        | while read -r utility; do
            ln -s acl "$out/bin/$utility"
          done

      test -L "$out/bin/getfacl"
      test -L "$out/bin/setfacl"
      test -L "$out/bin/chacl"
    '';
  };
}
