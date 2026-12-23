##! aos-delivery -- Application-owned signed-delivery API client and bundle builder.
{
  lib,
  mkDerivation,
  python3,
  bash,
  coreutils,
  git,
  ca-certificates,
  buildPackages,
}: let
  mkArchivePackage = import ../../build-support/_archive-package.nix {inherit lib mkDerivation;};
in
  mkArchivePackage {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
        {
          abi = ["darwin"];
          cpu = ["x86_64" "aarch64"];
          os = ["darwin"];
        }
      ];
      target = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
        {
          abi = ["darwin"];
          cpu = ["x86_64" "aarch64"];
          os = ["darwin"];
        }
      ];
      role = "public-package";
    };
    pname = "aos-delivery";
    version = "1";
    src = ./_src;
    buildDeps = [buildPackages.python3 buildPackages.git coreutils];
    runtimeDeps = [python3 bash git ca-certificates];
    checkPhase = ''
      ${buildPackages.python3}/bin/python3 -B -m unittest discover -s . -p '*_test.py'
    '';
    installPhase = ''
      mkdir -p "$out/bin" "$out/lib/aos-delivery"
      cp delivery.py transport.py artifact.py cargo_inventory.py local_source.py "$out/lib/aos-delivery/"
      cat > "$out/bin/aos-delivery" <<EOF
      #!${bash}/bin/bash
      export SSL_CERT_FILE=${ca-certificates}/etc/ssl/certs/ca-certificates.crt
      export PATH=${git}/bin:\$PATH
      exec ${python3}/bin/python3 -B -E "$out/lib/aos-delivery/delivery.py" "\$@"
      EOF
      chmod +x "$out/bin/aos-delivery"
    '';
    meta.description = "Typed API-only application staging delivery client";
    meta.license = "Apache-2.0";
  }
