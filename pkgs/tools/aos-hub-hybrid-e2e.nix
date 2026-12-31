##! aos-hub-hybrid-e2e — End-to-end verification of the production hybrid Hub.
##!
##! Executes the actual compiled lean hybrid Worker (`pkgs.aos-hub-worker-dist`,
##! `wasm_hybrid_package`) under real `workerd`/Miniflare talking through a
##! strict RFC 9110 HTTPS reverse proxy to `aos-hub serve --topology hybrid`
##! backed by an ephemeral `pkgs.postgresql` instance.
##!
##! Runs hermetically inside the Nix build sandbox (`checks.integration.aos-hub-
##! hybrid-e2e-live-hybrid-topology`) as well as directly on any host via
##! `just test-hub-hybrid-e2e`.
{
  lib,
  mkDerivation,
  aos,
  aos-hub,
  aos-hub-worker-dist,
  bash,
  coreutils,
  git,
  miniflare,
  nodejs,
  openssh,
  openssl,
  postgresql,
  python3,
  workerd-source,
}: let
  driver = ./aos-hub-hybrid-e2e.py;
  workerRunner = ./aos-hub-hybrid-e2e-worker.cjs;
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxBuildInput;
    pname = "aos-hub-hybrid-e2e";
    version = "0.1.0";

    runtimeDeps = [
      aos
      aos.apr
      aos-hub
      aos-hub-worker-dist
      bash
      coreutils
      git
      miniflare
      nodejs
      openssh
      openssl
      postgresql
      python3
      workerd-source
    ];

    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin" "$out/libexec"
          cp ${driver} "$out/libexec/aos-hub-hybrid-e2e.py"
          cp ${workerRunner} "$out/libexec/aos-hub-hybrid-e2e-worker.cjs"

          cat > "$out/bin/aos-hub-hybrid-e2e" <<EOF
          #!${bash}/bin/bash
          set -euo pipefail
          exec ${python3}/bin/python3 "$out/libexec/aos-hub-hybrid-e2e.py" \\
            --aos "${aos}/bin/aos" \\
            --apr "${aos.apr}/bin/apr" \\
            --git "${git}/bin/git" \\
            --aos-hub "${aos-hub}/bin/aos-hub" \\
            --worker-dist "${aos-hub-worker-dist}" \\
            --miniflare "${miniflare}" \\
            --nodejs "${nodejs}/bin/node" \\
            --openssh "${openssh}/bin/ssh-keygen" \\
            --openssl "${openssl}/bin/openssl" \\
            --postgresql "${postgresql}" \\
            --workerd "${workerd-source}/bin/workerd" \\
            --worker-runner "$out/libexec/aos-hub-hybrid-e2e-worker.cjs" \\
            "\$@"
          EOF
          chmod +x "$out/bin/aos-hub-hybrid-e2e"
        '';
      }
    ];

    meta = {
      description = "Hermetic end-to-end suite running the production hybrid Worker against Native aos-hub and PostgreSQL";
      homepage = "https://github.com/andyl/andyl-os";
      license = "MIT";
    };

    checks = {
      pkgs,
      self,
      ...
    }: {
      live-hybrid-topology = pkgs.runCommand "aos-hub-hybrid-e2e-check" {} ''
        ${self}/bin/aos-hub-hybrid-e2e
        touch "$out/passed"
      '';
    };
  }
