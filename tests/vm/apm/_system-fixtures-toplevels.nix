# tests/vm/apm/_system-fixtures-toplevels.nix — Mock system toplevel derivations
# shared by the APM system update lifecycle VM tests.
{pkgs}: let
  # Build a real Nix derivation that simulates a system toplevel with systemd
  # unit files, /etc entries, and optional kernel or drain scripts.
  mkMockToplevel = {
    pname,
    version,
    services ? {},
    etcFiles ? {},
    kernelPath ? null,
    drainScript ? null,
  }:
    pkgs.mkDerivation {
      pname = "mock-toplevel-${pname}";
      inherit version;
      src = null;
      buildDeps = [
        pkgs.bash
        pkgs.coreutils
      ];
      phases = [
        {
          name = "build";
          script = ''
            mkdir -p $out/etc/systemd/system
            mkdir -p $out/etc/systemd/system/multi-user.target.wants

            # Write systemd unit files
            ${builtins.concatStringsSep "\n" (
              builtins.attrValues (
                builtins.mapAttrs (
                  name: content: ''
                    cp ${builtins.toFile name content} $out/etc/systemd/system/${name}
                    ln -sfn ../../../etc/systemd/system/${name} \
                      $out/etc/systemd/system/multi-user.target.wants/${name}
                  ''
                )
                services
              )
            )}

            # Write etc files
            ${builtins.concatStringsSep "\n" (
              builtins.attrValues (
                builtins.mapAttrs (
                  path: content: ''
                    mkdir -p $out/etc/$(dirname ${path})
                    cp ${builtins.toFile (builtins.replaceStrings ["/"] ["-"] path) content} $out/etc/${path}
                  ''
                )
                etcFiles
              )
            )}

            ${
              if kernelPath != null
              then ''
                # Kernel symlink
                ln -sfn ${kernelPath} $out/kernel
              ''
              else ""
            }

            ${
              if drainScript != null
              then ''
                cp ${builtins.toFile "drain" drainScript} $out/drain
                chmod +x $out/drain
              ''
              else ""
            }
          '';
        }
      ];
    };

  # V1 toplevel: services A, B, C
  toplevelV1 = mkMockToplevel {
    pname = "server";
    version = "2026.03";
    services = {
      "service-a.service" = ''
        [Unit]
        Description=Service A v1

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
      '';
      "service-b.service" = ''
        [Unit]
        Description=Service B

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
      '';
      "service-c.service" = ''
        [Unit]
        Description=Service C

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
      '';
    };
    etcFiles = {
      "test-config" = "v1";
    };
  };

  # V2 toplevel: services A (changed), B (unchanged), D (new); C removed
  toplevelV2 = mkMockToplevel {
    pname = "server";
    version = "2026.04";
    services = {
      "service-a.service" = ''
        [Unit]
        Description=Service A v2 (changed)

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
        Environment=VERSION=2
      '';
      "service-b.service" = ''
        [Unit]
        Description=Service B

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
      '';
      "service-d.service" = ''
        [Unit]
        Description=Service D (new)

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
      '';
    };
    etcFiles = {
      "test-config" = "v2";
    };
  };

  # V3 toplevel: minor update
  toplevelV3 = mkMockToplevel {
    pname = "server";
    version = "2026.05";
    services = {
      "service-a.service" = ''
        [Unit]
        Description=Service A v3

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
        Environment=VERSION=3
      '';
    };
    etcFiles = {
      "test-config" = "v3";
    };
  };
in {
  inherit
    mkMockToplevel
    toplevelV1
    toplevelV2
    toplevelV3
    ;
}
