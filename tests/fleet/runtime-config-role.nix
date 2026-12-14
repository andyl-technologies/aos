# Host-selected role closure activation.
#
# The production server image carries boot/storage capability only. This gate
# enables the edge runtime role exclusively through authenticated host.nix and
# proves that the role's absolute unit references are pinned, realized, and
# usable even though chrony and OpenSSH are intentionally absent from the
# interactive system package set.
{
  pkgs,
  systems,
  ...
}: let
  roleImage = systems.server.extendModules {
    modules = [
      {
        # Image-boot fleet machines need the transport agent as a bundled
        # package. This is a test-harness capability, not runtime role policy.
        aos.packages.aos-test-agent = {
          package = pkgs.aos-test-agent;
          bundle = true;
        };
        # This production-profile image deliberately carries the fleet control
        # agent as test infrastructure. Keep the runtime-closure audit strict
        # for every other artifact while admitting that explicit fixture.
        aos.image.allowTestArtifacts = true;
        # Admit role modules without enabling their services in the golden image.
        aos.packages.chrony = {
          package = pkgs.chrony;
          enable = true;
        };
        aos.packages.openssh = {
          package = pkgs.openssh;
          enable = true;
        };
        aos.packages.audit = {
          package = pkgs.audit;
          enable = true;
        };
        aos.packages.aos-network-ruleset-provider = {
          package = pkgs.aos-network-ruleset-provider;
          enable = true;
        };
        aos.packages.nftables = {
          package = pkgs.nftables;
          enable = true;
        };
        aos.image.hostConfigClosures = [pkgs.chrony pkgs.openssh pkgs.audit pkgs.nftables pkgs.aos-network-ruleset-provider];
        # Host-selectable OpenSSH/chrony closures plus the control agent make
        # this acceptance image larger than the production golden-image gate.
        # The measured fixture root occupies 666 MiB; retain the separate
        # production publication contract.
        aos.image.budgets = {
          maxRootMiB = 704;
          maxRuntimeClosureMiB = 3072;
          maxDevelopmentPayloadMiB = 80;
        };
        aos.image.erofsCompressionLevel = 1;
      }
    ];
  };
in
  assert !roleImage.config.aos.roles.server.enable;
  assert !roleImage.config.aos.roles.edge.enable;
  assert !roleImage.config.aos.services.ssh.enable;
  assert !roleImage.config.aos.services.chrony.enable;
  assert builtins.elem pkgs.openssh roleImage.config.aos.image.hostConfigClosures;
  assert builtins.elem pkgs.chrony roleImage.config.aos.image.hostConfigClosures; {
    name = "runtime-config-role";
    timeout = 1200;

    machines.runtime = {
      system = roleImage;
      bootMode = "image";
      imageDiskMiB = 16384;
      memoryMiB = 4096;
      packages = ["aos-test-agent"];
      metadata."host.nix" = ''
        {
          aos.provisioning.storage.partitions.var.sizeMin = "2G";
          aos.roles.edge.enable = true;
        }
      '';
    };

    testScript =
      # python
      ''
        APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
        CHRONY = ${builtins.toJSON "${pkgs.chrony}"}
        COREUTILS = ${builtins.toJSON "${pkgs.coreutils}"}
        OPENSSH = ${builtins.toJSON "${pkgs.openssh}"}
        RUNTIME = ${builtins.toJSON "${pkgs.aos.packageRuntime}/bin/aos-package-runtime"}
        SYSTEMD = ${builtins.toJSON "${pkgs.systemd}"}
      ''
      + builtins.readFile ./_runtime-config-role.py;
  }
