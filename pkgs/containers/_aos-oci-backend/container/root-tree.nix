##! Plain merged-usr rootfs directory builder sharing the OCI container pipeline.
##!
##! Emits an unpacked read-only rootfs directly at `$out` (satisfying
##! `Spec.validStorePath`) with full `runtimeDeps` retention (never discarding
##! references). Uses the shared `eval-deployment.nix`, `init-script.nix`, and
##! `facade-common.nix` builders so OCI containers and local sandboxes share one
##! evaluation, facade, and initialization pipeline.
{
  lib,
  mkDerivation,
  coreutils,
  findutils,
  jq,
}: let
  facadeCommon = import ./facade-common.nix {inherit lib;};
in
  {
    pkgs,
    pname,
    version ? "0.1.0",
    packageRoots,
    packageModules,
    configuration ? [],
    evaluatedConfiguration ? configuration,
    operatorModules ? [],
    osRelease ? {
      name = "aos";
      version = "0.1.0";
    },
    prettyName ? "${osRelease.name} ${osRelease.version} (AOS Sandbox)",
    loadNixDb ? false,
    setupOnly ? true,
    explicitFacade ? [],
    extraDirectories ? [],
    extraSymlinks ? [],
    extraRoots ? [],
    extraInstallScript ? "",
    evidenceSources ? [],
    description ? "Plain merged-usr AOS container rootfs directory",
  }: let
    buildPackages = pkgs.buildPackages;
    uniqueByPath = lib.uniqueBy (value: builtins.unsafeDiscardStringContext (builtins.toString value));

    packageArtifacts = lib.packageModules.payloads packageRoots;
    scope = ["profile" "/var/lib/profiles/per-user/root"];

    deploymentEval = import ../eval-deployment.nix {
      inherit
        lib
        pkgs
        packageArtifacts
        configuration
        evaluatedConfiguration
        operatorModules
        osRelease
        scope
        ;
      packages = packageModules;
      system = pkgs.stdenv.hostPlatform.system;
      withProfileRecords = true;
      buildBundle = true;
    };
    deploymentBundle = deploymentEval.deploymentBundle;

    initScript = import ./init-script.nix {
      inherit lib pkgs loadNixDb setupOnly;
      deploymentPath = "/usr/lib/aos-container/native-deployment";
    };
    initSource = buildPackages.writeTextFile {
      name = "${pname}-container-setup";
      text = initScript;
      destination = "/setup";
      executable = true;
    };

    isPackageDerivation = value:
      builtins.isAttrs value && (value ? catalogName || value ? pname || value ? name);

    runtimePackages = uniqueByPath (
      packageRoots
      ++ packageModules
      ++ builtins.filter isPackageDerivation extraRoots
      ++ [
        pkgs.ca-certificates
        pkgs.bash
        pkgs.coreutils
        pkgs.findutils
        pkgs.grep
        pkgs.util-linux
        pkgs.nix
        pkgs.aos-package-runtime
      ]
    );

    baseRoots = uniqueByPath (
      runtimePackages
      ++ deploymentBundle.nativeDeploymentParts
      ++ deploymentBundle.nativeEvaluationInputs
      ++ extraRoots
      ++ [
        deploymentBundle
        lib.packageModuleLibrary
      ]
    );

    bakedRootList = lib.concatStringsSep "\n" (map builtins.toString (packageRoots ++ [deploymentBundle]));
    sandboxRootsList = lib.concatStringsSep "\n" (map builtins.toString baseRoots);
    rootArguments = lib.concatMapStringsSep " " lib.escapeShellArg (map builtins.toString packageRoots);

    explicitScripts = facadeCommon.explicitFacadeScripts {
      binDir = "facade-bin";
      entriesFile = "entries.jsonl";
      collisionsFile = "collisions.jsonl";
      explicitEntries = explicitFacade;
    };

    extraDirScript =
      lib.concatMapStringsSep "\n" (dir: ''
        mkdir -p "$root${dir.path}"
        ${lib.optionalString (dir ? mode) ''chmod ${lib.escapeShellArg dir.mode} "$root${dir.path}"''}
      '')
      extraDirectories;

    extraSymlinkScript =
      lib.concatMapStringsSep "\n" (link: ''
        mkdir -p "$(dirname "$root${link.path}")"
        ln -sfn ${lib.escapeShellArg link.target} "$root${link.path}"
      '')
      extraSymlinks;
  in
    mkDerivation {
      inherit pname version;
      src = null;
      dontPatchELF = true;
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
        ];
        target = [];
        role = "public-package";
      };
      buildDeps = [
        buildPackages.bash
        coreutils
        findutils
        jq
      ];
      # Declare package derivations in `runtimeDeps` so native deployment
      # envelopes stay well-typed, while retaining every non-package replay
      # root via `nukeRefsKeep` and `/etc/aos-sandbox-roots` so host GC and
      # `aos-sbx-store` always see the complete closure rooted at `$out`.
      runtimeDeps = runtimePackages;
      nukeRefsKeep = map builtins.toString baseRoots;
      phases = [
        {
          name = "install";
          script = ''
            set -eu
            rm -rf "$out"
            root="$out"

            mkdir -p \
              "$root/usr/bin" \
              "$root/usr/local/bin" \
              "$root/usr/lib/systemd" \
              "$root/usr/lib/aos-container" \
              "$root/etc/nix" \
              "$root/etc/dbus-1/system.d" \
              "$root/etc/profile.d" \
              "$root/etc/ssl/certs" \
              "$root/etc/pki/tls/certs" \
              "$root/etc/systemd/system" \
              "$root/etc/systemd/system-generators" \
              "$root/dev" \
              "$root/proc" \
              "$root/sys" \
              "$root/run" \
              "$root/tmp" \
              "$root/var/tmp" \
              "$root/var/empty" \
              "$root/var/cache/apm" \
              "$root/var/lib/apm" \
              "$root/var/lib/aos/config/modules.d" \
              "$root/var/lib/aos/evaluation" \
              "$root/var/lib/dbus" \
              "$root/var/roothome" \
              "$root/var/home" \
              "$root/work" \
              "$root/nix/store" \
              "$root/nix/var/nix/daemon-socket" \
              "$root/nix/var/nix/builds" \
              "$root/nix/var/nix/gcroots/aos-profiles/per-user/root" \
              "$root/root"
            chmod 1777 "$root/tmp" "$root/var/tmp"
            chmod 0555 "$root/var/empty"

            ${extraDirScript}

            # Merged-usr layout matching systemd's default service PATH and zero taint.
            ln -s usr/bin "$root/bin"
            ln -s usr/bin "$root/sbin"
            ln -s bin "$root/usr/sbin"
            ln -s usr/lib "$root/lib"
            ln -s ../run "$root/var/run"
            ln -s /nix/var/nix/gcroots/aos-profiles "$root/var/lib/profiles"

            # Authenticated native container deployment bundle and CA certificates.
            ln -s "${deploymentBundle}" "$root/usr/lib/aos-container/native-deployment"
            cp "${pkgs.ca-certificates}/etc/ssl/certs/ca-bundle.crt" "$root/etc/ssl/certs/aos-ca-certificates.crt"
            ln -s /etc/ssl/certs/aos-ca-certificates.crt "$root/etc/ssl/certs/ca-certificates.crt"
            ln -s /etc/ssl/certs/aos-ca-certificates.crt "$root/etc/ssl/certs/ca-bundle.crt"
            ln -s /etc/ssl/certs/aos-ca-certificates.crt "$root/etc/pki/tls/certs/ca-bundle.crt"

            cat > "$root/etc/aos-sandbox-roots" << 'EOF'
            ${sandboxRootsList}
            EOF

            cat > "$root/usr/lib/aos-container/baked-roots" << 'EOF'
            ${bakedRootList}
            EOF

            cp "${initSource}/setup" "$root/usr/lib/aos-container/setup"
            chmod 0755 "$root/usr/lib/aos-container/setup"

            # Ordered `/usr/bin` executable facade shared with OCI container layers.
            : > entries.jsonl
            : > collisions.jsonl
            ${facadeCommon.facadeHelperScript}
            ln -s "$root/usr/bin" facade-bin
            ${explicitScripts}
            rm -f facade-bin
            populate_facade_tree "$root/usr/bin" entries.jsonl collisions.jsonl "" ${rootArguments}
            rm -f entries.jsonl collisions.jsonl

            # Minimal bootstrap identity files containing ONLY `root`. All other
            # guest accounts (`sandbox`, `nobody`, `nixbld1..32`, `messagebus`)
            # are reconciled natively by AOS identity abilities during startup.
            cat > "$root/etc/passwd" << 'EOF'
            root:x:0:0:root:/root:/bin/bash
            EOF

            cat > "$root/etc/group" << 'EOF'
            root:x:0:
            EOF

            cat > "$root/etc/shadow" << 'EOF'
            root:!:19000:0:99999:7:::
            EOF
            chmod 0600 "$root/etc/shadow"

            cat > "$root/etc/os-release" << 'EOF'
            NAME="${osRelease.name}"
            ID=aos
            VERSION="${osRelease.version}"
            VERSION_ID="${osRelease.version}"
            PRETTY_NAME="${prettyName}"
            AOS_CONTAINER=1
            AOS_SYSTEM=${pkgs.stdenv.hostPlatform.system}
            AOS_STATE_VERSION=1
            AOS_PACKAGE_MODULE_LIBRARY=${lib.packageModuleLibrary}
            EOF

            # Empty machine-id mountpoint so guest systemd initializes a fresh ephemeral ID.
            : > "$root/etc/machine-id"

            ${extraSymlinkScript}
            ${extraInstallScript}
          '';
        }
      ];

      passthru = {
        inherit deploymentBundle;
        evaluatedDeployment = deploymentEval.evaluatedDeployment;
        inherit baseRoots;
        evidenceSources =
          [
            ./root-tree.nix
            ./facade-common.nix
            ./init-script.nix
            ../eval-deployment.nix
          ]
          ++ evidenceSources;
      };

      meta = {
        inherit description;
        homepage = "https://github.com/andyl/andyl-os";
        license = "Apache-2.0";
      };
    }
