# Production-image sysroot-lock acceptance.
#
# A real image-backed AOS machine publishes its authenticated running
# toplevel and two ordinary package graphs from host-built store paths mounted
# read-only through 9p. The consumer then exercises blocking, selective and
# complete overrides, a compatible graph, and installed-package reporting.
{
  lib,
  mkSystem,
  pkgs,
  ...
}: let
  mkFixturePackage = import ./_fixture-package.nix {inherit lib pkgs;};
  mkFixture = {
    pname,
    version,
    message,
    description,
    maintainer,
    runtimeDeps ? [],
  }:
    mkFixturePackage {
      inherit pname version description maintainer runtimeDeps;
      script = ''
        mkdir -p "$out/bin"
        cat > "$out/bin/${pname}" <<'EOF'
        #!${pkgs.bash}/bin/bash
        ${lib.concatMapStringsSep "\n" (dependency: "test -e ${dependency}") runtimeDeps}
        printf '%s\n' '${message}'
        EOF
        chmod +x "$out/bin/${pname}"
      '';
    };

  sslV1 = mkFixture {
    pname = "lock-ssl";
    version = "1.0.0";
    message = "lock ssl 1";
    description = "System SSL fixture";
    maintainer = "platform@example.test";
  };
  compressionV1 = mkFixture {
    pname = "lock-compression";
    version = "1.0.0";
    message = "lock compression 1";
    description = "System compression fixture";
    maintainer = "platform@example.test";
  };
  sslV2 = mkFixture {
    pname = "lock-ssl";
    version = "2.0.0";
    message = "lock ssl 2";
    description = "Application SSL fixture";
    maintainer = "applications@example.test";
  };
  compressionV2 = mkFixture {
    pname = "lock-compression";
    version = "2.0.0";
    message = "lock compression 2";
    description = "Application compression fixture";
    maintainer = "applications@example.test";
  };
  divergentApp = mkFixture {
    pname = "lock-app";
    version = "2.0.0";
    message = "divergent lock app";
    description = "Divergent application";
    maintainer = "applications@example.test";
    runtimeDeps = [sslV2 compressionV2];
  };
  compatibleApp = mkFixture {
    pname = "lock-compatible";
    version = "1.0.0";
    message = "compatible lock app";
    description = "Compatible application";
    maintainer = "applications@example.test";
    runtimeDeps = [sslV1 compressionV1];
  };
  systemPublication = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages = {
      lock-ssl = sslV1;
      lock-compression = compressionV1;
    };
  };
  appsPublication = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages = {
      lock-ssl = sslV2;
      lock-compression = compressionV2;
      lock-app = divergentApp;
      lock-compatible = compatibleApp;
    };
  };

  targetSystem = mkSystem [
    ../../systems/server-verity.nix
    ../../systems/_server-test-packages.nix
    {
      aos.kernel.modules = ["9pnet_virtio" "9p"];
      environment.systemPackages = [
        sslV1
        compressionV1
      ];
    }
  ];
  fixtureClosureInfo = lib.build.closureInfo {inherit pkgs;} {
    rootPaths = [
      pkgs.aos.apm
      pkgs.aos.apr
      pkgs.gawk
      pkgs.git
      pkgs.jq
      pkgs.nix
      pkgs.sqlite
      sslV1
      compressionV1
      sslV2
      compressionV2
      divergentApp
      compatibleApp
      systemPublication.project
      appsPublication.project
    ];
    pname = "apm-sysroot-lock-fixture-closure-info";
  };
in {
  name = "apm-sysroot-lock";
  timeout = 1800;

  machines.target = {
    system = targetSystem;
    bootMode = "image";
    hostStoreMount = true;
    imageDiskMiB = 12288;
    varProvisioning = "repart";
    tpm = true;
  };

  testScript =
    # python
    ''
      import shlex
      import textwrap

      APM = "${pkgs.aos.apm}/bin/apm"
      APR = "${pkgs.aos.apr}/bin/apr"
      AWK = "${pkgs.gawk}/bin/awk"
      GIT = "${pkgs.git}/bin/git"
      JQ = "${pkgs.jq}/bin/jq"
      MOUNT = "${pkgs.util-linux}/bin/mount"
      NIX_STORE = "${pkgs.nix}/bin/nix-store"
      CLOSURE_INFO = "${fixtureClosureInfo}"
      SSL_V1 = "${sslV1}"
      COMPRESSION_V1 = "${compressionV1}"
      SSL_V2 = "${sslV2}"
      COMPRESSION_V2 = "${compressionV2}"
      DIVERGENT_APP = "${divergentApp}"
      COMPATIBLE_APP = "${compatibleApp}"
      SYSTEM_PUBLICATION = "${systemPublication.project}"
      APPS_PUBLICATION = "${appsPublication.project}"


      target.wait_for_unit("multi-user.target", timeout=300)
      target.wait_until_succeeds(
          "systemctl is-active --quiet aos-image-boot-commit.service",
          timeout=420,
      )

      # Expose only this host-built fixture closure at canonical store paths.
      # The image itself stays immutable and no package is rebuilt in-guest.
      target.succeed(textwrap.dedent(f"""
          set -eu
          mkdir -p /run/aos-host-store
          {MOUNT} -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,ro \
            aos-host-store /run/aos-host-store
          closure=/run/aos-host-store/$(basename {CLOSURE_INFO})
          test -r "$closure/registration"
          while IFS= read -r store_path; do
            if test ! -e "$store_path"; then
              source_path="/run/aos-host-store/$(basename "$store_path")"
              if test -L "$source_path"; then
                ln -s "$(readlink "$source_path")" "$store_path"
              elif test -d "$source_path"; then
                mkdir "$store_path"
                {MOUNT} --bind "$source_path" "$store_path"
              elif test -f "$source_path"; then
                touch "$store_path"
                {MOUNT} --bind "$source_path" "$store_path"
              else
                echo "unsupported fixture store object: $source_path" >&2
                exit 1
              fi
            fi
          done < "$closure/store-paths"
          {NIX_STORE} --load-db < "$closure/registration"
          # Prune transitive `.drv` input refs so static cache generation
          # exports the published fixtures and their direct derivations without
          # compressing compiler-bootstrap source trees inside the VM.
          ${pkgs.sqlite}/bin/sqlite3 /nix/var/nix/db/db.sqlite \\
            "DELETE FROM Refs WHERE referrer IN (SELECT id FROM ValidPaths WHERE path LIKE '%.drv');"
          {NIX_STORE} --check-validity {DIVERGENT_APP}
          {NIX_STORE} --check-validity {COMPATIBLE_APP}
      """), timeout=180)

      # An organization publishes the running sysroot graph separately from
      # the application graph, preserving both versions of shared packages.
      target.succeed(textwrap.dedent(f"""
          set -eu
          export HOME=/var/lib/apm-lock-author USER=publisher
          export PATH=${pkgs.git}/bin:${pkgs.nix}/bin:$PATH
          export NIX_REMOTE=""
          export NIX_CONFIG='experimental-features = nix-command'
          mkdir -p "$HOME"
          {GIT} config --global user.name 'Platform Publisher'
          {GIT} config --global user.email platform@example.test
          image_state=/var/lib/profiles/image/state.json
          running_top=$(readlink -f /usr/lib/aos/toplevel)
          package=$({JQ} -er \
            '. as $state | .generations[] | select(.number == $state.running) | .package_name' \
            "$image_state")
          version=$({JQ} -er '. as $state | .generations[] | select(.number == $state.running) | .version' "$image_state")

          # Every published graph carries provenance tied to its registry signer.
          mkdir -p "$HOME/.config/apm/registries.d"
          for registry in lock-system lock-apps; do
            {APR} keys generate release --registry "$registry" > "$HOME/keygen.out" 2>&1
            public_key=$({AWK} '/Public key:/ {{print $NF; exit}}' "$HOME/keygen.out")
            printf '%s\\n' "$public_key" > "$HOME/$registry.pub"
            key="$HOME/.config/apm/keys/$registry-release.key"
            {APR} create "$registry" --trust-key "$public_key" \\
              --trust-key-id release --key "$key"
            printf '[registry]\\nname = "%s"\\nurl = "file://%s/.local/share/apm/registries/%s"\\n\\n[registry.signing_keys]\\nrelease = "%s"\\n' \\
              "$registry" "$HOME" "$registry" "$key" \\
              > "$HOME/.config/apm/registries.d/$registry.toml"
          done

          {APR} publish "$running_top" --registry lock-system --key-id release \\
            --name "$package" --version "$version" --sysroot \\
            --description 'Authenticated running AOS image' --license MIT \\
            --maintainer platform@example.test
          (cd {SYSTEM_PUBLICATION} && {APR} publish {SSL_V1} --registry lock-system --key-id release)
          (cd {SYSTEM_PUBLICATION} && {APR} publish {COMPRESSION_V1} --registry lock-system --key-id release)
          mkdir -p "$HOME/lock-apps-cache"
          {APR} release 1.0.0 --registry lock-system --key-id release \\
            --channel stable --init-channel

          (cd {APPS_PUBLICATION} && {APR} publish {SSL_V2} --registry lock-apps --key-id release)
          (cd {APPS_PUBLICATION} && {APR} publish {COMPRESSION_V2} --registry lock-apps --key-id release)
          (cd {APPS_PUBLICATION} && {APR} publish {DIVERGENT_APP} --registry lock-apps --key-id release)
          (cd {APPS_PUBLICATION} && {APR} publish {COMPATIBLE_APP} --registry lock-apps --key-id release)
          {APR} release 1.0.0 --registry lock-apps --key-id release \\
            --channel stable --init-channel \\
            --cache-url "file://$HOME/lock-apps-cache" \\
            --upload-url "file://$HOME/lock-apps-cache"
      """), timeout=300)

      target.succeed(textwrap.dedent(f"""
          set -eu
          export HOME=/var/lib/apm-lock-consumer USER=operator
          mkdir -p "$HOME"
          {APM} registry add \\
            file:///var/lib/apm-lock-author/.local/share/apm/registries/lock-system \\
            --name lock-system \\
            --trust-key "$(cat /var/lib/apm-lock-author/lock-system.pub)"
          {APM} registry add \\
            file:///var/lib/apm-lock-author/.local/share/apm/registries/lock-apps \\
            --name lock-apps \\
            --trust-key "$(cat /var/lib/apm-lock-author/lock-apps.pub)"
      """), timeout=120)

      def apm(command):
          return (
              "HOME=/var/lib/apm-lock-consumer USER=operator "
              + APM
              + " "
              + command
          )

      blocked = target.fail(apm("install lock-app --dry-run --yes 2>&1"))
      assert "sysroot-lock violation" in blocked, blocked
      assert "lock-ssl" in blocked and "lock-compression" in blocked, blocked

      partial = target.fail(
          apm(
              "install lock-app --dry-run --yes "
              "--ignore-sysroot-lock=lock-ssl 2>&1"
          )
      )
      assert "lock-compression" in partial, partial

      target.succeed(
          apm(
              "install lock-app --dry-run --yes "
              "--ignore-sysroot-lock=lock-ssl,lock-compression"
          )
      )
      target.succeed(
          apm("install lock-app --dry-run --yes --ignore-sysroot-lock")
      )
      target.succeed(apm("install lock-compatible --dry-run --yes"))

      # Install through the explicit exception and prove query porcelain still
      # reports the divergence from the authenticated running image.
      target.succeed(
          apm(
              "install lock-app --yes "
              "--ignore-sysroot-lock=lock-ssl,lock-compression"
          ),
          timeout=180,
      )
      shown = target.succeed(apm("show lock-app 2>&1"))
      assert "Sysroot-lock violations" in shown, shown
      assert "lock-ssl" in shown and "lock-compression" in shown, shown
      listed = target.succeed(apm("list 2>&1"))
      assert "lock-app/lock-apps 2.0.0" in listed, listed
      assert "sysroot-locked" in listed, listed
      target.succeed(apm("remove lock-app --yes"))

      target.succeed("test -L /usr/lib/aos/toplevel")
      target.succeed("test -s /var/lib/profiles/image/state.json")
    '';
}
