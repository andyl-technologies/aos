##! Renders an offline Bazel external crate repository directly from Cargo.lock and fetchCargoVendor.
{
  pkgs,
  lib,
  defaultCargoVendor,
}: let
  cargoBazel = pkgs.buildPackages.callPackage ../../tools/workerd/_cargo-bazel.nix {};
  sourceOnlyCargoVendor = pkgs.buildPackages.callPackage ../_cargo-source-vendor.nix {};
in
  {
    name ? "aos-bazel-crates",
    repositoryName ? "aos_crates",
    workspaceRoot ? ../../../crates,
    cargoVendor ? defaultCargoVendor,
    excludeDirs ? ["accache"],
    licenseDomain ? "apache-host",
    platforms ? [
      "x86_64-unknown-linux-gnu"
      "aarch64-unknown-linux-gnu"
      "wasm32-unknown-unknown"
    ],
    annotations ? {},
  }: let
    rootString = toString workspaceRoot;
    excludedDir = base:
      builtins.elem base (["target" ".git" ".worktrees" "node_modules"] ++ excludeDirs)
      || lib.hasPrefix "bazel-" base;

    # Include only Cargo.toml and Cargo.lock bytes so implementation edits in
    # .rs files never invalidate the external crate repository derivation.
    manifestOnly = builtins.path {
      path = workspaceRoot;
      name = "${name}-manifests";
      filter = path: type: let
        absolute = toString path;
        base = baseNameOf path;
      in
        absolute
        == rootString
        || (
          !excludedDir base
          && (type == "directory" || base == "Cargo.toml" || base == "Cargo.lock")
        );
    };

    # Record only .rs file paths (never their contents) so Cargo target
    # autodiscovery sees the exact target layout without hashing source bytes.
    walkRustFiles = relative: let
      directory =
        if relative == ""
        then workspaceRoot
        else workspaceRoot + "/${relative}";
      entries = builtins.readDir directory;
    in
      lib.concatMap (
        entryName: let
          child =
            if relative == ""
            then entryName
            else "${relative}/${entryName}";
          type = entries.${entryName};
        in
          if excludedDir entryName
          then []
          else if type == "directory"
          then walkRustFiles child
          else if lib.hasSuffix ".rs" entryName
          then [child]
          else []
      )
      (builtins.attrNames entries);

    rustLayout = builtins.toFile "${name}-rust-layout.json" (builtins.toJSON (walkRustFiles ""));

    dummyWorkspace =
      pkgs.buildPackages.runCommand "${name}-dummy-workspace" {
        buildDeps = [pkgs.buildPackages.python3];
      } ''
        mkdir -p "$out"
        cp -a ${manifestOnly}/. "$out/"
        chmod -R u+w "$out"
        ${pkgs.buildPackages.python3}/bin/python3 - ${rustLayout} "$out" <<'PY'
        import json
        import sys
        from pathlib import Path

        layout = json.loads(Path(sys.argv[1]).read_text())
        dst = Path(sys.argv[2])
        for rel in layout:
            target = dst / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("fn main() {}\n" if target.name == "main.rs" else "")
        PY
      '';

    # Strip any compiled binaries bundled in upstream crate tarballs.
    cleanVendor = sourceOnlyCargoVendor {
      name = "${name}-source-only-vendor";
      vendor = cargoVendor;
    };
  in
    assert builtins.elem licenseDomain ["apache-host" "permissive-protocol" "gpl-qemu"];
      pkgs.buildPackages.mkDerivation {
        pname = name;
        version = "1";
        src = null;
        sharedBuildCache = false;
        buildDeps = [
          pkgs.buildPackages.python3
          pkgs.buildPackages.rust
          cargoBazel
        ];
        dontStrip = true;
        dontPatchELF = true;
        dontNukeRefs = true;
        phases = [
          {
            name = "install";
            script = ''
              ${pkgs.buildPackages.python3}/bin/python3 ${../../../tools/bazel/metadata/render_cargo_deps.py} \
                --workspace ${dummyWorkspace} \
                --vendor ${cleanVendor} \
                --cargo-bazel ${cargoBazel}/bin/cargo-bazel \
                --cargo ${pkgs.buildPackages.rust}/bin/cargo \
                --rustc ${pkgs.buildPackages.rust}/bin/rustc \
                --repository-name ${lib.escapeShellArg repositoryName} \
                --license-domain ${lib.escapeShellArg licenseDomain} \
                --platforms ${lib.escapeShellArg (builtins.toJSON platforms)} \
                --annotations ${lib.escapeShellArg (builtins.toJSON annotations)} \
                --output "$out"
            '';
          }
        ];
      }
