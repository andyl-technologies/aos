##! Renders an offline Bazel external crate repository directly from Cargo.lock and fetchCargoVendor.
{
  pkgs,
  lib,
  defaultCargoVendor,
}: let
  cargoBazel = pkgs.buildPackages.cargo-bazel;
  sourceOnlyCargoVendor = pkgs.buildPackages.callPackage ../_cargo-source-vendor.nix {};
in
  {
    name ? "aos-bazel-crates",
    repositoryName ? "aos_crates",
    workspaceRoot ? ../../../crates,
    cargoVendor ? defaultCargoVendor,
    excludeDirs ? ["accache"],
    workspaceMembers ? null,
    stripDevDependencies ? false,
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
    workspaceFilter = builtins.toFile "${name}-workspace-filter.json" (builtins.toJSON {
      members = workspaceMembers;
      strip_dev_dependencies = stripDevDependencies;
    });

    dummyWorkspace =
      pkgs.buildPackages.runCommand "${name}-dummy-workspace" {
        buildDeps = [pkgs.buildPackages.python3];
      } ''
        mkdir -p "$out"
        cp -a ${manifestOnly}/. "$out/"
        chmod -R u+w "$out"
        ${pkgs.buildPackages.python3}/bin/python3 - ${rustLayout} ${workspaceFilter} "$out" <<'PY'
        import json
        import re
        import sys
        from pathlib import Path

        layout = json.loads(Path(sys.argv[1]).read_text())
        ws_filter = json.loads(Path(sys.argv[2]).read_text())
        dst = Path(sys.argv[3])
        for rel in layout:
            target = dst / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("fn main() {}\n" if target.name == "main.rs" else "")

        members = ws_filter.get("members")
        if members is not None:
            root_manifest = dst / "Cargo.toml"
            text = root_manifest.read_text()
            rendered = "members = [\n" + "".join(f'    "{m}",\n' for m in members) + "]"
            updated, count = re.subn(r"members\s*=\s*\[[^\]]*\]", rendered, text, count=1, flags=re.S)
            if count != 1:
                raise RuntimeError("expected a single workspace members list in root Cargo.toml")
            root_manifest.write_text(updated)

        if ws_filter.get("strip_dev_dependencies"):
            member_roots = [dst / m for m in members] if members is not None else [p.parent for p in dst.rglob("Cargo.toml") if p != dst / "Cargo.toml"]
            for member_root in member_roots:
                manifest = member_root / "Cargo.toml"
                if not manifest.is_file():
                    continue
                out_lines = []
                skipping = False
                for line in manifest.read_text().splitlines(keepends=True):
                    stripped = line.strip()
                    if stripped.startswith("[") and not stripped.startswith("[["):
                        skipping = (
                            stripped == "[dev-dependencies]"
                            or stripped.startswith("[dev-dependencies.")
                            or stripped.endswith(".dev-dependencies]")
                            or ".dev-dependencies." in stripped
                        )
                    elif stripped.startswith("[["):
                        skipping = False
                    if not skipping:
                        out_lines.append(line)
                manifest.write_text("".join(out_lines))
        PY
      '';

    # Strip any compiled binaries bundled in upstream crate tarballs.
    cleanVendor = sourceOnlyCargoVendor {
      name = "${name}-source-only-vendor";
      vendor = cargoVendor;
    };
  in
    assert builtins.elem licenseDomain ["apache-host" "permissive-protocol" "gpl-qemu" "spdx"];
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
        passthru.evidenceSources = [cargoVendor];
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
