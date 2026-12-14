##! modules/base/_etc.nix — `/etc` option schema and composefs lower derivations
##!
##! Private helper imported by `modules/base/build.nix`. Declares:
##!   - `environment.etc`                  — typed `/etc` entry submodule map
##!   - `system.build.etcBasedir`          — octal-mode content basedir
##!   - `system.build.etcDump`             — composefs-dump(5) text description
##!   - `system.build.etcMetadataImage`    — EROFS metadata image for `/etc`
{
  config,
  pkgs,
  lib,
  ...
}: let
  # --- composefs / EROFS inputs (spec v12 §5.3) ---
  #
  # Mirror the upstream nixpkgs etc.nix derivation set:
  #   etc'         = every enabled environment.etc entry.
  #   etcHardlinks = the subset with an octal mode — those need their
  #                  content materialised in the basedir (the rest
  #                  ship as composefs symlinks pointing directly into
  #                  /nix/store from the metadata image).
  etc' = lib.filter (e: e.enable) (lib.attrValues config.environment.etc);
  etcHardlinks =
    lib.filter (e: e.mode != "symlink" && e.mode != "direct-symlink") etc';
in {
  options = {
    ## Files to install in /etc.
    #
    # SPDX-License-Identifier: MIT
    # Ported from nixpkgs:
    #   nixos/modules/system/etc/etc.nix:120-235.
    # Copyright (c) 2003-2026 Eelco Dolstra and the Nixpkgs/NixOS contributors.
    #
    # AOS port differs from upstream: the user/group string fields are
    # omitted (the composefs dump consumes numeric uid/gid only); the
    # mode type catches typos (`"sym-link"`, `"0o644"`) at eval time.
    environment.etc = lib.mkOption {
      default = {};
      extensible = true;
      type = lib.types.attrsOf (lib.types.submodule ({
        name,
        config,
        ...
      }: {
        options = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = ''
              Whether this `/etc` entry is generated. Allows a
              downstream module to suppress an upstream-declared entry.
            '';
          };
          target = lib.mkOption {
            type = lib.types.str;
            default = name;
            description = ''
              Path under `/etc` at which the entry appears. Defaults
              to the attribute name; the explicit form is useful when
              the attribute name can't be a valid path (e.g. when
              keying by a sanitised identifier).
            '';
          };
          text = lib.mkOption {
            type = lib.types.nullOr lib.types.lines;
            default = null;
            description = ''
              Inline file content. When `text` is set, `source` is
              derived from it via `pkgs.writeTextFile`. If neither
              `text` nor `source` is set, evaluation fails with the
              standard module-system error "option `source' is not
              defined". Setting both is unsupported (the derived
              `source` and the user-provided `source` would merge via
              `lib.types.path`'s `lastValue` semantics; the result is
              well-defined but rarely what you want).
            '';
          };
          source = lib.mkOption {
            type = lib.types.either lib.types.path (lib.types.addCheck lib.types.str (_: config.mode == "direct-symlink"));
            description = ''
              On-disk path that the entry materialises. Typically a
              `/nix/store` path produced by a derivation. Behaviour at
              build time depends on `mode` and on whether `source` is
              a regular file or a directory — see `mode` below.
              Direct symlinks may instead carry a literal relative target.
            '';
          };
          mode = lib.mkOption {
            type =
              lib.types.either
              (lib.types.enum ["symlink" "direct-symlink"])
              (lib.types.strMatching "[0-7]{3,4}");
            default = "symlink";
            description = ''
              How the entry is materialised in the system EROFS image
              that AOS uses as the bottom lower of the `/etc` overlay.

              - `"symlink"` (default): when `source` is a regular file,
                emit a single composefs symlink at `target` pointing
                at `source`. When `source` is a directory, recurse:
                `target` becomes a real directory in the EROFS image
                and every descendant becomes its own composefs entry.
                The recursion is what allows another lower (e.g.
                per-generation configuration writes) to merge files into
                the same directory at runtime — overlayfs can only
                merge two directory inodes, not a directory and a
                symlink.
              - `"direct-symlink"`: always emit a single composefs
                symlink entry, regardless of `source`'s on-disk type
                — no recursion. Use this only when you explicitly
                want `target` to be a symlink-to-directory in the
                EROFS image.
              - `"0xxx"` / `"0xxxx"` (3- or 4-digit octal): copy the
                source into the EROFS image's content basedir at
                build time, embed only the metadata (mode, uid, gid)
                in the EROFS image itself, and serve content from the
                basedir via overlayfs's metacopy machinery. Use this
                when you need a specific file mode — e.g. `"0600"`
                for a PAM secret.
            '';
          };
          uid = lib.mkOption {
            type = lib.types.int;
            default = 0;
            description = ''
              Numeric owner UID encoded in the EROFS metadata image.
              Takes effect only for octal `mode` values; symlink
              entries ignore ownership.
            '';
          };
          gid = lib.mkOption {
            type = lib.types.int;
            default = 0;
            description = ''
              Numeric owner GID encoded in the EROFS metadata image.
              Same caveats as `uid`.
            '';
          };
        };
        config = let
          safe = "etc-" + lib.replaceStrings ["/"] ["-"] name;
          basename = baseNameOf name;
        in {
          # When `text` is set, derive `source` from it via writeTextFile.
          # AOS's writeTextFile produces a directory output (stdenv/setup.sh
          # pre-creates $out as a dir, then cp puts the file inside), so use
          # destination="/<basename>" and reference the inner path.
          #
          # The mkIf condition and the `text == null` guard are deliberately
          # redundant: `collectDefsAtPath` forces every mkIf def's value to WHNF
          # during option collection — even for the FALSE branch (it can't drop
          # the dead branch without forcing the condition early, which would
          # create fixpoint cycles). So a bare `mkIf (text != null) "${textDrv}…"`
          # would build `writeTextFile` for EVERY entry, including the many
          # store-sourced ones whose `text` is null. That faults under the
          # On-host evaluation uses a `pkgs` value without builder functions. The inner
          # guard keeps the dead-branch value a plain string so WHNF never
          # constructs the derivation; the live branch is byte-identical.
          source = lib.mkIf (config.text != null) (
            if config.text == null
            then "/var/empty"
            else "${pkgs.writeTextFile {
              name = safe;
              text = config.text;
              destination = "/${basename}";
            }}/${basename}"
          );
        };
      }));
      description = ''
        Set of files to be installed in `/etc`. Each entry is keyed
        by its target path under `/etc` and carries a typed submodule
        — see `target` / `source` / `text` / `mode` / `uid` / `gid`.
      '';
    };

    system.build = {
      ## EROFS data-only content basedir for octal-mode environment.etc
      ## entries. Mounted as the `datadir+=` source under the /etc
      ## overlay (spec v12 §5.3). Symlink-mode entries are not
      ## materialised here — they ship as composefs symlinks pointing
      ## directly into /nix/store from the metadata image.
      etcBasedir = lib.mkOption {
        type = lib.types.package;
        description = ''
          The data-only lower of the `/etc` composefs overlay. Holds
          file content for every `environment.etc` entry whose `mode`
          is a 3- or 4-digit octal value (i.e. needs custom
          permissions). Mounted at `/run/etc/system-<gen>/content`
          via overlayfs `datadir+=`.
        '';
      };

      ## composefs-dump(5) text describing the EROFS metadata image's
      ## inode table. First-class output so checks can inspect it as
      ## plain text without mounting the EROFS in the Nix sandbox.
      etcDump = lib.mkOption {
        type = lib.types.package;
        description = ''
          The composefs-dump(5) text describing the EROFS metadata
          image: one line per inode (path + filetype/mode + uid + gid
          + payload). Consumed by `etcMetadataImage`. Plain text, no
          privileged mount required.
        '';
      };

      ## EROFS image that becomes the system metadata lower of /etc.
      etcMetadataImage = lib.mkOption {
        type = lib.types.package;
        description = ''
          The EROFS image carrying the metadata (modes, ownership,
          symlink targets, directory structure) of every
          `environment.etc` entry. Mounted read-only at
          `/run/etc/system-<gen>/metadata` and stacked above
          `etcBasedir` via overlayfs `metacopy=on` + `redirect_dir=on`.
        '';
      };
    };
  };

  config = {
    # --- composefs lower for /etc (spec v12 §5.3) --------------------
    #
    # `etcBasedir` materialises octal-mode entries as regular files
    # under a flat tree. Symlink-mode entries don't appear here — the
    # composefs metadata image embeds those as symlinks pointing
    # directly into /nix/store. Mirrors nixos/modules/system/etc/
    # etc.nix:367-388 (MIT, Eelco Dolstra et al.).
    system.build.etcBasedir = pkgs.runCommand "etc-basedir" {} ''
      set -euo pipefail

      makeEtcEntry() {
        src="$1"
        target="$2"

        mkdir -p "$out/$(dirname "$target")"
        cp "$src" "$out/$target"
      }

      mkdir -p "$out"
      ${lib.concatMapStringsSep "\n" (
          entry:
            lib.escapeShellArgs [
              "makeEtcEntry"
              "${entry.source}"
              entry.target
            ]
        )
        etcHardlinks}
    '';

    # `etcDump` runs build-composefs-dump.py against the JSON
    # description of every enabled entry. Plain text output so the
    # merge-safety check (§5.7) can inspect it without mounting EROFS.
    system.build.etcDump = let
      etcJson = pkgs.writeTextFile {
        name = "etc-json";
        text = builtins.toJSON etc';
        destination = "/etc.json";
      };
    in
      pkgs.runCommand "etc-dump" {} ''
        # AOS stdenv pre-creates $out as a directory (stdenv/setup.sh).
        # The dump is a single text file, so drop the dir and write
        # straight to $out.
        rmdir "$out"
        ${pkgs.python3}/bin/python3 \
          ${../../pkgs/system/build-composefs-dump.py} \
          ${etcJson}/etc.json > $out
      '';

    # `etcMetadataImage` is the EROFS image consumed by overlayfs
    # `lowerdir+=`. The `fsck.erofs` sanity check is wired in once
    # `pkgs.erofs-utils` lands (delegated to a separate task; see
    # spec v12 step 3).
    system.build.etcMetadataImage = pkgs.runCommand "etc-metadata.erofs" {} ''
      # AOS stdenv pre-creates $out as a directory; the EROFS image is
      # a single file, so drop the dir first.
      rmdir "$out"
      ${pkgs.composefs}/bin/mkcomposefs --from-file ${config.system.build.etcDump} $out
      ${pkgs.erofs-utils}/bin/fsck.erofs $out
    '';
  };
}
