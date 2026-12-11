##! Shared `/usr/bin` executable facade helper for OCI layers and plain root trees.
##!
##! Scans each package root's `bin` directory in package order, followed by each
##! `sbin` directory in that same order. Records every chosen executable and any
##! shadowed collisions so both OCI facade layers and sandbox rootfs directories
##! share one deterministic PATH resolution policy.
{lib}: {
  # Emits the shell functions `add_facade_candidate` and `populate_facade_tree`.
  #
  # Arguments to `populate_facade_tree`:
  #   $1 - destination bin directory (e.g. `root/usr/bin`)
  #   $2 - entries.jsonl path
  #   $3 - collisions.jsonl path
  #   $4 - optional allowed-store-paths file (empty string skips referenceGraph validation)
  #   $5.. - ordered package root store paths
  facadeHelperScript = ''
    add_facade_candidate() {
      facade_bin_dir="$1"
      entries_file="$2"
      collisions_file="$3"
      allowed_paths_file="$4"
      candidate_name="$5"
      candidate_source="$6"
      candidate_path="$7"

      [ -n "$candidate_name" ] \
        || { echo "empty executable name in baked facade" >&2; exit 1; }
      case "$candidate_name" in
        .|..|*/*)
          echo "unsafe executable name in baked facade: $candidate_name" >&2
          exit 1
          ;;
      esac
      jq -e -n --arg name "$candidate_name" \
        '$name | (contains("\\n") or contains("\\r")) | not' >/dev/null \
        || { echo "executable name contains a line separator" >&2; exit 1; }
      if [ ! -f "$candidate_path" ] || [ ! -x "$candidate_path" ]; then
        echo "baked facade candidate is not an executable file: $candidate_path" >&2
        exit 1
      fi
      candidate_target=$(readlink -f "$candidate_path")
      if [ -n "$allowed_paths_file" ]; then
        validate_store_symlink_target "$allowed_paths_file" "$candidate_target" 1
      fi

      destination="$facade_bin_dir/$candidate_name"
      if [ -e "$destination" ] || [ -L "$destination" ]; then
        winner_target=$(readlink "$destination")
        if [ "$winner_target" = "$candidate_target" ]; then
          return
        fi
        jq -cS -n \
          --arg name "$candidate_name" \
          --arg winner "$winner_target" \
          --arg shadowed "$candidate_target" \
          --arg shadowedSource "$candidate_source" \
          '{
            name: $name,
            winner: $winner,
            shadowed: $shadowed,
            shadowedSource: $shadowedSource
          }' >> "$collisions_file"
        return
      fi

      ln -s "$candidate_target" "$destination"
      jq -cS -n \
        --arg name "$candidate_name" \
        --arg source "$candidate_source" \
        --arg target "$candidate_target" \
        '{name: $name, source: $source, target: $target}' >> "$entries_file"
    }

    populate_facade_tree() {
      facade_bin_dir="$1"
      entries_file="$2"
      collisions_file="$3"
      allowed_paths_file="$4"
      shift 4

      # Keep this loop order byte-for-byte aligned with systemPath:
      # all package bin directories, then all package sbin directories.
      for directory_name in bin sbin; do
        for package_root in "$@"; do
          candidate_directory="$package_root/$directory_name"
          [ -d "$candidate_directory" ] || continue
          for candidate_path in "$candidate_directory"/*; do
            if [ ! -e "$candidate_path" ] && [ ! -L "$candidate_path" ]; then
              continue
            fi
            if [ ! -f "$candidate_path" ] || [ ! -x "$candidate_path" ]; then
              continue
            fi
            candidate_name=''${candidate_path##*/}
            add_facade_candidate \
              "$facade_bin_dir" \
              "$entries_file" \
              "$collisions_file" \
              "$allowed_paths_file" \
              "$candidate_name" \
              "$package_root/$directory_name/$candidate_name" \
              "$candidate_path"
          done
        done
      done
    }
  '';

  explicitFacadeScripts = {
    binDir,
    entriesFile,
    collisionsFile,
    allowedPathsFile ? "",
    explicitEntries,
  }:
    lib.concatMapStringsSep "\n" (entry: ''
      add_facade_candidate \
        ${lib.escapeShellArg binDir} \
        ${lib.escapeShellArg entriesFile} \
        ${lib.escapeShellArg collisionsFile} \
        ${lib.escapeShellArg allowedPathsFile} \
        ${lib.escapeShellArg entry.name} \
        ${lib.escapeShellArg "explicit:${entry.name}"} \
        ${lib.escapeShellArg entry.target}
    '')
    explicitEntries;
}
