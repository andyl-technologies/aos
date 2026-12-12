##! Linux daemonless-container initialization owned by the OCI backend.
##!
##! Returns the exact script bytes used as the `aos` container entrypoint.  A
##! compile-time root prefix exists only so the focused derivation test can run
##! the same transaction against a Nix `local?root=` store without chroot or
##! mount privileges.  Production callers leave `rootPrefix` empty.
{
  lib,
  pkgs,
  rootPrefix ? "",
  registrationPath ? "${rootPrefix}/usr/lib/aos/nix-registration",
  storePathsPath ? "${rootPrefix}/usr/lib/aos-container/store-paths",
  bakedRootsPath ? "${rootPrefix}/usr/lib/aos-container/baked-roots",
  deploymentPath ? null,
  defaultCommand ? ["/bin/bash"],
  loadNixDb ? true,
  validateStorePaths ? loadNixDb,
  setupOnly ? false,
}: let
  rootPath = path: "${rootPrefix}${path}";
  initPath = lib.makeBinPath [pkgs.nix pkgs.coreutils pkgs.findutils pkgs.grep pkgs.util-linux];
  fallbackCommand =
    if defaultCommand == []
    then ["/bin/bash"]
    else defaultCommand;
  defaultCommandScript = lib.concatMapStringsSep " " lib.escapeShellArg fallbackCommand;
in ''
  #!${pkgs.bash}/bin/bash
  set -euo pipefail

  prepare_only=${
    if setupOnly
    then "1"
    else "0"
  }
  if [ "''${1-}" = --setup-only ]; then
    [ "$#" -eq 1 ] || { printf 'aos-container-init: --setup-only takes no arguments\n' >&2; exit 1; }
    prepare_only=1
    shift
  fi
  selected_init=()

  fail() {
    printf 'aos-container-init: %s\n' "$1" >&2
    exit 1
  }

  root_prefix=${lib.escapeShellArg rootPrefix}
  registration=${lib.escapeShellArg registrationPath}
  store_paths=${lib.escapeShellArg storePathsPath}
  baked_roots=${lib.escapeShellArg bakedRootsPath}
  release_profile=${lib.escapeShellArg (rootPath "/etc/aos/release-profile")}
  release_warning=${lib.escapeShellArg (rootPath "/etc/issue")}
  store_dir=${lib.escapeShellArg (rootPath "/nix/store")}
  state_dir=${lib.escapeShellArg (rootPath "/nix/var/nix")}
  gcroots_dir=${lib.escapeShellArg (rootPath "/nix/var/nix/gcroots")}
  profile_gcroots=${lib.escapeShellArg (rootPath "/nix/var/nix/gcroots/aos-profiles")}
  init_lock="$state_dir/.aos-container-init.lock"
  ready_marker="$state_dir/.aos-container-ready"
  read_only_marker="$state_dir/.aos-container-read-only"

  runtime_path="''${PATH-}"
  PATH=${lib.escapeShellArg initPath}
  export PATH

  # Select the in-process local store explicitly so even an injected daemon
  # socket cannot change the initialization boundary.
  if [ -n "$root_prefix" ]; then
    NIX_REMOTE="local?root=$root_prefix"
  else
    NIX_REMOTE="local"
  fi
  export NIX_REMOTE
  unset AOS_CONTAINER_READ_ONLY

  nix_store() {
    nix-store "$@"
  }

  validate_embedded_inventory() {
    ${lib.optionalString loadNixDb ''
    [ -r "$registration" ] \
      || fail "embedded closure registration is missing: $registration"
  ''}
    ${lib.optionalString validateStorePaths ''
    [ -r "$store_paths" ] \
      || fail "embedded closure inventory is missing: $store_paths"
  ''}
    [ -r "$baked_roots" ] \
      || fail "embedded baked-root inventory is missing: $baked_roots"

    duplicate=$(sort "$baked_roots" | uniq -d)
    [ -z "$duplicate" ] \
      || fail "embedded baked-root inventory contains a duplicate: $duplicate"

    root_count=0
    while IFS= read -r baked_root || [ -n "$baked_root" ]; do
      [ -n "$baked_root" ] \
        || fail "embedded baked-root inventory contains an empty line"
      if [[ ! "$baked_root" =~ ^/nix/store/[0-9a-z]{32}-[^/]+$ ]]; then
        fail "embedded baked root is not a canonical store path: $baked_root"
      fi
      ${lib.optionalString validateStorePaths ''
    grep -Fx "$baked_root" "$store_paths" >/dev/null \
      || fail "baked root is absent from the embedded closure: $baked_root"
  ''}
      [ -e "$root_prefix$baked_root" ] \
        || fail "baked root bytes are absent from the image: $baked_root"
      root_count=$((root_count + 1))
    done < "$baked_roots"
    [ "$root_count" -gt 0 ] \
      || fail "embedded baked-root inventory is empty"
  }

  show_release_warning() {
    if [ -r "$release_profile" ] \
        && grep -Fx 'tier=testing' "$release_profile" >/dev/null \
        && [ -r "$release_warning" ]; then
      printf '\n' >&2
      cat "$release_warning" >&2
      printf '\n' >&2
    fi
  }

  probe_directory() {
    probe="$1/.aos-container-write-probe.$$"
    if mkdir "$probe" 2>/dev/null; then
      rmdir "$probe" \
        || fail "could not remove writability probe: $probe"
      return 0
    fi
    return 1
  }

  baked_roots_match() {
    [ -d "$live" ] && [ ! -L "$live" ] || return 1
    while IFS= read -r baked_root || [ -n "$baked_root" ]; do
      root_name="''${baked_root##*/}"
      [ -L "$live/$root_name" ] \
        && [ "$(readlink -- "$live/$root_name")" = "$baked_root" ] || return 1
    done < "$baked_roots"
    entry_count=$(find "$live" -mindepth 1 -maxdepth 1 -printf x | wc -c)
    [ "$entry_count" -eq "$root_count" ]
  }

  reconcile_baked_roots() {
    live="$gcroots_dir/aos-container-baked"
    if ! baked_roots_match; then
      fresh=$(mktemp -d "$gcroots_dir/.aos-container-baked.fresh.XXXXXXXXXX") \
        || fail "could not allocate a fresh baked GC-root set"
      while IFS= read -r baked_root || [ -n "$baked_root" ]; do
        root_name="''${baked_root##*/}"
        ln -s "$baked_root" "$fresh/$root_name"
      done < "$baked_roots"

      # Docker layers cannot exchange or rename an inherited lower directory.
      # Keep a complete fresh set rooted while repairing its individual leaves.
      if [ -d "$live" ] && [ ! -L "$live" ]; then
        while IFS= read -r baked_root || [ -n "$baked_root" ]; do
          root_name="''${baked_root##*/}"
          replacement="$fresh/.replacement-$root_name"
          ln -s "$baked_root" "$replacement"
          if [ -d "$live/$root_name" ] && [ ! -L "$live/$root_name" ]; then
            rm -rf -- "$live/$root_name"
          fi
          mv --no-copy -T "$replacement" "$live/$root_name" \
            || fail "could not publish baked GC root: $baked_root"
        done < "$baked_roots"
        while IFS= read -r -d "" entry; do
          root_name="''${entry##*/}"
          if ! grep -Fx "/nix/store/$root_name" "$baked_roots" >/dev/null; then
            rm -rf -- "$entry"
          fi
        done < <(find "$live" -mindepth 1 -maxdepth 1 -print0)
      else
        # Move a foreign leaf aside without following a directory symlink.
        # The complete fresh set protects every baked path during publication.
        if [ -e "$live" ] || [ -L "$live" ]; then
          mv --no-copy -T "$live" "$fresh/.previous" \
            || fail "could not displace the invalid baked GC-root leaf"
          rm -rf -- "$fresh/.previous"
        fi
        mv --no-copy -T "$fresh" "$live" \
          || fail "could not atomically publish baked GC roots"
      fi
      baked_roots_match || fail "published baked GC roots do not match the image inventory"
    fi

    # An interrupted repair may leave its only complete pins here. Clean these
    # sets only after the live directory retains the entire verified inventory.
    find "$gcroots_dir" -mindepth 1 -maxdepth 1 -type d \
      -name '.aos-container-baked.fresh.*' -exec rm -rf -- {} +
  }

  validate_embedded_inventory
  show_release_warning

  # Probe actual mutations rather than mode bits: root can pass `test -w` on an
  # EROFS mount. A writable state mount can rebuild the local database even when
  # immutable store bytes remain read-only.
  state_writable=0
  store_writable=0
  broker_backed=0
  if probe_directory "$state_dir"; then
    state_writable=1
  fi
  if probe_directory "$store_dir"; then
    store_writable=1
  fi
  if [ -S /run/host/build.sock ]; then
    broker_backed=1
  fi
  if { [ "$store_writable" -ne 1 ] && [ "$broker_backed" -ne 1 ]; } || [ "$state_writable" -ne 1 ]; then
    AOS_CONTAINER_READ_ONLY=1
    export AOS_CONTAINER_READ_ONLY
  fi

  # A read-only state directory cannot be initialized or reconciled. Baked
  # commands still run directly from the embedded store and receive the marker
  # used by APM to reject mutation actionably.
  if [ "$state_writable" -ne 1 ]; then
    [ "$prepare_only" -eq 0 ] || fail "cannot prepare a read-only container state directory"
    PATH="$runtime_path"
    export PATH
    if [ "$#" -eq 0 ]; then
      set -- ${defaultCommandScript}
    fi
    exec "$@"
  fi

  exec 9<> "$init_lock" \
    || fail "could not open the container initialization lock"
  chmod 0600 "$init_lock" \
    || fail "could not protect the container initialization lock"
  flock -x 9 \
    || fail "could not acquire the container initialization lock"

  # The marker from an earlier PID-1 lifecycle must never admit a concurrent
  # runtime exec. Removing it while holding the exclusive lock makes the
  # marker and lock one readiness transaction.
  rm -f -- "$ready_marker" "$read_only_marker"

  # Publish roots before the database can expose any baked path as valid.
  # Container runtimes report a task as running while its entrypoint is still
  # initializing, so a concurrent `exec nix-store --gc` can otherwise observe
  # the interval after `--load-db` but before root publication and collect the
  # newly registered closure. An empty replacement state directory also needs
  # its gcroots parent created before the transaction.
  mkdir -p "$gcroots_dir"
  reconcile_baked_roots

  ${lib.optionalString loadNixDb ''
    nix_store --init \
      || fail "could not initialize the local Nix database; /nix must be writable"
    nix_store --load-db < "$registration" \
      || fail "could not load the embedded Nix registration into the local database"

    while IFS= read -r baked_root || [ -n "$baked_root" ]; do
      nix_store --check-validity "$baked_root" \
        || fail "registered baked root is invalid: $baked_root"
    done < "$baked_roots"
  ''}

  # APM generations live below a directory Nix already scans as GC roots.
  # `/var/lib/profiles` is an image-authored symlink to this real directory.
  mkdir -p \
    "$profile_gcroots/per-user/root" \
    ${lib.escapeShellArg (rootPath "/root/.cache/apm")} \
    ${lib.escapeShellArg (rootPath "/root/.config/apm")} \
    ${lib.escapeShellArg (rootPath "/root/.local/share/apm")} \
    ${lib.escapeShellArg (rootPath "/root/.local/share/apm/registries")} \
    ${lib.escapeShellArg (rootPath "/root/.local/share/apm/remote")} \
    ${lib.escapeShellArg (rootPath "/root/.local/state/apm")} \
    ${lib.escapeShellArg (rootPath "/var/cache/apm")} \
    ${lib.escapeShellArg (rootPath "/var/lib/apm")} \
    ${lib.escapeShellArg (rootPath "/var/lib/apm/container-runtime")}

  if [ "$store_writable" -ne 1 ] && [ "$broker_backed" -ne 1 ]; then
    read_only_fresh=$(mktemp "$state_dir/.aos-container-read-only.fresh.XXXXXXXXXX") \
      || fail "could not allocate the container read-only marker"
    printf 'schema=aos.container.read-only/v1\n' > "$read_only_fresh"
    chmod 0444 "$read_only_fresh"
    mv --no-copy -T "$read_only_fresh" "$read_only_marker" \
      || fail "could not publish the container read-only marker"
  fi

  ${lib.optionalString (deploymentPath != null) ''
    # Reconstructing the local database is safe with immutable store bytes, but
    # native replay mutates package state. Read-only workloads use baked commands,
    # except broker-backed sandboxes where `/nix/store` is intentionally read-only
    # while `/etc`, `/var`, and `/nix/var/nix` are writable and `/run/host/build.sock`
    # serves builds.
    if [ "$store_writable" -eq 1 ] || [ "$broker_backed" -eq 1 ]; then
      deployment_input=${lib.escapeShellArg deploymentPath}
      init_selection=$(mktemp "$state_dir/.aos-container-init-selection.XXXXXXXXXX")
      ${pkgs.aos-package-runtime}/bin/aos-package-runtime container-startup \
        --image-input "$deployment_input" \
        --state-directory ${lib.escapeShellArg (rootPath "/var/lib/apm/container-runtime")} > "$init_selection" \
        || fail "could not resume the native container deployment"
      mapfile -d "" -t selected_init < "$init_selection"
      rm -f -- "$init_selection"
    fi
  ''}

  pid1_stat=$(< /proc/1/stat) \
    || fail "could not read PID-1 identity"
  pid1_fields_text="''${pid1_stat##*) }"
  read -r -a pid1_fields <<< "$pid1_fields_text"
  [ "''${#pid1_fields[@]}" -gt 19 ] \
    || fail "PID-1 stat omits its start time"
  pid1_start_time="''${pid1_fields[19]}"
  if [[ ! "$pid1_start_time" =~ ^[0-9]+$ ]]; then
    fail "PID-1 stat contains an invalid start time"
  fi

  ready_fresh=$(mktemp "$state_dir/.aos-container-ready.fresh.XXXXXXXXXX") \
    || fail "could not allocate the container readiness marker"
  printf 'schema=aos.container.ready/v1\npid1_start_time=%s\n' \
    "$pid1_start_time" > "$ready_fresh"
  chmod 0444 "$ready_fresh"
  mv --no-copy -T "$ready_fresh" "$ready_marker" \
    || fail "could not publish the container readiness marker"

  flock -u 9 \
    || fail "could not release the container initialization lock"
  exec 9>&-

  if [ "$prepare_only" -eq 1 ]; then
    exit 0
  fi

  PATH="$runtime_path"
  export PATH
  if [ "$#" -eq 0 ]; then
    if [ "''${#selected_init[@]}" -gt 0 ]; then
      set -- "''${selected_init[@]}"
    else
      set -- ${defaultCommandScript}
    fi
  fi
  exec "$@"
''
