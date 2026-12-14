# shellcheck shell=bash
# Build-time layout check for tests/abilities/systemd-generate.nix.
# `EVAL_ASSERTIONS`, `UNITS_DIR`, and `expectedPathsPath` are provided by Nix.

set -eu
: "$EVAL_ASSERTIONS"
echo "==> systemd-generate stage-3 check"

units_dir="$UNITS_DIR"
echo "units directory: $units_dir"

# Every declared unit must appear as a file or symlink in the
# generated output directory.
for expected in \
  hello-world.service \
  with-requires.service \
  periodic.timer \
  my-target.target \
  upstream.service.d/overrides.conf \
  masked.service \
  fresh.service \
  primary.service \
  alias.service \
  replacement.service \
  multi-user.target.wants/replacement.service; do
  if [ ! -e "$units_dir/$expected" ]; then
    echo "FAIL: $expected missing from units directory"
    exit 1
  fi
done

# The output is assembled from configManifest.etc, so its complete
# leaf set must match the manifest's systemd subtree, not just the
# representative names above.
# mkDerivation adds output metadata beside the materialized unit
# tree. It is not part of configManifest.etc and must not enter the
# parity comparison.
(cd "$units_dir" && find . -path ./nix-support -prune -o \
  -mindepth 1 \( -type f -o -type l \) -print) \
  | sed 's|^\./||' | sort -u > actual-paths
sort -u "$expectedPathsPath" > expected-paths
if ! diff -u expected-paths actual-paths; then
  echo "FAIL: materialized systemd tree diverges from configManifest.etc"
  exit 1
fi

if [ "$(readlink "$units_dir/masked.service")" != "/dev/null" ]; then
  echo "FAIL: masked.service is not materialized as a /dev/null mask"
  exit 1
fi

if [ "$(readlink "$units_dir/alias.service")" != "primary.service" ]; then
  echo "FAIL: generated alias did not replace the package unit"
  exit 1
fi
if [ "$(readlink "$units_dir/multi-user.target.wants/replacement.service")" != \
     "../replacement.service" ]; then
  echo "FAIL: wantedBy link did not replace the package .wants leaf"
  exit 1
fi

# The eval-time unit body carries a
# `#aos-jobscript:<key>#` placeholder, but `makeUnit` substitutes it
# for the real job-script store path when materializing the unit
# file. Verify the built hello-world.service has the resolved path
# (and no leftover placeholder) so the gen-0 image is bootable.
hw="$(cat "$units_dir/hello-world.service")"
case "$hw" in
  *"ExecStart=/nix/store/"*) ;;
  *) echo "FAIL: built hello-world.service ExecStart is not a resolved store path"; exit 1 ;;
esac
case "$hw" in
  *"#aos-jobscript:"*) echo "FAIL: built hello-world.service still contains a job-script placeholder"; exit 1 ;;
  *) ;;
esac

# wantedBy symlinks must appear in the right .wants dirs.
# hello-world.service + with-requires.service both declare
# wantedBy = [ "multi-user.target" ].
for link in \
  "multi-user.target.wants/hello-world.service" \
  "multi-user.target.wants/with-requires.service" \
  "timers.target.wants/periodic.timer"; do
  if [ ! -L "$units_dir/$link" ]; then
    echo "FAIL: expected .wants symlink $link is missing"
    exit 1
  fi
done

# Requires= symlink from requiredBy would go in a .requires
# directory; we didn't use requiredBy, only `requires`, so
# no .requires symlinks expected. `requires` generates a
# Requires= directive in the [Unit] section (which we
# asserted at eval time above).

# --- Composefs-recursion shape (spec v12 §5.2) ---
#
# The dump script's directory-recursion only produces a
# correct EROFS image if `systemdSystemUnits`'s output has
# the right shape:
#   - The root must be a real directory (otherwise the
#     recursion has nothing to walk).
#   - Top-level unit files are symlinks to /nix/store
#     (regular-file leaves → composefs symlink-to-store).
#   - `.wants` / `.requires` / `.upholds` are real
#     directories (subdirectory → composefs directory entry).
#   - Install symlinks inside those dirs preserve their
#     relative target verbatim (symlink → composefs symlink
#     with `os.readlink`-preserved target; spec rules out
#     `realpath` resolution).
if [ ! -d "$units_dir" ]; then
  echo "FAIL: units_dir root is not a real directory"
  exit 1
fi
for top_unit in hello-world.service with-requires.service \
                periodic.timer my-target.target; do
  if [ ! -L "$units_dir/$top_unit" ]; then
    echo "FAIL: top-level $top_unit must be a symlink (leaf-as-symlink-to-store rule)"
    exit 1
  fi
  target=$(readlink "$units_dir/$top_unit")
  case "$target" in
    /nix/store/*) ;;
    *) echo "FAIL: $top_unit symlink target is not /nix/store/* (got: $target)"; exit 1 ;;
  esac
done
for wants_dir in multi-user.target.wants timers.target.wants; do
  if [ ! -d "$units_dir/$wants_dir" ] || [ -L "$units_dir/$wants_dir" ]; then
    echo "FAIL: $wants_dir must be a real directory (overlayfs can't merge symlink + dir)"
    exit 1
  fi
done
# Install symlink target must be RELATIVE (typically
# `../foo.service`), per generateUnits's `ln -s ../$name`
# convention. The composefs dump script preserves this
# verbatim via os.readlink.
install_target=$(readlink "$units_dir/multi-user.target.wants/hello-world.service")
case "$install_target" in
  ../hello-world.service|../hello-world.service/*) ;;
  *) echo "FAIL: install symlink target should be relative ../hello-world.service (got: $install_target)"; exit 1 ;;
esac

echo "==> systemd-generate stage-3 check passed."
mkdir -p "$out"
echo PASS > "$out/result"
