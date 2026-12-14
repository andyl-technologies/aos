"""Authenticated A/B system image rollback acceptance script."""

import shlex
import sys
import textwrap
import types

runtime = target

NATIVE_IMAGE_COMMON = types.ModuleType("_native_image_common")
sys.modules[NATIVE_IMAGE_COMMON.__name__] = NATIVE_IMAGE_COMMON
exec(
    compile(NATIVE_IMAGE_COMMON_SRC, "_native_image_common.py", "exec"),
    NATIVE_IMAGE_COMMON.__dict__,
)
NATIVE_IMAGE_CHECKS = types.ModuleType("_native_image_acceptance_checks")
sys.modules[NATIVE_IMAGE_CHECKS.__name__] = NATIVE_IMAGE_CHECKS
exec(
    compile(
        NATIVE_IMAGE_ACCEPTANCE_CHECKS_SRC,
        "_native_image_acceptance_checks.py",
        "exec",
    ),
    NATIVE_IMAGE_CHECKS.__dict__,
)
IMAGE_ACCEPTANCE = types.ModuleType("native_image_acceptance")
IMAGE_ACCEPTANCE.__dict__.update(globals())
exec(
    compile(NATIVE_IMAGE_ACCEPTANCE_SRC, "native-image-acceptance.py", "exec"),
    IMAGE_ACCEPTANCE.__dict__,
)


def install_fixture_closure(closure_name, roots, transport_name=""):
    """Copies and verifies exact fixture objects through a read-only export."""
    runtime.succeed(textwrap.dedent(f"""
        set -eu
        export NIX_REMOTE=""
        export NIX_CONF_DIR=/tmp/native-image-nix-conf
        {COREUTILS}/bin/mkdir -p "$NIX_CONF_DIR" /run/aos-host-store
        printf 'experimental-features = nix-command\\nsandbox = false\\nbuild-users-group =\\n' > "$NIX_CONF_DIR/nix.conf"
        {UTIL_LINUX}/mount -t 9p \
          -o trans=virtio,version=9p2000.L,msize=1048576,ro \
          aos-host-store /run/aos-host-store
        closure=/run/aos-host-store/{shlex.quote(closure_name)}
        test -r "$closure/registration"
        transport_name={shlex.quote(transport_name)}
        stage=""
        trap 'if test -n "$stage"; then {COREUTILS}/bin/rm -rf -- "$stage"; fi' EXIT
        if test -n "$transport_name"; then
          transport="/run/aos-host-store/$transport_name"
          {DIFFUTILS}/bin/cmp "$closure/registration" "$transport/registration"
          {DIFFUTILS}/bin/cmp "$closure/store-paths" "$transport/store-paths"
        fi
        while IFS= read -r store_path; do
          if test ! -e "$store_path" && test ! -L "$store_path"; then
            if test -n "$transport_name"; then
              source_path="$transport/nars/$({COREUTILS}/bin/basename "$store_path").nar.zst"
              # The private directory shares the /var-backed store overlay,
              # so publication is a rename, never a second copy or overwrite.
              stage=$({COREUTILS}/bin/mktemp -d /nix/store/.aos-fixture-nar.XXXXXX)
              {BASH}/bin/bash -euo pipefail -c \
                '{ZSTD}/bin/zstd -q -d -c -- "$1" | {NIX}/bin/nix-store --restore "$2"' \
                aos-fixture-nar "$source_path" "$stage/object"
              # NAR restoration preserves executable bits but grants owner
              # write access. Normalize only this tree, never link targets.
              {COREUTILS}/bin/chmod -R -P --no-dereference a-w -- "$stage/object"
              {COREUTILS}/bin/mv --no-copy --no-target-directory --update=none-fail \
                "$stage/object" "$store_path"
              {COREUTILS}/bin/rmdir -- "$stage"
              stage=""
            else
              source_path="/run/aos-host-store/$({COREUTILS}/bin/basename "$store_path")"
              {COREUTILS}/bin/cp --archive --no-target-directory --no-clobber \
                "$source_path" "$store_path"
            fi
          fi
        done < "$closure/store-paths"
        {NIX}/bin/nix-store --load-db < "$closure/registration"
        while IFS= read -r store_path; do
          {NIX}/bin/nix-store --verify-path "$store_path"
        done < "$closure/store-paths"
        {NIX}/bin/nix-store --check-validity {shlex.join(roots)}
        options=$({UTIL_LINUX}/findmnt --first-only --direction backward \
          --noheadings --raw --output OPTIONS --target /run/aos-host-store)
        case ",$options," in *,ro,*) ;; *) exit 1 ;; esac
        case ",$options," in *,rw,*) exit 1 ;; esac
        {UTIL_LINUX}/umount /run/aos-host-store
    """), timeout=1800)


runtime.wait_until_succeeds(f"{SYSTEMCTL} is-active --quiet aos-image-boot-commit.service", timeout=600)
# The first enforcing boot replaces the disposable Setup Mode /var.
# Import enrollment tools first, then stage the rollout in the sealed upper.
install_fixture_closure(
    ENROLLMENT_CLOSURE_NAME,
    ENROLLMENT_FIXTURE_ROOTS,
)
IMAGE_ACCEPTANCE.secure_boot()
install_fixture_closure(
    ROLLOUT_CLOSURE_NAME,
    ROLLOUT_FIXTURE_ROOTS,
    transport_name=ROLLOUT_TRANSPORT_NAME,
)
IMAGE_ACCEPTANCE.run()
