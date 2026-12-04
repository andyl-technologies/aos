# Host APR/APM command-surface end-to-end integration driver.
#
# Invoked by pkgs/tools/aos/_tests.nix (host-apr-apm-command-surface) with
# AOS_*_PKG environment variables pointing at the required Nix store inputs.
set -eu

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=_host-harness.bash
. "$SCRIPT_DIR/_host-harness.bash"

HARNESS_LABEL="host APR/APM command-surface workflow"
HARNESS_LOG_LABEL="Recent host APR/APM workflow logs"
HARNESS_GIT_AUTHOR_NAME="Host Command Test"
HARNESS_GIT_AUTHOR_EMAIL="host-command@example.invalid"

init_host_harness "aos-host-command-surface"

system_config="$work/system-config"
host_bin="$work/host-bin"
HARNESS_EXTRA_PATH="$host_bin"
cache_port="18137"
install_cache_port="18138"
profile="$profile_root/per-user/unknown"
default_profile="/var/lib/profiles/per-user/unknown"
cache_server_pid=""
install_cache_server_pid=""

mkdir -p "$system_config" "$host_bin" "$aos_root/etc"
# System registry commands require an explicitly identified AOS root.
printf '%s\n'   'ID=aos'   'AOS_PACKAGE_MODULE_LIBRARY=/nix/store/00000000000000000000000000000000-aos-module-library'   > "$aos_root/etc/os-release"

for section in   01-cli-config-and-registry-basics.bash   02-static-cache-and-resume-release.bash   03-channel-publish-and-collab.bash   04-merge-review-and-key-lifecycle.bash   05-system-seeds-and-image-channel.bash   06-multi-root-and-profile-isolation.bash   07-upgrades-verification-and-files.bash   08-holds-rollbacks-and-reinstall.bash   09-download-cache-and-unpublish.bash; do
  # shellcheck disable=SC1090
  . "$SCRIPT_DIR/command-surface/$section"
done
