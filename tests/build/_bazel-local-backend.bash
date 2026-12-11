# Check script extracted from tests/build/bazel-local-backend.nix.
# Embedded via builtins.readFile after probe store path exports.

assert_nix_only_path() {
  label=$1
  path_value=$2
  if [ -z "$path_value" ]; then
    echo "$label PATH must not be empty" >&2
    exit 1
  fi
  old_ifs=$IFS
  IFS=:
  for entry in $path_value; do
    case "$entry" in
      /nix/store/*) ;;
      *)
        echo "$label PATH contains non-Nix entry: $entry" >&2
        exit 1
        ;;
    esac
  done
  IFS=$old_ifs
}

# Plain builds emit neither disk cache nor remote socket flags and
# keep offline repository download prevention enabled.
grep -Fxq -- 'common --repository_disable_download' "$PLAIN_PROBE/bazelrc"
if grep -Eq -- '--disk_cache=|--remote_cache=|--remote_executor=' "$PLAIN_PROBE/bazelrc"; then
  echo "plain mkBazelPackage unexpectedly configured a cache/remote backend" >&2
  cat "$PLAIN_PROBE/bazelrc" >&2
  exit 1
fi

# Hermetic startup and build flags.
for expected_flag in \
  --nosystem_rc \
  --nohome_rc \
  --incompatible_strict_action_env \
  --sandbox_block_path=/bin/sh \
  --action_env=LANG=C \
  --action_env=LC_ALL=C \
  --action_env=TZ=UTC \
  --action_env=SOURCE_DATE_EPOCH=1 \
  --host_action_env=LANG=C \
  --host_action_env=LC_ALL=C \
  --host_action_env=TZ=UTC \
  --host_action_env=SOURCE_DATE_EPOCH=1
do
  grep -Fxq -- "$expected_flag" "$PLAIN_PROBE/args" || {
    echo "missing expected hermetic Bazel flag: $expected_flag" >&2
    cat "$PLAIN_PROBE/args" >&2
    exit 1
  }
done

# Immutable /nix/store paths for --linkopt, --host_linkopt, and --shell_executable
# (never $TMPDIR or /build).
linkopt_line=$(grep -E '^build --linkopt=-L' "$PLAIN_PROBE/bazelrc")
host_linkopt_line=$(grep -E '^build --host_linkopt=-L' "$PLAIN_PROBE/bazelrc")
case "$linkopt_line" in
  'build --linkopt=-L/nix/store/'*-bazel-rust-link-libs) ;;
  *)
    echo "unexpected --linkopt line: $linkopt_line" >&2
    exit 1
    ;;
esac
case "$host_linkopt_line" in
  'build --host_linkopt=-L/nix/store/'*-bazel-rust-link-libs) ;;
  *)
    echo "unexpected --host_linkopt line: $host_linkopt_line" >&2
    exit 1
    ;;
esac

shell_exec=$(sed -n 's/^--shell_executable=//p' "$PLAIN_PROBE/args")
case "$shell_exec" in
  /nix/store/*-bash-with-path/bin/bash-with-path) ;;
  *)
    echo "unexpected --shell_executable path: $shell_exec" >&2
    exit 1
    ;;
esac

if grep -Eq -- '/build/|/tmp/' "$PLAIN_PROBE/args"; then
  # Only --output_base and --output_user_root should live under $TMPDIR.
  non_output_tmp=$(grep -E '/build/|/tmp/' "$PLAIN_PROBE/args" | grep -Ev '^--output_(base|user_root)=' || true)
  if [ -n "$non_output_tmp" ]; then
    echo "unexpected mutable temp path in Bazel args: $non_output_tmp" >&2
    exit 1
  fi
fi

# bash-with-path must lock PATH strictly to Nix store paths with no $PATH fallback.
if grep -Eq ':\$PATH|\$\{PATH\}|\$PATH' "$PLAIN_PROBE/bash-with-path"; then
  echo "bash-with-path unexpectedly falls back to ambient PATH" >&2
  cat "$PLAIN_PROBE/bash-with-path" >&2
  exit 1
fi
wrapper_path=$(sed -n "s/^export PATH='\(.*\)'$/\1/p" "$PLAIN_PROBE/bash-with-path")
assert_nix_only_path "bash-with-path" "$wrapper_path"

# Outer build PATH, --repo_env=PATH, --action_env=PATH, --host_action_env=PATH,
# --repo_env=BAZEL_SH, and LD_LIBRARY_PATH must all be strictly Nix store paths.
assert_nix_only_path "outer build" "$(cat "$PLAIN_PROBE/path")"
assert_nix_only_path "--repo_env=PATH" "$(sed -n 's/^--repo_env=PATH=//p' "$PLAIN_PROBE/args")"
assert_nix_only_path "--action_env=PATH" "$(sed -n 's/^--action_env=PATH=//p' "$PLAIN_PROBE/args")"
assert_nix_only_path "--host_action_env=PATH" "$(sed -n 's/^--host_action_env=PATH=//p' "$PLAIN_PROBE/args")"

repo_bazel_sh=$(sed -n 's/^--repo_env=BAZEL_SH=//p' "$PLAIN_PROBE/args")
case "$repo_bazel_sh" in
  /nix/store/*/bin/bash) ;;
  *)
    echo "unexpected --repo_env=BAZEL_SH: $repo_bazel_sh" >&2
    exit 1
    ;;
esac

action_ld=$(sed -n 's/^--action_env=LD_LIBRARY_PATH=//p' "$PLAIN_PROBE/args")
host_action_ld=$(sed -n 's/^--host_action_env=LD_LIBRARY_PATH=//p' "$PLAIN_PROBE/args")
assert_nix_only_path "--action_env=LD_LIBRARY_PATH" "$action_ld"
assert_nix_only_path "--host_action_env=LD_LIBRARY_PATH" "$host_action_ld"

# Action-key stability: linkopt paths match across plain, disk-cache,
# remote-cache, and remote-exec modes.
for probe in "$DISK_CACHE_PROBE" "$REMOTE_CACHE_PROBE" "$REMOTE_EXEC_PROBE"; do
  grep -Fxq -- "$linkopt_line" "$probe/bazelrc"
  grep -Fxq -- "$host_linkopt_line" "$probe/bazelrc"
done

# Disk cache mode sets --disk_cache without remote endpoints.
grep -Fxq -- 'build --disk_cache=/aos-build-cache/bazel' "$DISK_CACHE_PROBE/bazelrc"
if grep -Eq -- '--remote_cache=|--remote_executor=' "$DISK_CACHE_PROBE/bazelrc"; then
  echo "disk-cache mkBazelPackage unexpectedly configured remote endpoints" >&2
  cat "$DISK_CACHE_PROBE/bazelrc" >&2
  exit 1
fi

# Remote cache mode uses unix:// without remote execution.
grep -Fxq -- 'build --remote_cache=unix:///tmp/aos-bazel-remote-cache.sock' "$REMOTE_CACHE_PROBE/bazelrc"
if grep -Eq -- '--remote_executor=|--spawn_strategy=remote' "$REMOTE_CACHE_PROBE/bazelrc"; then
  echo "remote-cache mode unexpectedly enabled remote execution" >&2
  cat "$REMOTE_CACHE_PROBE/bazelrc" >&2
  exit 1
fi

# Remote exec mode enables both remote_cache, remote_executor, and remote,standalone fallback.
grep -Fxq -- 'build --remote_cache=unix:///tmp/aos-bazel-remote-exec.sock' "$REMOTE_EXEC_PROBE/bazelrc"
grep -Fxq -- 'build --remote_executor=unix:///tmp/aos-bazel-remote-exec.sock' "$REMOTE_EXEC_PROBE/bazelrc"
grep -Fxq -- 'build --spawn_strategy=remote,standalone' "$REMOTE_EXEC_PROBE/bazelrc"

mkdir -p "$out"
echo PASS > "$out/result"
