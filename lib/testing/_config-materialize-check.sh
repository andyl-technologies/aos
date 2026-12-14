# Check script extracted from lib/testing/config-materialize.nix.
# Embedded via builtins.readFile after store path exports.

set -eu
mkdir -p "$out"
"$JQ_BIN/jq" --arg root "$TMPDIR/retained" '.input.retainedRoot = $root' "$INVOCATION" > invocation.json
"$PROVIDER_BIN/aos-configuration-lower" apply < invocation.json > first.json
lower="$("$JQ_BIN/jq" -r .directory first.json)"
tree="$lower/etc-tree"
"$EROFS_BIN/fsck.erofs" "$lower/etc.erofs"
"$GREP_BIN/grep" -qx host-owned "$tree/runtime-config/materialized.conf"
[ "$("$COREUTILS_BIN/stat" -c %a "$tree/runtime-config/materialized.conf")" = 644 ]
[ -d "$tree/package-tree" ] && [ ! -L "$tree/package-tree" ]
"$GREP_BIN/grep" -qx operator-override "$tree/package-tree/identity.txt"
[ "$("$COREUTILS_BIN/stat" -c %a "$tree/package-tree/identity.txt")" = 640 ]
[ "$("$COREUTILS_BIN/readlink" "$tree/systemd/system/multi-user.target.wants/fixture.service")" = ../fixture.service ]
"$GREP_BIN/grep" -q /etc/aos-job-scripts/start "$tree/systemd/system/fixture.service"
[ -x "$tree/aos-job-scripts/start" ]

"$PROVIDER_BIN/aos-configuration-lower" apply < invocation.json > retry.json
"$DIFFUTILS_BIN/cmp" first.json retry.json
"$PROVIDER_BIN/aos-configuration-lower" observe < invocation.json > observation.json
"$JQ_BIN/jq" -e '.status == "current"' observation.json
"$JQ_BIN/jq" '.action = "remove"' invocation.json > remove.json
"$PROVIDER_BIN/aos-configuration-lower" remove < remove.json > removed.json
"$PROVIDER_BIN/aos-configuration-lower" observe < remove.json > absent.json
"$JQ_BIN/jq" -e '.status == "absent"' absent.json
[ -f "$lower/etc.erofs" ]

"$JQ_BIN/jq" 'del(.input.ownership.files["runtime-config/materialized.conf"])' invocation.json > unowned.json
if "$PROVIDER_BIN/aos-configuration-lower" apply < unowned.json; then
  echo 'unowned configuration input was accepted' >&2
  exit 1
fi
"$COREUTILS_BIN/printf" x >> "$lower/etc.erofs"
if "$PROVIDER_BIN/aos-configuration-lower" apply < invocation.json; then
  echo 'tampered native lower was accepted' >&2
  exit 1
fi
if "$PROVIDER_BIN/aos-configuration-lower" observe < invocation.json; then
  echo 'tampered native lower was observed as current' >&2
  exit 1
fi
echo PASS > "$out/result"
