# Negative check script extracted from tests/build/artifact-consumption.nix.
# Embedded via builtins.readFile after fixture and store path exports.

set -eu

write_config() {
  destination=$1
  consumer_root=$2
  provider_root=$3
  search_path=$4
  needed=$5

  jq -cn \
    --arg consumer_root "$consumer_root" \
    --arg provider_root "$provider_root" \
    --arg loader "$LOADER" \
    --arg architecture "$ARCHITECTURE" \
    --arg soname "$SONAME" \
    --arg symbol_version "$SYMBOL_VERSION" \
    --arg search_path "$search_path" \
    --argjson needed "$needed" \
    '{
      consumer: {artifact: {store_path: $consumer_root}, path: "/bin/consumer"},
      provider: {artifact: {store_path: $provider_root}, path: ("/lib/" + $soname)},
      platforms: {target: {architecture: $architecture}},
      contract: {
        loader: $loader,
        needed: $needed,
        search_path: ($search_path | split(":")),
        search_path_kind: "runpath",
        soname: $soname,
        symbols: [{name: "aos_contract_value", version: $symbol_version}]
      }
    }' > "$destination"
}

expect_failure() {
  label=$1
  config=$2
  expected=$3
  if "$BASH_BIN" "$ELF_CHECK_SCRIPT" \
    "$config" "$label.json" 2> "$label.stderr"; then
    echo "artifact consumption negative check unexpectedly passed: $label" >&2
    exit 1
  fi
  if ! grep -F "$expected" "$label.stderr" >/dev/null; then
    echo "unexpected $label diagnostic:" >&2
    cat "$label.stderr" >&2
    exit 1
  fi
}

write_config wrong-machine.json "$CONSUMER" "$WRONG_MACHINE" \
  "$PROVIDER/lib" "[\"$SONAME\"]"
expect_failure wrong-machine wrong-machine.json "machine"

write_config shadow.json "$SHADOW_CONSUMER" "$PROVIDER" \
  "$SHADOW_PROVIDER/lib:$PROVIDER/lib" "[\"$SONAME\"]"
expect_failure shadow shadow.json "earlier same-SONAME artifact"

write_config missing-needed.json "$MISSING_NEEDED_CONSUMER" "$PROVIDER" \
  "$PROVIDER/lib" '[]'
expect_failure missing-needed missing-needed.json \
  "provider SONAME is absent from the consumer DT_NEEDED set"

write_path_config() {
  destination=$1
  mode=$2
  jq -cn \
    --arg consumer_root "$FALSE_PLUGIN_CONSUMER" \
    --arg provider_root "$PLUGIN_PROVIDER" \
    --arg mode "$mode" \
    --arg output_sha256 "$PLUGIN_OUTPUT_SHA256" \
    '{
      mechanism: "runtime-plugin-load",
      consumer: {artifact: {store_path: $consumer_root}, path: "/bin/consumer"},
      provider: {artifact: {store_path: $provider_root}, path: "/lib/plugin.so"},
      contract: {
        arguments: [$mode, ($provider_root + "/lib/plugin.so")],
        output_sha256: $output_sha256,
        retention: "required"
      }
    }' > "$destination"
}

expect_path_failure() {
  label=$1
  config=$2
  expected=$3
  if "$BASH_BIN" "$PATH_CHECK_SCRIPT" \
    "$config" "$label.json" 2> "$label.stderr"; then
    echo "observed path negative check unexpectedly passed: $label" >&2
    exit 1
  fi
  grep -F "$expected" "$label.stderr" >/dev/null
}

write_path_config failed-plugin-open.json failed-open
expect_path_failure failed-plugin-open failed-plugin-open.json \
  "did not successfully open the exact provider"

write_path_config raw-plugin-read.json raw-read
expect_path_failure raw-plugin-read raw-plugin-read.json \
  "did not map an executable segment from the exact provider"

jq -cn \
  --arg consumer_root "$FALSE_PLUGIN_CONSUMER" \
  --arg provider_root "$DATA_PROVIDER" \
  --arg output_sha256 "$HELPER_OUTPUT_SHA256" \
  '{
    mechanism: "helper-execution",
    consumer: {artifact: {store_path: $consumer_root}, path: "/bin/consumer"},
    provider: {artifact: {store_path: $provider_root}, path: "/share/input"},
    contract: {
      arguments: ["failed-exec", ($provider_root + "/share/input")],
      output_sha256: $output_sha256,
      retention: "required"
    }
  }' > failed-helper-exec.json
expect_path_failure failed-helper-exec failed-helper-exec.json \
  "did not successfully execute the exact provider"

jq -cn \
  --arg consumer_root "$FALSE_PLUGIN_CONSUMER" \
  --arg provider_root "$DATA_PROVIDER" \
  --arg output_sha256 "$DATA_OUTPUT_SHA256" \
  '{
    mechanism: "immutable-data-input",
    consumer: {artifact: {store_path: $consumer_root}, path: "/bin/consumer"},
    provider: {artifact: {store_path: $provider_root}, path: "/share/input"},
    contract: {
      arguments: ["open-only", ($provider_root + "/share/input")],
      output_sha256: $output_sha256,
      retention: "required"
    }
  }' > open-only-data.json
expect_path_failure open-only-data open-only-data.json \
  "did not successfully read from the exact provider"

mkdir -p "$out"
echo PASS > "$out/result"
