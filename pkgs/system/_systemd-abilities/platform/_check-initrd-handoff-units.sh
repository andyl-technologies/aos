# Validate that every required handoff unit is rendered, required by the
# completion target, and ordered before it.
# Usage: $CONFIG_SHELL _check-initrd-handoff-units.sh COMPLETION_UNIT [UNIT ...]
set -euo pipefail

completion_unit=${1:?missing completion unit}
shift

for unit in "$@"; do
  unit_path="root/etc/systemd/system/${unit}"
  requirement_path="root/etc/systemd/system/${completion_unit}.requires/${unit}"
  if [ ! -f "$unit_path" ]; then
    echo "initrd-builder: required handoff unit is not rendered: ${unit}" >&2
    exit 1
  fi
  if [ ! -L "$requirement_path" ]; then
    echo "initrd-builder: ${completion_unit} does not require ${unit}" >&2
    exit 1
  fi
  unit_target=$(readlink -f "$unit_path")
  requirement_target=$(readlink -f "$requirement_path")
  if [ "$requirement_target" != "$unit_target" ]; then
    echo "initrd-builder: ${completion_unit} requirement does not resolve to ${unit}" >&2
    exit 1
  fi
  if ! awk -v target="$completion_unit" '
    /^[[:space:]]*\[/ {
      in_unit = ($0 ~ /^[[:space:]]*\[Unit\][[:space:]]*$/)
      next
    }
    in_unit && /^[[:space:]]*Before[[:space:]]*=/ {
      value = $0
      sub(/^[^=]*=/, "", value)
      if (value ~ /^[[:space:]]*$/) {
        found = 0
        next
      }
      count = split(value, tokens, /[[:space:]]+/)
      for (token_index = 1; token_index <= count; token_index++) {
        if (tokens[token_index] == target) found = 1
      }
    }
    END { exit found ? 0 : 1 }
  ' "$unit_path"; then
    echo "initrd-builder: ${unit} is not ordered before ${completion_unit}" >&2
    exit 1
  fi
done
