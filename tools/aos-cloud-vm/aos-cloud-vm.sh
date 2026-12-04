# Run with: bash tools/aos-cloud-vm/aos-cloud-vm.sh <command> [options]
set -euo pipefail
exec python3 "$(dirname "${BASH_SOURCE[0]}")/aos-cloud-vm.py" "$@"
