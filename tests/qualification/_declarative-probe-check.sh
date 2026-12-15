# Declarative package qualification probe check extracted from
# tests/qualification/_policy-fixtures.nix.
# Embedded via builtins.readFile after tool and probe paths are assigned.

mkdir -p work/home work/tmp work/profile
export HOME="$PWD/work/home"
export USER=aos-qualification
export TMPDIR="$PWD/work/tmp"
export LC_ALL=C
buildPath="$PATH"
export PATH=
export AOS_QUALIFICATION_PACKAGE=fixture
export AOS_QUALIFICATION_PLATFORM=x86_64-linux
export AOS_QUALIFICATION_PACKAGE_OUTPUTS='{"out":"/nix/store/00000000000000000000000000000000-fixture"}'
export AOS_QUALIFICATION_PACKAGE_CLOSURE='["/nix/store/00000000000000000000000000000000-fixture"]'
export AOS_QUALIFICATION_PACKAGE_PROFILE="$PWD/work/profile"
export AOS_QUALIFICATION_PROBE_REPORT="$PWD/work/result.json"
export AOS_QUALIFICATION_PROBE_WORK="$PWD/work"
export AOS_QUALIFICATION_CC="$cc_bin"
export AOS_QUALIFICATION_PYTHON="$python3_bin"

"$declarative_probe"
export PATH="$buildPath"
"$python3_bin" - "$AOS_QUALIFICATION_PROBE_REPORT" <<'PY'
import json
import pathlib
import sys

report = pathlib.Path(sys.argv[1]).read_bytes()
parsed = json.loads(report)
assert report == json.dumps(
    parsed, ensure_ascii=False, separators=(",", ":"), sort_keys=True
).encode() + b"\n"
assert parsed["primary"]["observed"].startswith("step1=exit:0")
assert parsed["bad_input"]["observed"].startswith("step1=exit:7")
PY
"$cp_bin" "$AOS_QUALIFICATION_PROBE_REPORT" "$out/result.json"
