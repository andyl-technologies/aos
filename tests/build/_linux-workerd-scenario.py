# Guest scenario script extracted from tests/build/linux-workerd.nix.
# Embedded via builtins.readFile after store path and package exports.

import json
import os
import pathlib
import subprocess

assert os.uname().machine == "aarch64", os.uname()
specs = json.loads(pathlib.Path(PROBE_SPECS_PATH).read_text())

for name, output in PACKAGES.items():
    closure = pathlib.Path(CLOSURE_FILES[name]).read_text().splitlines()
    work = pathlib.Path("/tmp") / name
    work.mkdir()
    spec = work / "spec.json"
    spec.write_text(json.dumps(specs[name]))
    report = work / "report.json"
    environment = os.environ.copy()
    environment.update({
        "PATH": "",
        "AOS_QUALIFICATION_PACKAGE": name,
        "AOS_QUALIFICATION_PLATFORM": "aarch64-linux",
        "AOS_QUALIFICATION_PACKAGE_OUTPUTS": json.dumps({"out": output}),
        "AOS_QUALIFICATION_PACKAGE_CLOSURE": json.dumps(closure),
        "AOS_QUALIFICATION_PACKAGE_PROFILE": str(work / "profile"),
        "AOS_QUALIFICATION_PROBE_WORK": str(work),
        "AOS_QUALIFICATION_PROBE_REPORT": str(report),
        "AOS_QUALIFICATION_PYTHON": TARGET_PYTHON,
        "AOS_QUALIFICATION_BASH": TARGET_BASH,
        "AOS_QUALIFICATION_CC": "/unavailable/cc",
        "AOS_QUALIFICATION_CXX": "/unavailable/c++",
    })
    subprocess.run(
        [TARGET_PYTHON, PROBE_RUNNER_SCRIPT, str(spec)],
        env=environment,
        check=True,
    )
    result = json.loads(report.read_text())
    assert result["package"] == name, result
    assert result["platform"] == "aarch64-linux", result
    print(json.dumps(result, sort_keys=True), flush=True)
