# Fleet test script for Darling-backed Darwin program execution.
#
# Expected globals (injected by lib/testing/darling.nix):
#   BASH, BOOT_TIMEOUT, CASES_JSON, COREUTILS, DARLING, DARLING_WARMUP,
#   RUNNER_CASES, RUNTIME_TIMEOUT, SUITE_NAME, SYSTEMD, UTIL_LINUX
# Plus the fleet machine handle `darwin` provided by aos-test-driver.
import json
import shlex


DARLING_STATE = "/run/aos-darling-state"
DPREFIX = DARLING_STATE + "/prefix"
RESULT_DIR = DARLING_STATE + "/result"
RUNTIME_LOG = RESULT_DIR + "/runtime.log"
CASES_DONE = RESULT_DIR + "/cases.done"
PREFIX_READY = RESULT_DIR + "/prefix.ready"
CLOSURE_READY = RESULT_DIR + "/closure.ready"
PAYLOAD = "/run/aos-darling-payload"
PAYLOAD_DEVICE = "/dev/disk/by-id/virtio-darling-payload"
CASES = json.loads(CASES_JSON)


def text_output(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def result_path(case_name, suffix):
    return RESULT_DIR + "/" + case_name + "." + suffix


darwin.wait_for_unit("multi-user.target", timeout=BOOT_TIMEOUT)
darwin.wait_until_succeeds(
    "test -b " + shlex.quote(PAYLOAD_DEVICE), timeout=30
)

# Darling's server traces sibling processes during syscall emulation.
# Relax Yama only in this disposable test guest; the host and the
# caller's production system configuration remain unchanged.
darwin.succeed("echo 0 > /proc/sys/kernel/yama/ptrace_scope")
darwin.succeed(
    f"{COREUTILS}/bin/mkdir -p "
    + " /run/user/65534 "
    + " /run/aos-darling-home "
    + shlex.quote(DARLING_STATE)
    + " "
    + shlex.quote(RESULT_DIR)
    + " "
    + shlex.quote(PAYLOAD)
)
darwin.succeed(
    f"{COREUTILS}/bin/chown -R 65534:65534 "
    + " /run/user/65534 /run/aos-darling-home "
    + shlex.quote(DARLING_STATE)
)

# Darling treats an absent DPREFIX as a first-run signal and creates
# the writable overlay directories (including private/var/run) for the
# invoking user. Precreating DPREFIX skips that initialization and
# exposes the immutable runtime's 0555 directory, so shellspawn cannot
# bind its socket.
darwin.succeed("test ! -e " + shlex.quote(DPREFIX))
darwin.succeed(
    f"{UTIL_LINUX}/bin/mount -o ro "
    + shlex.quote(PAYLOAD_DEVICE)
    + " "
    + shlex.quote(PAYLOAD)
)
darwin.succeed(
    "set -eu\n"
    "for source in /run/aos-darling-payload/nix/store/*; do\n"
    f'  name=$({COREUTILS}/bin/basename "$source")\n'
    '  target="/nix/store/$name"\n'
    '  if [ -e "$target" ]; then\n'
    "    continue\n"
    "  fi\n"
    f'  {COREUTILS}/bin/mkdir -p "$target"\n'
    f'  {UTIL_LINUX}/bin/mount --bind "$source" "$target"\n'
    f'  {UTIL_LINUX}/bin/mount -o remount,bind,ro "$target"\n'
    "done\n"
)

launcher_mode = text_output(
    darwin.succeed(
        f"{COREUTILS}/bin/stat -c '%a %u:%g' "
        + shlex.quote(DARLING)
    )
).strip()
assert launcher_mode == "4755 0:0", launcher_mode

# launchd and darlingserver retain the first launcher's descriptors.
# Warm one runtime, run every target exactly once with separate result
# channels, then request shutdown after the full suite.
runner = (
    'set -u; darling="$1"; warmup="$2"; result_dir="$3"; '
    'runtime_log="$4"; cases_done="$5"; prefix_ready="$6"; '
    'closure_ready="$7"; shift 7; '
    '"$darling" exec "$warmup" >>"$runtime_log" 2>&1 || true; '
    'printf "ready\\n" >"$prefix_ready"; '
    'while [ ! -f "$closure_ready" ]; do '
    f"{COREUTILS}/bin/sleep 0.1; done; "
    'run_case() { case_name="$1"; target="$2"; shift 2; '
    'stdout="$result_dir/$case_name.stdout"; '
    'stderr="$result_dir/$case_name.stderr"; '
    'status_file="$result_dir/$case_name.status"; status=0; '
    '"$darling" exec "$target" "$@" '
    '>"$stdout" 2>"$stderr" || status=$?; '
    'printf "%s\\n" "$status" >"$status_file"; }; '
    + RUNNER_CASES
    + 'printf "done\\n" >"$cases_done"; '
    '"$darling" shutdown >>"$runtime_log" 2>&1 || true'
)
runner_arguments = [
    DARLING,
    DARLING_WARMUP,
    RESULT_DIR,
    RUNTIME_LOG,
    CASES_DONE,
    PREFIX_READY,
    CLOSURE_READY,
]

command = shlex.join(
    [
        f"{SYSTEMD}/bin/systemd-run",
        "--quiet",
        "--unit=aos-darling-runner",
        "--property=TimeoutStopSec=10s",
        "--uid=65534",
        "--gid=65534",
        "--setenv=HOME=/run/aos-darling-home",
        "--setenv=XDG_RUNTIME_DIR=/run/user/65534",
        "--setenv=DPREFIX=" + DPREFIX,
        f"{BASH}/bin/bash",
        "-c",
        runner,
        "aos-darling-runner",
    ]
    + runner_arguments
)
darwin.succeed(command)
darwin.wait_until_succeeds(
    "test -f " + shlex.quote(PREFIX_READY), timeout=30
)

# Explicit programs enter Darling through /Volumes/SystemRoot, but
# Mach-O load commands remain rooted at /nix/store inside the Darling
# prefix. Publish the same immutable payload closure at that namespace
# boundary after the prefix overlay exists. This preserves the exact
# install names under test instead of masking closure defects with
# DYLD_LIBRARY_PATH.
darwin.succeed(
    "set -eu\n"
    f"init_pid=$({COREUTILS}/bin/cat /run/aos-darling-state/prefix/.init.pid)\n"
    'test -n "$init_pid"\n'
    f'{UTIL_LINUX}/bin/nsenter -t "$init_pid" -m -- \\\n'
    f"  {BASH}/bin/bash -c '\n"
    "    set -eu\n"
    "    prefix=$1\n"
    "    payload=$2\n"
    f'    {COREUTILS}/bin/mkdir -p "$prefix/nix/store"\n'
    '    for source in "$payload"/nix/store/*; do\n'
    "      name=${source##*/}\n"
    '      target="$prefix/nix/store/$name"\n'
    '      if [ -e "$target" ]; then\n'
    '        echo "Darling closure target already exists: $target" >&2\n'
    "        exit 1\n"
    "      fi\n"
    f'      {COREUTILS}/bin/mkdir "$target"\n'
    f'      {UTIL_LINUX}/bin/mount --bind "$source" "$target"\n'
    f'      {UTIL_LINUX}/bin/mount -o remount,bind,ro "$target"\n'
    "    done\n"
    '  \' aos-darling-closure "/run/aos-darling-state/prefix" "/run/aos-darling-payload"\n'
    f"{COREUTILS}/bin/touch /run/aos-darling-state/result/closure.ready\n"
)
darwin.wait_until_succeeds(
    "test -f " + shlex.quote(CASES_DONE),
    timeout=RUNTIME_TIMEOUT,
)

# The wrapper requests Darling's normal shutdown. Stopping the scoped
# transient unit is a bounded fallback that also reaps launchd if the
# upstream shutdown command races the final emulated process.
stop_status, stop_stdout, stop_stderr = darwin.execute(
    f"{SYSTEMD}/bin/systemctl stop aos-darling-runner.service"
)
# A completed transient unit is garbage-collected before this fallback
# on the normal path. systemctl reports that benign state as exit 5.
assert stop_status in (0, 5), (stop_status, stop_stdout, stop_stderr)

runtime_log = text_output(
    darwin.succeed(
        f"{COREUTILS}/bin/cat " + shlex.quote(RUNTIME_LOG)
    )
)
results = []
for case in CASES:
    status = int(
        text_output(
            darwin.succeed(
                f"{COREUTILS}/bin/cat "
                + shlex.quote(result_path(case["name"], "status"))
            )
        ).strip()
    )
    stdout = text_output(
        darwin.succeed(
            f"{COREUTILS}/bin/cat "
            + shlex.quote(result_path(case["name"], "stdout"))
        )
    )
    stderr = text_output(
        darwin.succeed(
            f"{COREUTILS}/bin/cat "
            + shlex.quote(result_path(case["name"], "stderr"))
        )
    )
    result = {
        "schema_version": "aos.darling-vm-result/v1",
        "case": case["name"],
        "program": case["target"],
        "exit_code": status,
        "stdout": stdout,
        "stderr": stderr,
        "runtime_log": runtime_log,
    }
    print("DARLING_RESULT=" + json.dumps(result, sort_keys=True))
    results.append(result)

suite_result = {
    "schema_version": "aos.darling-vm-suite-result/v1",
    "name": SUITE_NAME,
    "cases": results,
    "runtime_log": runtime_log,
}
print("DARLING_SUITE_RESULT=" + json.dumps(suite_result, sort_keys=True))

for case, result in zip(CASES, results):
    assert result["exit_code"] == case["expectedExitCode"], result
    if case["expectedStdout"] is not None:
        assert result["stdout"] == case["expectedStdout"], result
    if case["expectedStderr"] is not None:
        assert result["stderr"] == case["expectedStderr"], result
