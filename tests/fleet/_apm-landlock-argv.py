"""Native service argv preservation fleet test."""

unit_name = "landlock-argv-test.main.service"

vm.wait_for_unit("aos-activate.service", timeout=300)
vm.wait_until_succeeds(
    f"systemctl is-active --quiet {unit_name}", timeout=120
)

fragment = vm.succeed(
    f"systemctl show -p FragmentPath --value {unit_name}"
).strip()
assert fragment == f"/etc/systemd/system/{unit_name}", fragment
unit = vm.succeed(f"cat {fragment}")
assert "aos-landlock" not in unit, unit

# The executable is the first ExecStart token, followed by each declared
# argument as one systemd-quoted word.
exec_start = [
    line for line in unit.splitlines() if line.startswith("ExecStart=")
]
assert len(exec_start) == 1, exec_start
executable, _, arguments = exec_start[0].removeprefix("ExecStart=").partition(" ")
assert executable.endswith('/bin/landlock-argv-test-recorder"'), exec_start
expected_arguments = (
    '"/var/lib/landlock-argv-test" "plain" "two words" "semi;colon" '
    '"quote\\"inner" "colon:value"'
)
assert arguments == expected_arguments, arguments

argv = vm.succeed("cat /var/lib/landlock-argv-test/argv")
expected = (
    "argc=5\n"
    "arg1=<plain>\n"
    "arg2=<two words>\n"
    "arg3=<semi;colon>\n"
    "arg4=<quote\"inner>\n"
    "arg5=<colon:value>\n"
)
assert argv == expected, argv
