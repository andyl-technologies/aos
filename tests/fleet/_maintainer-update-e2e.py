# Fleet test script extracted from tests/fleet/maintainer-update-e2e.nix.
# Embedded via builtins.readFile after _guest_fs_common.py and fixture and tool path exports.

import json
import shlex
import textwrap

AOS = TOOLS + "/bin/aos"
CURL = TOOLS + "/bin/curl"
CURL_CA = CURL + " --cacert /etc/ssl/certs/ca-certificates.crt"
FINDMNT = TOOLS + "/bin/findmnt"
GIT = TOOLS + "/bin/git"
JQ = TOOLS + "/bin/jq"
NIX = TOOLS + "/bin/nix --extra-experimental-features nix-command"
REPOSITORY = "/var/lib/aos-maintainer/repository"
STATE = "/var/lib/aos-maintainer/state"
HOME = "/var/lib/aos-maintainer/home"


hub.wait_for_unit("multi-user.target", timeout=240)
maintainer.wait_for_unit("multi-user.target", timeout=240)
hub.succeed(textwrap.dedent("""
    set -eu
    systemctl is-active --quiet aos-hub.service
    systemctl start maintainer-upstream-edge.service
    systemctl is-active --quiet maintainer-upstream-edge.service
"""))

# The dedicated tool and repository roots are absent before the 9p
# import. The guest mounts the host store read-only, exposes the
# registered tool closure and opaque package records at canonical paths,
# and never builds those inputs.
maintainer.fail(f"{NIX_STORE} --check-validity {TOOLS}")
maintainer.fail(f"{NIX_STORE} --check-validity {FIXTURE_REPOSITORY}")
maintainer.fail(f"test -e {PACKAGE_DERIVATION}")
maintainer.fail(f"test -e {SOURCE_DERIVATION}")
maintainer.succeed(textwrap.dedent(f"""
    set -eu
    export NIX_REMOTE=local
    mkdir -p /run/aos-host-store
    {MOUNT} -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,ro \\
      aos-host-store /run/aos-host-store
    closure=/run/aos-host-store/$(basename {CLOSURE_INFO})
    test -r "$closure/registration"
    while IFS= read -r store_path; do
      if test ! -e "$store_path"; then
        source_path="/run/aos-host-store/$(basename "$store_path")"
        if test -L "$source_path"; then
          ln -s "$(readlink "$source_path")" "$store_path"
        elif test -d "$source_path"; then
          mkdir "$store_path"
          {MOUNT} --bind "$source_path" "$store_path"
        elif test -f "$source_path"; then
          touch "$store_path"
          {MOUNT} --bind "$source_path" "$store_path"
        else
          printf 'unsupported fixture store object: %s\n' "$source_path" >&2
          exit 1
        fi
      fi
    done < "$closure/store-paths"
    {NIX_STORE} --load-db < "$closure/registration"

    : > /tmp/derivation-registration
    register_derivation() {{
      derivation="$1"
      record="$2"
      test -f "$record"
      {COREUTILS_PKG}/bin/base64 -d "$record" > "$derivation"
      nar_file="/tmp/$(basename "$derivation").nar"
      {NIX_STORE} --dump "$derivation" > "$nar_file"
      nar_hash="$({COREUTILS_PKG}/bin/sha256sum "$nar_file" | {COREUTILS_PKG}/bin/cut -d' ' -f1)"
      nar_size="$({COREUTILS_PKG}/bin/wc -c < "$nar_file")"
      rm -f "$nar_file"
      printf '%s\n%s\n%s\n\n0\n' \
        "$derivation" \
        "$nar_hash" \
        "$nar_size" \
        >> /tmp/derivation-registration
    }}
    register_derivation {SOURCE_DERIVATION} {SOURCE_DERIVATION_RECORD}
    register_derivation {PACKAGE_DERIVATION} {PACKAGE_DERIVATION_RECORD}
    {NIX_STORE} --load-db < /tmp/derivation-registration

    printf '%s\n' \
      'experimental-features = nix-command' \
      'sandbox = true' \
      'build-users-group =' > /tmp/maintainer-nix.conf
    {MOUNT} --bind /tmp/maintainer-nix.conf /etc/nix/nix.conf
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    NIX_CONFIG= {NIX_DAEMON} > /tmp/maintainer-nix-daemon.log 2>&1 &
    attempt=0
    while ! NIX_CONFIG= NIX_REMOTE=daemon {NIX} store ping > /dev/null 2>&1; do
      attempt=$((attempt + 1))
      if test "$attempt" -ge 100; then
        cat /tmp/maintainer-nix-daemon.log >&2
        exit 1
      fi
      {SLEEP} 0.1
    done

    {NIX_STORE} --check-validity {TOOLS}
    {NIX_STORE} --check-validity {FIXTURE_REPOSITORY}
    {NIX_STORE} --check-validity {PACKAGE_DERIVATION}
    {NIX_STORE} --check-validity {SOURCE_DERIVATION}
    {NIX} derivation show {PACKAGE_DERIVATION} > /tmp/package-derivation.json
    {NIX} derivation show {SOURCE_DERIVATION} > /tmp/source-derivation.json
    {JQ} -e --arg path {shlex.quote(PACKAGE_DERIVATION)} \
      --arg key "$(basename {PACKAGE_DERIVATION})" \
      '(.derivations[$key] // .[$path]) | type == "object"' \
      /tmp/package-derivation.json > /dev/null
    {JQ} -e --arg path {shlex.quote(SOURCE_DERIVATION)} \
      --arg key "$(basename {SOURCE_DERIVATION})" \
      '(.derivations[$key] // .[$path]) | type == "object"' \
      /tmp/source-derivation.json > /dev/null
    {FINDMNT} -rn -t 9p -o OPTIONS /run/aos-host-store | grep -qw ro
    ! touch {TOOLS}/host-store-write-must-fail
"""), timeout=240)

# Both deterministic upstream discovery and candidate source retrieval
# cross the TLS edge. The source route itself is served by the native Hub.
maintainer.succeed(
    f"{CURL_CA} -fsS https://aos.andyl.org/-/health | grep -q ok"
)
maintainer.succeed(
    f"{CURL_CA} -fsS 'https://aos.andyl.org/repos/andyl-technologies/maintain-fixture/tags?per_page=100&page=1' "
    "| grep -q 'v1.1.0'"
)
maintainer.succeed(
    f"{CURL_CA} -fsS https://aos.andyl.org/_assets/style.css -o /tmp/maintainer-style.css; "
    f"test \"$({NIX} hash file --sri /tmp/maintainer-style.css)\" = "
    f"{shlex.quote(EXPECTED_SOURCE_HASH)}"
)

maintainer.succeed(textwrap.dedent(f"""
    set -eu
    mkdir -p {REPOSITORY} {STATE} {HOME}
    cp -R {FIXTURE_REPOSITORY}/. {REPOSITORY}/
    chmod -R u+w {REPOSITORY}
    {GIT} -C {REPOSITORY} init -b main
    {GIT} -C {REPOSITORY} config user.name 'Fleet Maintainer'
    {GIT} -C {REPOSITORY} config user.email maintainer@example.test
    {GIT} -C {REPOSITORY} config aos.branchPrefix maintainer/
    {GIT} -C {REPOSITORY} remote add origin \
      https://github.com/andyl-technologies/maintain-fixture
    {GIT} -C {REPOSITORY} add --all
    {GIT} -C {REPOSITORY} commit -m 'seed stale package fixture'
    {GIT} -C {REPOSITORY} update-ref refs/remotes/origin/main HEAD
    {GIT} -C {REPOSITORY} symbolic-ref \
      refs/remotes/origin/HEAD refs/remotes/origin/main
    test -z "$({GIT} -C {REPOSITORY} status --porcelain)"
    {NIX} config show sandbox | grep -qx true
"""), timeout=180)


def invoke(arguments, expected="success", timeout=600):
    """Run one machine-readable maintainer command in the guest."""
    command = textwrap.dedent(f"""
        set -eu
        cd {REPOSITORY}
        export HOME={HOME}
        export USER=maintainer
        export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
        export NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
        export NIX_CONFIG='experimental-features = nix-command'
        export NIX_REMOTE=daemon
        export GITHUB_API_URL=https://aos.andyl.org
        export PATH={TOOLS}/bin:$PATH
        {AOS} maintain --state-dir {STATE} --json {arguments}
    """)
    status, stdout, stderr = maintainer.execute(command, timeout=timeout)
    try:
        result = json.loads(stdout)
    except json.JSONDecodeError as error:
        raise AssertionError((arguments, status, stdout, stderr)) from error
    assert result["schemaVersion"] == "aos.maintain.cli/v2", result
    if result["disposition"] != expected:
        failure_report = None
        run_id = result.get("runId")
        if run_id:
            _, inspect_out, inspect_err = maintainer.execute(textwrap.dedent(f"""
                cd {REPOSITORY}
                export HOME={HOME}
                export USER=maintainer
                export PATH={TOOLS}/bin:$PATH
                {AOS} maintain --state-dir {STATE} --json inspect {shlex.quote(run_id)} --failure
            """), timeout=60)
            failure_report = (inspect_out, inspect_err)
        raise AssertionError((arguments, result, stderr, failure_report))
    assert result["exitCode"] == status, (arguments, result, stderr)
    return result


def primary(result, name):
    """Return one named primary value from a maintainer completion."""
    matches = [
        value["value"]
        for value in result["primaryValues"]
        if value["name"] == name
    ]
    assert len(matches) == 1, (name, result)
    return matches[0]


inventory = invoke("inventory --check", timeout=240)
assert inventory["data"]["values"]["unitCount"] == "1", inventory
assert inventory["data"]["values"]["fixedOutputsAudited"] == "1", inventory

scan = invoke("scan", timeout=240)
discovered = scan["data"]["discovery"]["units"]
assert len(discovered) == 1, scan
assert discovered[0]["decision"] == "update-available", discovered[0]
component = discovered[0]["components"][0]
assert component["decision"] == "update-available", component
assert component["selected"]["comparisonVersion"] == "1.1.0", component

plan = invoke("plan maintain-fixture-1")
plan_id = primary(plan, "planId")
plan_digest = plan["nextActions"][0]["boundContext"]
assert plan["data"]["plan"]["quickGates"], plan
assert plan["data"]["plan"]["finalGates"], plan

started = invoke(
    "run --plan " + shlex.quote(plan_id)
    + " --confirm-plan " + shlex.quote(plan_digest)
    + " --until worktree-ready",
    timeout=240,
)
run_id = primary(started, "runId")
assert started["data"]["run"]["state"] == "worktree-ready", started

resumed = invoke(
    "resume " + shlex.quote(run_id) + " --until quick-gated",
    timeout=900,
)
assert resumed["data"]["run"]["state"] == "quick-gated", resumed
assert resumed["data"]["values"]["resumedFrom"] == "worktree-ready", resumed
worktree = resumed["data"]["run"]["worktree"]

diff = invoke("diff " + shlex.quote(run_id))
patch = diff["data"]["patch"]
assert 'currentVersion = "1.1.0";' in patch, patch
assert 'upstreamId = "v1.1.0";' in patch, patch
assert EXPECTED_SOURCE_HASH in patch, patch

acceptance = invoke("accept " + shlex.quote(run_id), "action-required")
candidate_digest = acceptance["nextActions"][0]["boundContext"]
accepted = invoke(
    "accept " + shlex.quote(run_id)
    + " --confirm " + shlex.quote(candidate_digest)
)
assert accepted["data"]["run"]["state"] == "candidate-accepted", accepted

commit_preview = invoke("commit " + shlex.quote(run_id), "action-required")
assert commit_preview["nextActions"][0]["effectClass"] == "human-decision"
committed = invoke(
    "commit " + shlex.quote(run_id)
    + " --confirm " + shlex.quote(run_id)
)
assert committed["data"]["run"]["state"] == "committed", committed

final = invoke("test " + shlex.quote(run_id) + " --final", timeout=900)
assert final["data"]["run"]["state"] == "final-gated", final
final_inspection = invoke("inspect " + shlex.quote(run_id))
final_gates = [
    execution
    for execution in final_inspection["data"]["gateResults"]
    if execution["phase"] == "final"
]
assert len(final_gates) == 1, final_inspection
assert all(
    gate["outcome"] == "success"
    for gate in final_gates[0]["results"]
), final_inspection

materialization_paths = maintainer.succeed(
    "find " + shlex.quote(STATE) + " -path '*/attempts/0/materialization.json'"
).splitlines()
assert len(materialization_paths) == 1, materialization_paths
materialization = guest_read_json(maintainer, materialization_paths[0])
assert materialization["sources"][0]["finalUrl"] == \
    "https://aos.andyl.org/_assets/style.css", materialization
assert materialization["confinement"]["nixSandboxVerified"], materialization
assert final_inspection["data"]["run"]["attempt"] == 0, final_inspection

prepared = invoke("prepare-pr " + shlex.quote(run_id))
gate_results_digest = primary(prepared, "gateResultsDigest")
assert prepared["data"]["run"]["state"] == "ready-for-pr", prepared
assert "evidence" not in prepared["data"], prepared
draft = prepared["data"]["pullRequest"]
assert draft["baseBranch"] == "main", draft
assert draft["branch"].startswith("maintainer/upgrade-"), draft
assert len(draft["head"]) == 40, draft
assert draft["gateResultsDigest"] == gate_results_digest, draft
assert "maintain-fixture-1" in draft["title"], draft

# Cleaning a ready-for-pr run must fail closed so publish-pr still has
# its verified worktree.
blocked_clean = invoke(
    "clean " + shlex.quote(run_id) + " --confirm " + shlex.quote(run_id),
    "action-required",
)
assert blocked_clean["data"]["run"]["worktreeCleaned"] is False, blocked_clean
maintainer.succeed(f"test -d {shlex.quote(worktree)}")

# Repeating preparation re-verifies the same records without a new
# transition and renders the identical draft.
reprepared = invoke("prepare-pr " + shlex.quote(run_id))
assert reprepared["data"]["pullRequest"] == draft, reprepared

inspected = invoke("inspect " + shlex.quote(run_id))
assert inspected["data"]["run"]["state"] == "ready-for-pr", inspected
active = invoke("status --active")
assert len(active["data"]["runs"]) == 1, active
assert active["data"]["runs"][0]["runId"] == run_id, active
assert active["data"]["runs"][0]["state"] == "ready-for-pr", active

maintainer.succeed(textwrap.dedent(f"""
    set -eu
    {GIT} -C {shlex.quote(worktree)} log -1 --format=%s \
      | grep -qx 'pkg: update maintain-fixture-1 to 1.1.0'
    test -z "$({GIT} -C {shlex.quote(worktree)} status --porcelain)"
    grep -q 'currentVersion = "1.1.0";' \
      {shlex.quote(worktree)}/pkgs/maintain-fixture.nix
    find {STATE} -type f -name journal.jsonl -exec \
      grep -q 'execute-final-gates' {{}} \\;
"""))
