"""Native Hub OCI production qualification fleet test entrypoint."""

import sys

if HUB_OCI_LIB not in sys.path:
    sys.path.insert(0, HUB_OCI_LIB)

from bootstrap_and_publish import run_bootstrap_and_publish
from distribution_and_runtime import run_distribution_and_runtime
from gc_and_deletion import run_gc_and_deletion
from helpers import HubOciContext

ctx = HubOciContext(
    hub=hub,
    publisher=publisher,
    consumer=consumer,
    AOS_PKG=AOS_PKG,
    AOS_VERSION=AOS_VERSION,
    APR_PKG=APR_PKG,
    AOS_HUB_PKG=AOS_HUB_PKG,
    CONTAINERD_PKG=CONTAINERD_PKG,
    COREUTILS_PKG=COREUTILS_PKG,
    CURL_PKG=CURL_PKG,
    GAWK_PKG=GAWK_PKG,
    GIT_PKG=GIT_PKG,
    GREP_PKG=GREP_PKG,
    JQ_PKG=JQ_PKG,
    NERDCTL_PKG=NERDCTL_PKG,
    NERDCTL=NERDCTL,
    NIX_PKG=NIX_PKG,
    OPENSSH_PKG=OPENSSH_PKG,
    PYTHON3_PKG=PYTHON3_PKG,
    RUNC_PKG=RUNC_PKG,
    SQLITE_PKG=SQLITE_PKG,
    SYSTEMD_PKG=SYSTEMD_PKG,
    UTIL_LINUX_PKG=UTIL_LINUX_PKG,
    PUBLICATION_INPUTS_BASENAME=PUBLICATION_INPUTS_BASENAME,
    PROBE_PUBLIC_KEY=PROBE_PUBLIC_KEY,
    FIXTURE_TOOL_CLOSURE_INFO=FIXTURE_TOOL_CLOSURE_INFO,
    FIXTURE_TOOL_PROJECT=FIXTURE_TOOL_PROJECT,
    FIXTURE_TOOL=FIXTURE_TOOL,
    FIXTURES_SETUP_PREAMBLE=FIXTURES_SETUP_PREAMBLE,
)

state = run_bootstrap_and_publish(ctx)
state = run_distribution_and_runtime(ctx, state)
run_gc_and_deletion(ctx, state)
