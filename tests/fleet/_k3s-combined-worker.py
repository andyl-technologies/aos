# Fleet test script extracted from tests/fleet/k3s-combined-worker.nix.
# Embedded via builtins.readFile after k3s-lifecycle.py, tool path exports,
# and _k3s-fleet-helpers.py.

bootstrap_k3s_cluster(
    combined,
    "k3s-combined",
    """{
  aos.apm.desiredPackages = [ "k3s-combined" ];
  k3s = {
    enable = true;
    token.name = "k3s-token";
    node = {
      name = "combined";
      ip = "192.168.50.10";
    };
    networking.flannelInterface = "eth0";
    integrations = {
      resourceGrants = [{
        contribution = "aos-contract";
        apiVersion = "v1";
        kind = "Namespace";
        name = "aos-runtime-addon-contract";
        namespace = null;
      }];
      resources.aos-contract = {
        apiVersion = "v1";
        kind = "Namespace";
        name = "aos-runtime-addon-contract";
        namespace = null;
        priority = 10;
        spec = {};
      };
    };
  };
}
""",
    worker,
    "k3s-worker",
    """{
  aos.apm.desiredPackages = [ "k3s-worker" ];
  k3s = {
    enable = true;
    serverUrl = "https://192.168.50.10:6443";
    token.name = "k3s-token";
    node = {
      name = "worker";
      ip = "192.168.50.11";
    };
    networking.flannelInterface = "eth0";
  };
}
""",
)

# ── Combined server active ──────────────────────────────────────
# `Type=notify` on combined waits for apiserver+kubelet+node-
# registration (not just apiserver, like the --disable-agent
# case in k3s-control-plane-worker.nix), so 240s gives the same
# slack we used there.
wait_unit_active(combined, "k3s.service", timeout=240)

combined.wait_until_succeeds(
    f"{K3S_PKG}/bin/kubectl --kubeconfig=/etc/rancher/k3s/k3s.yaml "
    "get namespace aos-runtime-addon-contract",
    timeout=120,
)

# ── Worker service active ───────────────────────────────────────
wait_unit_active(worker, "k3s.service", timeout=240)

assert_k3s_cluster(combined, f"{K3S_PKG}/bin/kubectl", ["combined", "worker"], combined_node="combined")
assert_k3s_default_addons(combined, f"{K3S_PKG}/bin/kubectl")
assert_k3s_addon_services(
    combined,
    f"{K3S_PKG}/bin/kubectl",
    f"{K3S_PKG}/share/k3s/aos-addon-images.json",
    "worker",
    "qualification-addon-services",
)

manifest_hash = worker.succeed(
    f"{COREUTILS_PKG}/bin/sha256sum {WORKLOAD_IMAGE}/manifest.json"
).split()[0]
for node_name, machine in (("combined", combined), ("worker", worker)):
    import_k3s_workload(
        machine,
        f"{K3S_PKG}/bin/ctr",
        f"{K3S_PKG}/bin/crictl",
        f"{WORKLOAD_IMAGE}/image.oci.tar",
        "aos.invalid/qualification@sha256:" + manifest_hash,
    )
    assert_k3s_workload(
        combined,
        f"{K3S_PKG}/bin/kubectl",
        "aos.invalid/qualification@sha256:" + manifest_hash,
        [f"{COREUTILS_PKG}/bin/printf", "k3s-workload-passed\n"],
        "k3s-workload-passed\n",
        node_name,
        "qualification-workload-" + node_name,
    )
