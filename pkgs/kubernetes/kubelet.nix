##! kubelet — Kubernetes node agent
{
  lib,
  mkGoPackage,
  kubeSource,
  service-management,
  kmod,
  nftables,
}:
mkGoPackage {
  platformSupport = lib.packagePlatform.presets.linuxPublic;
  pname = "kubelet";
  smokeTest = lib.qualification.pythonScriptProbe {
    primary = {
      input = "A request for Kubelet's Bash completion program.";
      operation = "Generate the completion program without starting the node agent.";
      expected = "Kubelet returns a Bash function wired to its completion endpoint.";
      script = "import subprocess\nresult = subprocess.run([\"@out@/bin/kubelet\", \"completion\", \"bash\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"__start_kubelet\" in result.stdout and \"complete -o default\" in result.stdout, (result.returncode, result.stdout, result.stderr)\nprint(\"kubelet operation passed\")\n";
      stdout = "kubelet operation passed\n";
    };
    badInput = {
      input = "A Kubelet invocation naming an unknown top-level command.";
      operation = "Parse the unsupported command without starting the node agent.";
      expected = "Kubelet rejects the unknown command.";
      script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/kubelet\", \"aos-invalid-command\"], capture_output=True, text=True)\nassert result.returncode != 0, (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"kubelet rejected invalid input\\n\")\nraise SystemExit(7)\n";
      stderr = "kubelet rejected invalid input\n";
    };
  };

  inherit (kubeSource) src;
  # Kubernetes CLI removal follows deprecation windows, not major versions.
  # https://kubernetes.io/docs/reference/deprecation-policy/
  version = "=${kubeSource.version}";

  goPackage = "./cmd/kubelet";
  goOutput = "kubelet";
  ldflags = "-s -w -X k8s.io/component-base/version.gitVersion=v${kubeSource.version}";
  doCheck = false;
  module = ./_kubelet-config;
  moduleDeps = [service-management kmod nftables];

  checks = {
    testing,
    self,
    ...
  }: {
    version = testing.mkToolCheck {
      pname = "tool-kubelet";
      tool = self;
      command = "kubelet --version";
    };
  };

  meta = {
    description = "kubelet — Kubernetes node agent that manages pods";
    homepage = "https://kubernetes.io";
    license = "Apache-2.0";
  };
}
