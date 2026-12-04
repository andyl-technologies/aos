##! kubectl — Kubernetes command-line tool
{
  lib,
  mkGoPackage,
  kubeSource,
}:
mkGoPackage {
  platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
  pname = "kubectl";
  smokeTest = lib.qualification.singleCommandProbe {
    primary = {
      input = "A ConfigMap named qualification with the literal answer=42.";
      operation = "Construct the object locally through kubectl's client-side dry run.";
      expected = "Kubectl prints the created ConfigMap resource name without contacting a cluster.";
      argv = [
        "@out@/bin/kubectl"
        "create"
        "configmap"
        "qualification"
        "--from-literal=answer=42"
        "--dry-run=client"
        "-o"
        "name"
      ];
      stdout = "configmap/qualification\n";
      stderr = "";
    };
    badInput = {
      input = "Two literal values with the same ConfigMap key.";
      operation = "Construct the conflicting object through kubectl's client-side dry run.";
      expected = "Kubectl rejects the duplicate data key with status 1.";
      argv = [
        "@out@/bin/kubectl"
        "create"
        "configmap"
        "qualification"
        "--from-literal=answer=42"
        "--from-literal=answer=43"
        "--dry-run=client"
        "-o"
        "name"
      ];
      stdout = "";
    };
  };

  inherit (kubeSource) src;
  # Kubernetes CLI removal follows deprecation windows, not major versions.
  # https://kubernetes.io/docs/reference/deprecation-policy/
  version = "=${kubeSource.version}";

  goPackage = "./cmd/kubectl";
  goOutput = "kubectl";
  ldflags = "-s -w -X k8s.io/component-base/version.gitVersion=v${kubeSource.version}";
  doCheck = false;

  checks = {
    testing,
    self,
    pkgs,
  }: {
    version = testing.mkToolCheck {
      pname = "tool-kubectl";
      tool = self;
      command = "kubectl version --client 2>&1";
    };
  };

  meta = {
    description = "kubectl — Kubernetes command-line interface";
    homepage = "https://kubernetes.io";
    license = "Apache-2.0";
  };
}
