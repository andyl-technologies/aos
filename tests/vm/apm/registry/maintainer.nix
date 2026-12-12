# Registry VM checks for maintainer workflows.
{
  testing,
  pkgs,
  fixtures,
  maintainerWorkflowDeps,
  setupNixPublishEnv,
  maintRunnerDepTool,
  maintRunnerTool,
}: {
  # -------------------------------------------------------------------------
  # registry-maintainer-workflow — Real release, cache, install, execute
  # -------------------------------------------------------------------------
  registry-maintainer-workflow = testing.mkVMTest {
    name = "apm-registry-maintainer-workflow";
    rootfsDeps =
      maintainerWorkflowDeps
      ++ [
        pkgs.jq
        maintRunnerDepTool
        maintRunnerTool
      ];
    memory = 2048;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        GIT_STORE="${pkgs.git}"
        CURL_STORE="${pkgs.curl}"
        RUNNER_STORE="${maintRunnerTool}"
        RUNNER_DEP_STORE="${maintRunnerDepTool}"
        JQ="${pkgs.jq}/bin/jq"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_maintainer/_publish-and-cache.bash
      + "\n"
      + builtins.readFile ./_maintainer/_dirty-and-release.bash
      + "\n"
      + builtins.readFile ./_maintainer/_consumer-install.bash;
  };
}
