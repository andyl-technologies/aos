##! aos-network-ruleset-provider - checked nftables convergence handler
{
  lib,
  buildPackages,
  mkAosBazelFirstPartyPackage,
  nftables,
}: let
  version = "0.1.0";
in
  mkAosBazelFirstPartyPackage {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
      ];
      target = [];
      role = "public-package";
    };
    pname = "aos-network-ruleset-provider";
    packageName = "aos-activation-nftables";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-nftables:package";
    extraRuntimeEnv = {
      "nftables.env" = "AOS_NFT_EXECUTABLE=${nftables}/sbin/nft";
    };

    smokeTest = lib.qualification.commandProbe {
      primary = {
        input = "The local native handler version command.";
        operation = "Print the packaged version without accessing the host firewall.";
        expected = "The executable reports its package version.";
        files = {};
        artifacts = [];
        steps = [
          {
            argv = ["@out@/bin/aos-network-ruleset-provider" "--version"];
            exit_code = 0;
            stdout.exact = "aos-network-ruleset-provider ${version}\n";
            stderr.exact = "";
          }
        ];
      };
      badInput = {
        input = "An unsupported process action without an invocation.";
        operation = "Reject the action before dispatching any host operation.";
        expected = "The handler fails with no standard output.";
        files = {};
        artifacts = [];
        steps = [
          {
            argv = ["@out@/bin/aos-network-ruleset-provider" "invalid-action"];
            exit_code = 1;
            observes_rejection = true;
            stdout.exact = "";
          }
        ];
      };
    };

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [nftables];
    module = ./_aos-network-ruleset-provider;
    moduleDeps = [nftables];

    postInstall = ''
      test -x "$out/bin/aos-network-ruleset-provider"
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-network-ruleset-provider" \
          > "$TMPDIR/aos-network-ruleset-provider.interpreter" 2>/dev/null; then
        printf 'aos-network-ruleset-provider unexpectedly has ELF interpreter: '
        cat "$TMPDIR/aos-network-ruleset-provider.interpreter"
        exit 1
      fi
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      native-contract =
        builtins.deepSeq (import ./_aos-network-ruleset-provider/native-tests.nix {
          inherit lib;
          package = self;
        }) (testing.mkToolCheck {
          pname = "native-network-ruleset-contract";
          tool = self;
          command = "aos-network-ruleset-provider --version";
        });
    };

    meta = {
      description = "Checked nftables network-ruleset convergence provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-network-ruleset-provider";
    };
  }
