##! tini — Minimal container init process
{
  lib,
  mkCmakePackage,
  fetchurl,
}: let
  version = "0.19.0";
in
  mkCmakePackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "tini";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A child shell that prints one fixed line.";
        operation = "Run the child under Tini in subreaper mode.";
        expected = "Tini supervises the child and preserves its output and successful status.";
        argv = ["@out@/bin/tini" "-s" "--" "@bash@" "-c" "printf 'answer=42\\n'"];
        stdout = "answer=42\n";
        stderr = "";
      };
      badInput = {
        input = "An absolute child path that does not exist.";
        operation = "Ask Tini to spawn the missing child.";
        expected = "Tini reports the spawn failure through status 127.";
        argv = ["@out@/bin/tini" "-s" "--" "/qualification/missing-child"];
        exitCode = 127;
        stdout = "";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = ["https://github.com/krallin/tini/archive/refs/tags/v${version}.tar.gz"];
      hash = "sha256-D9NacDAFKs2fWJSNHZAP4eQy7jcQPFVhVUQIvaxrvw0=";
    };

    runtimeDeps = [];
    propagatedDeps = [];
    cmakeGenerator = "Ninja";
    # The upstream project predates CMake 4's minimum policy version.
    cmakeFlags = [
      "-DMINIMAL=OFF"
      "-DCMAKE_POLICY_VERSION_MINIMUM=3.5"
    ];

    postInstall = ''
      test -x "$out/bin/tini"
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-tini";
        tool = self;
        command = "tini --version";
      };
    };

    meta = {
      description = "Minimal init process for containers";
      homepage = "https://github.com/krallin/tini";
      license = "MIT";
      mainProgram = "tini";
    };
  }
