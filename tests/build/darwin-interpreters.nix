# Build-only validation for Linux-produced Darwin compiler and runtime tools.
{pkgs}: let
  buildSystem = pkgs.stdenv.buildPlatform.system;
  x86 = import ../.. {
    system = buildSystem;
    crossSystem = "x86_64-darwin";
  };
  arm = import ../.. {
    system = buildSystem;
    crossSystem = "aarch64-darwin";
  };
in
  pkgs.mkDerivation {
    pname = "darwin-interpreters-check";
    version = "0";
    src = null;
    buildDeps = [pkgs.llvm];

    phases = [
      {
        name = "verify";
        script =
          ''
            x86_llvm="${x86.pkgs.llvm}"
            x86_nodejs="${x86.pkgs.nodejs}"
            x86_perl="${x86.pkgs.perl}"
            x86_python3="${x86.pkgs.python3}"
            x86_python3_3_12="${x86.pkgs.python3-3_12}"
            arm_llvm="${arm.pkgs.llvm}"
            arm_nodejs="${arm.pkgs.nodejs}"
            arm_perl="${arm.pkgs.perl}"
            arm_python3="${arm.pkgs.python3}"
            arm_python3_3_12="${arm.pkgs.python3-3_12}"
          ''
          + builtins.readFile ./_darwin-interpreters-verify.sh;
      }
    ];
    passthru.x86.python3 = x86.pkgs.python3;
  }
