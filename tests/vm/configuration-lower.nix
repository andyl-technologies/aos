##! Exercises native lower updates, image tombstones, and retained user changes.
{
  testing,
  pkgs,
}: let
  bootstrapScript = builtins.path {
    path = ../../pkgs/boot/_aos-boot-preparations/run-etc-setup.sh;
    name = "run-etc-setup.sh";
  };
in
  testing.mkVMTest {
    name = "native-configuration-lower";
    memory = 1024;
    rootfsDeps = [pkgs.aos-configuration-lower pkgs.python3 pkgs.erofs-utils pkgs.util-linux pkgs.coreutils bootstrapScript];
    testScript =
      ''
        export AOS_CONFIGURATION_LOWER="${pkgs.aos-configuration-lower}"
        export UTIL_LINUX="${pkgs.util-linux}"
        COREUTILS="${pkgs.coreutils}"
        BASH_BIN="${pkgs.bash}/bin/bash"
        BOOTSTRAP_SCRIPT="${bootstrapScript}"
        MKFS_EROFS="${pkgs.erofs-utils}/bin/mkfs.erofs"
        PYTHON3="${pkgs.python3}/bin/python3"
      ''
      + builtins.readFile ./_configuration-lower.bash;
  }
