##! Exercises module sharing through the production helper and archive transport.
{
  pkgs,
  lib,
  ...
}:
pkgs.mkDerivation {
  pname = "initrd-module-hardlinks-check";
  version = "1";
  src = null;
  buildDeps = [pkgs.bash pkgs.coreutils pkgs.diffutils pkgs.findutils pkgs.cpio pkgs.libarchive pkgs.python3];
  outputChecks.out = {};
  phases = [
    {
      name = "check";
      script =
        ''
          BASH=${lib.escapeShellArg "${pkgs.bash}/bin/bash"}
          SHARE_KERNEL_MODULES=${lib.escapeShellArg "${../../pkgs/system/_systemd-abilities/platform/share-kernel-modules.sh}"}
          CMP=${lib.escapeShellArg "${pkgs.diffutils}/bin/cmp"}
          CPIO=${lib.escapeShellArg "${pkgs.cpio}/bin/cpio"}
          BSDTAR=${lib.escapeShellArg "${pkgs.libarchive}/bin/bsdtar"}
          PYTHON3=${lib.escapeShellArg "${pkgs.python3}/bin/python3"}
          VERIFY_HARDLINKS_PY=${lib.escapeShellArg "${./_initrd-module-hardlinks.py}"}
        ''
        + builtins.readFile ./_initrd-module-hardlinks.sh;
    }
  ];
}
