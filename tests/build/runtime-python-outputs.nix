##! Preserves Python integrations without retaining their interpreter in boot tools.
{pkgs}: let
  stubName =
    if pkgs.stdenv.hostPlatform.isx86_64
    then "linuxx64.efi.stub"
    else if pkgs.stdenv.hostPlatform.isAarch64
    then "linuxaa64.efi.stub"
    else throw "runtime Python output checks require a supported Linux architecture";
in
  pkgs.mkDerivation {
    pname = "runtime-python-outputs-check";
    version = "0";
    src = null;
    outputChecks = {};
    buildDeps = [pkgs.coreutils pkgs.binutils pkgs.jq pkgs.python3];
    exportReferencesGraph.runtime = [pkgs.systemd pkgs.util-linux pkgs.libcap-ng];
    phases = [
      {
        name = "check";
        script =
          ''
            PYTHON_SITE_PACKAGES=${pkgs.lib.escapeShellArg "${pkgs.util-linux.python}/lib/python3.14/site-packages:${pkgs.libcap-ng.python}/lib/python3.14/site-packages"}
            PYTHON3=${pkgs.lib.escapeShellArg "${pkgs.python3}/bin/python3"}
            BOOT_STUB=${pkgs.lib.escapeShellArg "${pkgs.systemd}/lib/systemd/boot/efi/${stubName}"}
            SYSTEMD_TOOLS=${pkgs.lib.escapeShellArg "${pkgs.systemd.tools}"}
            LINUX_VERSION=${pkgs.lib.escapeShellArg pkgs.linux.version}
            LINUX_IMAGE=${pkgs.lib.escapeShellArg "${pkgs.linux}/boot/vmlinuz-${pkgs.linux.version}"}
          ''
          + builtins.readFile ./_runtime-python-outputs.sh;
      }
    ];
  }
