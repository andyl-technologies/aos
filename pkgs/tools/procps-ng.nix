##! procps-ng — Process monitoring utilities (ps, top, free, vmstat, etc.)
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  pkg-config,
  ncurses,
}: let
  version = "4.0.5";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "procps-ng";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "The Linux kernel.ostype sysctl key.";
        operation = "Read the value through procps-ng sysctl.";
        expected = "The kernel reports the exact operating-system type Linux.";
        argv = ["@out@/sbin/sysctl" "-n" "kernel.ostype"];
        stdout = "Linux\n";
        stderr = "";
      };
      badInput = {
        input = "A sysctl key absent from the kernel namespace.";
        operation = "Read the unknown key through procps-ng sysctl.";
        expected = "Sysctl rejects the key with status 1.";
        argv = ["@out@/sbin/sysctl" "qualification.key.does.not.exist"];
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://sourceforge.net/projects/procps-ng/files/Production/procps-ng-${version}.tar.xz"
      ];
      hash = "sha256-wubRk8x4+EzW3bcqr21capFi8EcOWZIJIFf1/1GFYvo=";
    };

    buildDeps = [pkg-config];
    runtimeDeps = [ncurses];
    propagatedDeps = [];

    dontDisableStatic = true;
    configureFlags = [
      "--disable-nls"
      "--disable-modern-top"
      "--disable-kill"
      "--without-systemd"
      "--with-ncurses"
    ];

    meta = {
      description = "Process monitoring utilities (ps, top, free, vmstat, etc.)";
      homepage = "https://gitlab.com/procps-ng/procps";
      license = "GPL-2.0-or-later";
    };
  }
