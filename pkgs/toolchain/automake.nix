##! GNU Automake — generates Makefile.in from Makefile.am templates
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  autoconf,
  perl,
  bash,
}: let
  version = "1.18.1";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "automake";
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "Automake accepts the declarations and emits Makefile.in.";
        "files" = {
          "Makefile.am" = "bin_PROGRAMS = probe\nprobe_SOURCES = probe.c\n";
          "configure.ac" = "AC_INIT([aos-probe], [1.0])\nAM_INIT_AUTOMAKE([foreign])\nAC_PROG_CC\nAC_CONFIG_FILES([Makefile])\nAC_OUTPUT\n";
          "probe.c" = "int main(void) { return 0; }\n";
        };
        "input" = "A minimal foreign Automake project containing one C program.";
        "operation" = "Generate Makefile.in and required helper scripts with automake.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/aclocal"
              "--system-acdir=@out@/share/aclocal"
            ];
            "exit_code" = 0;
          }
          {
            "argv" = [
              "@out@/bin/automake"
              "--add-missing"
              "--foreign"
            ];
            "exit_code" = 0;
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "Automake rejects the invalid syntax with status 1.";
        "files" = {
          "Makefile.am" = "this is not automake syntax\n";
          "configure.ac" = "AC_INIT([aos-probe], [1.0])\nAM_INIT_AUTOMAKE([foreign])\nAC_CONFIG_FILES([Makefile])\nAC_OUTPUT\n";
        };
        "input" = "A Makefile.am containing text that is not an assignment or rule.";
        "operation" = "Generate Makefile.in from the malformed declaration.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/automake"
              "--add-missing"
              "--foreign"
            ];
            "exit_code" = 1;
            "observes_rejection" = true;
            "stdout" = {
              "exact" = "";
            };
          }
        ];
      };
    };

    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://mirrors.kernel.org/gnu/automake/automake-${version}.tar.xz"
      ];
      hash = "sha256-FoqjYyeDUbia9WaERI9SWlvOUHnQtoQr2RD90/FkaIc=";
    };

    # Automake invokes both Autoconf and Perl during its build.  Build-dep
    # splicing selects their native outputs while the installed cross scripts
    # retain the corresponding target runtimes below.
    buildDeps = [
      autoconf
      perl
      bash
    ];
    runtimeDeps = [
      autoconf
      perl
      bash
    ];
    propagatedDeps = [];

    dontDisableStatic = true;

    postInstall = ''
      retarget_tool_root() {
        nativeTool=$(command -v "$1")
        nativeRoot=$(dirname "$(dirname "$nativeTool")")
        targetRoot=$2
        [ "$nativeRoot" = "$targetRoot" ] && return
        # grep's no-match status is expected when the installed files
        # do not embed a particular native tool. Keep pipefail active
        # so a real sed/xargs failure still aborts the phase.
        (grep -IrlZ -F "$nativeRoot" "$out" 2>/dev/null || true) \
          | xargs -0 -r sed -i "s|$nativeRoot|$targetRoot|g"
      }

      # Upstream defaults are bare command names. Resolve the matching
      # Autoconf tools while keeping the documented environment overrides.
      sed -i "s|'autom4te'|'${autoconf}/bin/autom4te'|g" "$out/bin/aclocal-1.18"
      sed -i "s|'autoconf'|'${autoconf}/bin/autoconf'|g" "$out/bin/automake-1.18"

      retarget_tool_root autoconf ${autoconf}
      retarget_tool_root perl ${perl}

      nativeBashRoot=$(dirname "$(dirname "$CONFIG_SHELL")")
      (grep -IrlZ -F "$nativeBashRoot" "$out" 2>/dev/null || true) \
        | xargs -0 -r sed -i "s|$nativeBashRoot|${bash}|g"
    '';

    meta = {
      description = "GNU Automake — generates Makefile.in from Makefile.am templates";
      homepage = "https://www.gnu.org/software/automake/";
      license = "GPL-2.0-or-later";
    };
  }
