##! iproute2 — Linux networking utilities
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  pkg-config,
  libmnl,
  bison,
  flex,
}: let
  version = "7.2.0";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "iproute2";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "A socket query filtered by both source port 1 and destination port 2.";
        operation = "Parse and execute the filter through ss without printing headers.";
        expected = "Ss accepts the compound port filter and completes the local socket query.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/sbin/ss\", \"-H\", \"sport = :1 and dport = :2\"], capture_output=True, text=True)\nassert result.returncode == 0, (result.returncode, result.stdout, result.stderr)\nprint(\"iproute2 operation passed\")\n";
        stdout = "iproute2 operation passed\n";
      };
      badInput = {
        input = "A socket filter containing an invalid address prefix.";
        operation = "Parse the malformed destination predicate.";
        expected = "Ss rejects the malformed address predicate.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/sbin/ss\", \"-H\", \"dst\", \"qualification\"], capture_output=True, text=True)\nassert result.returncode != 0 and \"cannot parse\" in result.stderr.lower(), (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"iproute2 rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "iproute2 rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://mirrors.kernel.org/pub/linux/utils/net/iproute2/iproute2-${version}.tar.xz"
      ];
      hash = "sha256-TC+hJMLPCv18o00e6sumugSKVvY3Tiqrk9r729TuqcA=";
    };

    buildDeps = [
      gnumake
      pkg-config
      bison
      flex
    ];
    runtimeDeps = [libmnl];
    propagatedDeps = [];

    # iproute2's netlink code uses [0]/[1] trailing-array idioms that
    # -fstrict-flex-arrays=3 narrows to a fixed size, so _FORTIFY_SOURCE
    # aborts `ss` at runtime ("buffer overflow detected"). Step this package
    # down to strict-flex-arrays=1 (nixpkgs' default level) — fortify3 stays on.
    hardeningDisable = ["strictflexarrays3"];
    hardeningEnable = ["strictflexarrays1"];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd iproute2-${version}
        '';
      }
      {
        name = "configure";
        script = ''
          ./configure --prefix=$out
        '';
      }
      {
        name = "build";
        script = ''
          make PREFIX=$out SBINDIR=$out/sbin -j$NIX_BUILD_CORES
        '';
      }
      {
        name = "install";
        script = ''
          make install PREFIX=$out SBINDIR=$out/sbin
        '';
      }
    ];

    meta = {
      description = "iproute2 — Linux networking and traffic control utilities";
      homepage = "https://wiki.linuxfoundation.org/networking/iproute2";
      license = "GPL-2.0-or-later";
    };

    checks = {
      testing,
      self,
      pkgs,
    }: {
      version = testing.mkToolCheck {
        pname = "tool-iproute2";
        tool = self;
        command = "ip -V 2>&1";
      };
    };
  }
