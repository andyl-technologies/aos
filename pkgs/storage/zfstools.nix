##! zfstools — Scheduled ZFS snapshot management utilities
{
  lib,
  mkDerivation,
  fetchurl,
  stdenv,
  ruby,
  zfs,
  coreutils,
  grep,
  mariadb,
  postgresql,
  service-management,
  storage-interface,
}: let
  version = "0.3.6";
  runtimePath = "${zfs}/bin:${zfs}/sbin:${coreutils}/bin:${mariadb}/bin:${postgresql}/bin";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "zfstools";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "An invocation without a snapshot interval or retention count.";
        operation = "Request the zfs-auto-snapshot usage contract without accessing a pool.";
        expected = "Zfs-auto-snapshot prints its interval, retention, dry-run, pool, and UTC controls.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/zfs-auto-snapshot\"], capture_output=True, text=True)\nassert result.returncode == 0 and result.stdout.startswith(\"Usage:\") and \"INTERVAL\" in result.stdout and \"KEEP\" in result.stdout\nprint(\"zfstools operation passed\")\n";
        stdout = "zfstools operation passed\n";
      };
      badInput = {
        input = "An option outside zfs-auto-snapshot's supported switch set.";
        operation = "Parse the unsupported option before accessing any ZFS pool.";
        expected = "Zfs-auto-snapshot rejects the unknown option.";
        script = "import sys\nimport subprocess\nresult = subprocess.run([\"@out@/bin/zfs-auto-snapshot\", \"--qualification-invalid\"], capture_output=True, text=True)\nassert result.returncode != 0 and \"unrecognized option\" in result.stderr\n\nsys.stderr.write(\"zfstools rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "zfstools rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = ["https://github.com/bdrewery/zfstools/archive/refs/tags/v${version}.tar.gz"];
      hash = "sha256-BgES2J8R6VQV8HzbwF/vKaahvFBGBGxW038WsSMvss8=";
    };

    buildDeps = [];
    runtimeDeps = [ruby zfs coreutils mariadb postgresql];
    propagatedDeps = [];

    module = ./_zfstools;
    moduleDeps = [service-management storage-interface];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf "$src"
          cd zfstools-${version}
        '';
      }
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin" "$out/lib"
          cp -R bin/. "$out/bin/"
          cp -R lib/. "$out/lib/"

          for script in "$out"/bin/*; do
            sed -i '1c #!${ruby}/bin/ruby' "$script"
            ${lib.optionalString (stdenv.isCross && stdenv.hostPlatform.isLinux) ''
            # GetoptLong is a bundled gem; activate its loader explicitly
            # when the cross-built interpreter omits automatic gem startup.
            sed -i '2i require "rubygems"' "$script"
          ''}chmod 0755 "$script"
          done

          # The upstream library intentionally invokes the ZFS and optional
          # database clients by name. Give those subprocesses an exact,
          # source-built runtime path without relying on a global environment.
          sed -i "2iENV['PATH'] = '${runtimePath}:' + ENV.fetch('PATH', String.new)" \
            "$out/lib/zfstools.rb"

          "$out/bin/zfs-auto-snapshot" > usage.txt
          grep -q '^Usage:' usage.txt
        '';
      }
    ];

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-zfstools";
        tool = self;
        extraDeps = [grep];
        command = "zfs-auto-snapshot > /tmp/zfstools-usage && grep -q '^Usage:' /tmp/zfstools-usage";
      };
    };

    meta = {
      description = "OpenSolaris-compatible automatic snapshot tools for ZFS";
      homepage = "https://github.com/bdrewery/zfstools";
      license = "BSD-2-Clause";
      mainProgram = "zfs-auto-snapshot";
    };
  }
