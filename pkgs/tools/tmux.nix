##! tmux — Terminal multiplexer
{
  lib,
  mkDerivation,
  fetchurl,
  bash,
  autoconf,
  automake,
  libtool,
  gnumake,
  bison,
  pkg-config,
  libevent,
  ncurses,
  utf8proc,
  libutempter,
  systemd,
  glibc-locales,
}: let
  version = "3.7c";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "tmux";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "A detached session named qualification with a fixed status-left value.";
        operation = "Create the session on an isolated socket, set the option, read it back, and stop the server.";
        expected = "Tmux preserves and reports the exact session option value.";
        script = "import json, os, pathlib, subprocess\nenvironment = os.environ.copy()\nenvironment[\"TMUX_TMPDIR\"] = str(pathlib.Path(\"socket-dir\").resolve())\nclosure = json.loads(environment[\"AOS_QUALIFICATION_PACKAGE_CLOSURE\"])\nlocale = next(path for path in closure if \"-glibc-locales-\" in path)\nenvironment[\"LOCPATH\"] = str(pathlib.Path(locale) / \"lib/locale\")\nenvironment[\"LC_ALL\"] = \"C.UTF-8\"\npathlib.Path(environment[\"TMUX_TMPDIR\"]).mkdir()\ncommand = [\"@out@/bin/tmux\", \"-L\", \"qualification\"]\ntry:\n    created = subprocess.run(command + [\"new-session\", \"-d\", \"-s\", \"qualification\"], env=environment, capture_output=True)\n    assert created.returncode == 0, created.stderr\n    assert subprocess.run(command + [\"set-option\", \"-t\", \"qualification\", \"status-left\", \"qualified\"], env=environment).returncode == 0\n    shown = subprocess.run(command + [\"show-option\", \"-v\", \"-t\", \"qualification\", \"status-left\"], env=environment, capture_output=True, text=True)\n    assert shown.returncode == 0 and shown.stdout == \"qualified\\n\"\nfinally:\n    subprocess.run(command + [\"kill-server\"], env=environment, capture_output=True)\nprint(\"tmux operation passed\")\n";
        stdout = "tmux operation passed\n";
      };
      badInput = {
        input = "A tmux command name outside the command table.";
        operation = "Dispatch the unsupported command on an isolated socket.";
        expected = "Tmux rejects the unknown command before creating a server.";
        script = "import sys\nimport json, os, pathlib, subprocess\nenvironment = os.environ.copy()\nclosure = json.loads(environment[\"AOS_QUALIFICATION_PACKAGE_CLOSURE\"])\nlocale = next(path for path in closure if \"-glibc-locales-\" in path)\nenvironment[\"LOCPATH\"] = str(pathlib.Path(locale) / \"lib/locale\")\nenvironment[\"LC_ALL\"] = \"C.UTF-8\"\nresult = subprocess.run([\"@out@/bin/tmux\", \"qualification-invalid-command\"], env=environment, capture_output=True, text=True)\nassert result.returncode != 0 and \"unknown command\" in result.stderr\n\nsys.stderr.write(\"tmux rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "tmux rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = ["https://github.com/tmux/tmux/archive/refs/tags/${version}.tar.gz"];
      hash = "sha256-XnsPUztm5WM+K3Kp1IP5U0o0OrcBHrJiG2MJ37pVPao=";
    };

    buildDeps = [autoconf automake libtool gnumake bison pkg-config];
    runtimeDeps = [bash libevent ncurses utf8proc libutempter systemd glibc-locales];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf "$src"
          cd tmux-${version}
        '';
      }
      {
        name = "patch";
        script = ''
          ACLOCAL_PATH="${pkg-config}/share/aclocal" autoreconf -fi
        '';
      }
      {
        name = "configure";
        script = ''
          ./configure \
            $configureFlags \
            --prefix="$out" \
            --sysconfdir=/etc \
            --localstatedir=/var \
            --enable-systemd \
            --enable-sixel \
            --enable-utempter \
            --enable-utf8proc
        '';
      }
      {
        name = "build";
        script = ''make -j"$NIX_BUILD_CORES"'';
      }
      {
        name = "install";
        script = ''
          make install

          # Retain UTF-8 locale data in the executable's runtime closure. An
          # explicitly supplied LOCPATH, including an empty one, remains valid.
          mkdir -p "$out/libexec"
          mv "$out/bin/tmux" "$out/libexec/tmux"
          cat > "$out/bin/tmux" <<EOF
          #!${bash}/bin/bash
          export LOCPATH="\''${LOCPATH-${glibc-locales}/lib/locale}"
          exec "$out/libexec/tmux" "\$@"
          EOF
          chmod +x "$out/bin/tmux"
        '';
      }
    ];

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-tmux";
        tool = self;
        command = "LOCPATH=${glibc-locales}/lib/locale LC_ALL=C.UTF-8 tmux -V";
        extraDeps = [glibc-locales];
      };
    };

    meta = {
      description = "Terminal multiplexer";
      homepage = "https://tmux.github.io/";
      license = "ISC";
      mainProgram = "tmux";
    };
  }
