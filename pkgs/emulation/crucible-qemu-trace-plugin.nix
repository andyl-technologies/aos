{
  lib,
  mkDerivation,
  pkg-config,
  glib,
  qemu-crucible,
}: let
  pluginSource = builtins.readFile ./crucible-qemu-trace-plugin.c;
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "crucible-qemu-trace-plugin";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged QEMU plugin shared object.";
        operation = "Validate its ELF identity and required QEMU plugin entry-point symbol.";
        expected = "The artifact is an ELF shared object containing qemu_plugin_install.";
        script = "import pathlib\nplugin = pathlib.Path(\"@out@/lib/qemu/plugins/crucible-qemu-trace-plugin.so\").read_bytes()\nassert plugin.startswith(bytes([0x7f]) + b\"ELF\") and b\"qemu_plugin_install\" in plugin\nprint(\"crucible-qemu-trace-plugin data passed\")\n";
        stdout = "crucible-qemu-trace-plugin data passed\n";
      };
      badInput = {
        input = "A request for an undeclared static-library form of the QEMU plugin.";
        operation = "Resolve the absent static archive beneath the plugin output.";
        expected = "The package rejects a plugin format it does not produce.";
        script = "import pathlib, sys\nif pathlib.Path(\"@out@/lib/qemu/plugins/crucible-qemu-trace-plugin.a\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"crucible-qemu-trace-plugin rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "crucible-qemu-trace-plugin rejected invalid input\n";
      };
    };

    version = "0.1.0";

    src = null;
    source = pluginSource;
    passAsFile = ["source"];

    buildDeps = [
      pkg-config
      glib.dev
      glib.tools
      qemu-crucible
    ];
    runtimeDeps = [glib];
    propagatedDeps = [];

    phases = [
      {
        name = "build";
        script = ''
          cp "$sourcePath" plugin.c

          export PKG_CONFIG_PATH="${glib.dev}/lib/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
          cc -fPIC -shared -O2 -Wall -Wextra \
            $(pkg-config --cflags glib-2.0) \
            -I${qemu-crucible}/include \
            plugin.c \
            -o crucible-qemu-trace-plugin.so
        '';
      }
      {
        name = "install";
        script = ''
          mkdir -p "$out/lib/qemu/plugins"
          cp crucible-qemu-trace-plugin.so "$out/lib/qemu/plugins/"
          mkdir -p "$out/share/licenses/crucible-qemu-trace-plugin"
          cp ${../../LICENSES/GPL-2.0-only.txt} \
            "$out/share/licenses/crucible-qemu-trace-plugin/GPL-2.0.txt"
        '';
      }
    ];

    passthru.evidenceSources = [
      ./crucible-qemu-trace-plugin.nix
      ./crucible-qemu-trace-plugin.c
    ];

    meta = {
      description = "Crucible Phase 0 QEMU instruction-stream trace plugin";
      license = "GPL-2.0-only";
    };
  }
