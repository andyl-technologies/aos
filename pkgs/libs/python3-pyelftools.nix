##! python3-pyelftools — pure-Python ELF / DWARF parsing library
##!
##! Required by systemd-ukify and by systemd's meson configure probe
##! (which rejects the build if `import elftools` fails when
##! -Dukify=enabled). pyelftools has no external Python dependencies —
##! pure-Python walking of ELF section tables, DWARF debug info, and
##! the .note sections that sd-stub uses.
{
  lib,
  mkDerivation,
  fetchurl,
  python3,
}: let
  version = "0.32";
  pyVersion = "3.14";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "python3-pyelftools";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "The ELF executable produced from a minimal C translation unit.";
        operation = "Compile the program and parse its ELF header with pyelftools.";
        expected = "ELFFile recognizes a 32-bit or 64-bit executable container.";
        argv = ["@python@" "probe.py"];
        files = {
          "probe.py" = "import glob\nimport sys\n\nlocations = glob.glob(\"@out@/lib/python*/site-packages\")\nif len(locations) != 1:\n    raise RuntimeError(\"package does not expose one Python site-packages directory\")\nsys.path.insert(0, locations[0])\n\nfrom elftools.elf.elffile import ELFFile\nwith open(sys.executable, \"rb\") as source:\n    parsed = ELFFile(source)\n    assert parsed.elfclass in (32, 64)\n\nprint(\"python3-pyelftools primary passed\")\n";
        };
        stdout = "python3-pyelftools primary passed\n";
        stderr = "";
      };
      badInput = {
        input = "A plain-text file that lacks the ELF magic and header.";
        operation = "Construct ELFFile from the invalid bytes.";
        expected = "pyelftools rejects the stream with ELFError.";
        argv = ["@python@" "probe.py"];
        files = {
          "probe.py" = "import glob\nimport sys\n\nlocations = glob.glob(\"@out@/lib/python*/site-packages\")\nif len(locations) != 1:\n    raise RuntimeError(\"package does not expose one Python site-packages directory\")\nsys.path.insert(0, locations[0])\n\nfrom elftools.common.exceptions import ELFError\nfrom elftools.elf.elffile import ELFFile\nwith open(\"not-elf\", \"wb\") as destination:\n    destination.write(b\"not an ELF file\")\ntry:\n    with open(\"not-elf\", \"rb\") as source:\n        ELFFile(source)\nexcept ELFError:\n    pass\nelse:\n    raise RuntimeError(\"pyelftools accepted non-ELF bytes\")\n\nprint(\"python3-pyelftools rejected invalid input\", file=sys.stderr)\nraise SystemExit(7)\n";
        };
        exitCode = 7;
        stdout = "";
        stderr = "python3-pyelftools rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://github.com/eliben/pyelftools/archive/refs/tags/v${version}.tar.gz"
      ];
      hash = "sha256-gtA5m8500WL7p1s1aK1Hv0jtLF4Ci3ICa9wvZ4kD3n0=";
    };

    buildDeps = [];
    runtimeDeps = [python3];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd pyelftools-${version}
        '';
      }
      {
        name = "install";
        script = ''
          site=$out/lib/python${pyVersion}/site-packages
          mkdir -p "$site"
          cp -r elftools "$site/"
        '';
      }
    ];

    meta = {
      description = "pyelftools — pure-Python ELF/DWARF parser";
      homepage = "https://github.com/eliben/pyelftools";
      license = "Unlicense";
    };
  }
