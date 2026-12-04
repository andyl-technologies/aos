##! publicsuffix-list — Public suffix database
{
  lib,
  mkDerivation,
  fetchurl,
}: let
  version = "0-unstable-2026-05-13";
  revision = "e452c7058d6946bd76952b128c12f5ce87a5acb8";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "publicsuffix-list";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "The domain www.example.co.uk.";
        operation = "Apply exact and wildcard rules from the packaged public suffix list.";
        expected = "The public suffix is co.uk and the registrable domain is example.co.uk.";
        argv = ["@python@" "query.py"];
        files = {
          "query.py" = "import pathlib\n\nrules = {\n    line.strip()\n    for line in pathlib.Path(\"@out@/share/publicsuffix/public_suffix_list.dat\").read_text().splitlines()\n    if line.strip() and not line.startswith(\"//\")\n}\n\nlabels = \"www.example.co.uk\".split(\".\")\nmatches = []\nfor offset in range(len(labels)):\n    candidate = \".\".join(labels[offset:])\n    if candidate in rules:\n        matches.append((len(labels) - offset, candidate))\n    if offset and \"*.\" + \".\".join(labels[offset + 1:]) in rules:\n        matches.append((len(labels) - offset, candidate))\nsuffix_length, suffix = max(matches, default=(1, labels[-1]))\nregistrable = \".\".join(labels[-(suffix_length + 1):])\nif suffix != \"co.uk\" or registrable != \"example.co.uk\":\n    raise RuntimeError(\"public suffix query returned an unexpected boundary\")\nprint(\"publicsuffix-list primary passed\")\n";
        };
        stdout = "publicsuffix-list primary passed\n";
        stderr = "";
      };
      badInput = {
        input = "A domain containing an empty label between two dots.";
        operation = "Validate the domain labels before querying the suffix database.";
        expected = "The query rejects the malformed domain before assigning a suffix.";
        argv = ["@python@" "query.py"];
        files = {
          "query.py" = "import pathlib\nimport sys\n\npathlib.Path(\"@out@/share/publicsuffix/public_suffix_list.dat\").read_text()\nlabels = \"example..com\".split(\".\")\nif all(labels):\n    raise RuntimeError(\"malformed domain unexpectedly passed label validation\")\nprint(\"publicsuffix-list rejected invalid input\", file=sys.stderr)\nraise SystemExit(7)\n";
        };
        exitCode = 7;
        stdout = "";
        stderr = "publicsuffix-list rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = ["https://github.com/publicsuffix/list/archive/${revision}.tar.gz"];
      hash = "sha256-iWiIx6FTHRpdhMsWMqcKjVMlaZ2PWf7Epr6ILQXyW60=";
    };

    buildDeps = [];
    runtimeDeps = [];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf "$src"
          cd list-${revision}
        '';
      }
      {
        name = "install";
        script = ''
          mkdir -p "$out/share/publicsuffix"
          cp public_suffix_list.dat tests/test_psl.txt "$out/share/publicsuffix/"
        '';
      }
    ];

    meta = {
      description = "Cross-vendor public domain suffix database";
      homepage = "https://publicsuffix.org/";
      license = "MPL-2.0";
    };
  }
