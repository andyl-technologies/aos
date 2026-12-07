##! CA Certificates — Mozilla CA certificate bundle
{
  lib,
  mkDerivation,
  fetchurl,
  gawk,
}: let
  version = "2026-05-14";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "ca-certificates";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The package's canonical Mozilla CA bundle.";
        operation = "Load the bundle through Python's OpenSSL certificate-store API.";
        expected = "OpenSSL accepts the complete PEM stream and loads multiple trust anchors.";
        script = "import ssl\ncontext = ssl.create_default_context(cafile=\"@out@/etc/ssl/certs/ca-certificates.crt\")\nassert len(context.get_ca_certs()) > 100\nprint(\"ca-certificates data passed\")\n";
        stdout = "ca-certificates data passed\n";
      };
      badInput = {
        input = "A PEM file with a truncated certificate body.";
        operation = "Load the malformed file through the same OpenSSL certificate-store API.";
        expected = "OpenSSL rejects the malformed trust bundle.";
        script = "import ssl, sys\ntry:\n    ssl.create_default_context(cafile=\"invalid.pem\")\nexcept ssl.SSLError:\n    sys.stderr.write(\"ca-certificates rejected invalid input\\n\")\n    raise SystemExit(7)\nraise SystemExit(2)\n";
        files = {
          "invalid.pem" = "-----BEGIN CERTIFICATE-----\ntruncated\n";
        };
        stderr = "ca-certificates rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://curl.se/ca/cacert-${version}.pem"
      ];
      hash = "sha256-hqHzNmr6x8b4rp88d5rCIRKTKMQ/CrK4gX6y82KlAlw=";
    };

    buildDeps = [gawk];
    runtimeDeps = [];
    propagatedDeps = [];

    phases = [
      {
        name = "install";
        script = ''
          mkdir -p $out/etc/ssl/certs
          # The upstream extract contains prose headers. Publish a canonical
          # certificate-only PEM stream so strict runtime bundle validation can
          # consume the package output directly.
          gawk '
            BEGIN { emit = 0; found = 0 }
            /^-----BEGIN CERTIFICATE-----$/ { emit = 1; found = 1 }
            emit { print }
            /^-----END CERTIFICATE-----$/ { emit = 0 }
            END { if (emit || !found) exit 1 }
          ' $src > $out/etc/ssl/certs/ca-certificates.crt
          # Create compatibility symlink
          ln -sf ca-certificates.crt $out/etc/ssl/certs/ca-bundle.crt
        '';
      }
    ];

    meta = {
      description = "CA certificates — Mozilla root certificate bundle";
      homepage = "https://curl.se/docs/caextract.html";
      license = "MPL-2.0";
    };
  }
