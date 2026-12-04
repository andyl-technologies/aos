##! perl-mozilla-ca — CA certificate bundle interface for Perl
{
  lib,
  mkDerivation,
  buildPackages,
  fetchurl,
  perl,
  ca-certificates,
}: let
  version = "20230821";
in
  import ../build-support/_perl-module.nix {inherit mkDerivation buildPackages perl;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-mozilla-ca";
    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "A request for the packaged Mozilla certificate bundle.";
        operation = "Resolve the bundle through Mozilla::CA and inspect its PEM boundary.";
        expected = "The API returns an existing file beginning with a certificate PEM block.";
        script = "use strict; use warnings; use Mozilla::CA;\nmy $path = Mozilla::CA::SSL_ca_file();\nopen my $input, \"<\", $path or die \"cannot open CA bundle\";\nlocal $/; my $bundle = <$input>;\ndie \"invalid CA bundle\" unless $bundle =~ /-----BEGIN CERTIFICATE-----/;\n";
      };
      badInput = {
        input = "A request for an unsupported named certificate bundle API.";
        operation = "Dispatch the nonexistent bundle selector on Mozilla::CA.";
        expected = "Perl rejects the method because Mozilla::CA exposes only SSL_ca_file.";
        script = "use strict; use warnings; use Mozilla::CA;\neval { Mozilla::CA->qualification_invalid_bundle() };\ndie \"unsupported bundle selector accepted\" unless $@ =~ /Can't locate object method/;\n";
      };
    };

    inherit version;
    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/L/LW/LWP/Mozilla-CA-${version}.tar.gz"];
      hash = "sha256-MuHQBFKZAEBFucTRbC2q5FOiFiCIc97qJED3EmCnzaE=";
    };
    sourceRoot = "Mozilla-CA-${version}";
    module = "Mozilla::CA";
    dependencies = [ca-certificates];
    postInstall = ''
      rm -f "$out/lib/perl5/Mozilla/CA/cacert.pem"
      ln -s ${ca-certificates}/etc/ssl/certs/ca-certificates.crt \
        "$out/lib/perl5/Mozilla/CA/cacert.pem"
    '';
    description = "Exposes the system CA certificate bundle to Perl";
    homepage = "https://metacpan.org/dist/Mozilla-CA";
    license = "MPL-2.0";
  }
