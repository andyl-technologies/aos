##! perl-regexp-common — Common regular expression patterns for Perl
{
  lib,
  mkDerivation,
  buildPackages,
  fetchurl,
  perl,
}: let
  version = "2017060201";
in
  import ../build-support/_perl-module.nix {inherit mkDerivation buildPackages perl;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-regexp-common";
    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "The dotted-quad IPv4 address 192.0.2.25.";
        operation = "Match it with Regexp::Common's IPv4 pattern.";
        expected = "The address matches and is captured intact.";
        script = "use strict; use warnings; use Regexp::Common qw(net);\nmy $input = \"192.0.2.25\";\ndie \"IPv4 address did not match\" unless $input =~ /\\A($RE{net}{IPv4})\\z/ && $1 eq $input;\n";
      };
      badInput = {
        input = "The out-of-range dotted quad 999.0.2.25.";
        operation = "Match it with the IPv4 pattern.";
        expected = "Regexp::Common rejects the invalid address.";
        script = "use strict; use warnings; use Regexp::Common qw(net);\nmy $input = \"999.0.2.25\";\ndie \"invalid IPv4 address accepted\" if $input =~ /\\A$RE{net}{IPv4}\\z/;\n";
      };
    };

    inherit version;
    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/A/AB/ABIGAIL/Regexp-Common-${version}.tar.gz"];
      hash = "sha256-7geFOu4G8xDgQLa/GgGZoY2BiW0yGbmzXJYw0OtpCJs=";
    };
    sourceRoot = "Regexp-Common-${version}";
    module = "Regexp::Common";
    description = "Provides commonly requested regular expression patterns";
    homepage = "https://metacpan.org/dist/Regexp-Common";
    license = "MIT";
  }
