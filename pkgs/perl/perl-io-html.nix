##! perl-io-html — HTML input with automatic encoding detection for Perl
{
  lib,
  mkDerivation,
  buildPackages,
  fetchurl,
  perl,
}: let
  version = "1.004";
in
  import ../build-support/_perl-module.nix {inherit mkDerivation buildPackages perl;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-io-html";
    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "An HTML meta charset declaration for UTF-8.";
        operation = "Detect the declared encoding with IO::HTML.";
        expected = "The module normalizes the declaration to utf-8-strict.";
        script = "use strict; use warnings; use IO::HTML qw(find_charset_in);\nmy $encoding = find_charset_in(q{<meta charset=\"UTF-8\"><p>qualified</p>});\ndie \"charset not detected\" unless defined($encoding) && $encoding =~ /utf-8/i;\n";
      };
      badInput = {
        input = "An HTML meta declaration naming a nonexistent character encoding.";
        operation = "Attempt to resolve the unsupported encoding.";
        expected = "IO::HTML declines the unknown charset.";
        script = "use strict; use warnings; use IO::HTML qw(find_charset_in);\nmy $encoding = find_charset_in(q{<meta charset=\"qualification-invalid\">});\ndie \"invalid charset accepted\" if defined $encoding;\n";
      };
    };

    inherit version;
    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/C/CJ/CJM/IO-HTML-${version}.tar.gz"];
      hash = "sha256-yHst9ZRju/LDlZZ3PftcA73g9+EFGvM5+WP1jBy9i/U=";
    };
    sourceRoot = "IO-HTML-${version}";
    module = "IO::HTML";
    description = "Opens HTML input with automatic character set detection";
    homepage = "https://metacpan.org/dist/IO-HTML";
    license = "Artistic-1.0-Perl OR GPL-1.0-or-later";
  }
