##! Perl bindings for gettext message catalogs.
{
  mkDerivation,
  fetchurl,
  buildPackages,
  lib,
  stdenv,
  perl,
  gettext,
}: let
  version = "1.07";
in
  import ../build-support/_perl-xs-module.nix {inherit lib mkDerivation buildPackages perl stdenv;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-locale-gettext";
    inherit version;

    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "A catalog domain with no installed translations and a plural count of two.";
        operation = "Bind the domain and resolve singular and plural messages.";
        expected = "The binding returns the untranslated messages when no catalog exists.";
        script = ''
          use strict;
          use warnings;
          use Locale::gettext;

          my $domain = "aos-qualification-absent";
          my $path = Locale::gettext::bindtextdomain($domain, ".");
          die "domain binding failed" unless $path eq ".";

          Locale::gettext::textdomain($domain);
          die "singular fallback failed"
            unless Locale::gettext::gettext("hello") eq "hello";
          die "plural fallback failed"
            unless Locale::gettext::ngettext("one", "many", 2) eq "many";
        '';
      };
      badInput = {
        input = "A domain name without the required message identifier.";
        operation = "Call dgettext with a missing message argument.";
        expected = "The binding reports its required arguments.";
        script = ''
          use strict;
          use warnings;
          use Locale::gettext;

          eval { Locale::gettext::dgettext("aos-qualification-absent") };
          die "missing message identifier accepted"
            unless $@ =~ /^Usage: Locale::gettext::dgettext/;
        '';
      };
    };

    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/P/PV/PVANDRY/Locale-gettext-${version}.tar.gz"];
      hash = "05cwqjxxary11di03gg3fm6j9lbvg1dr2wpr311c1rwp8salg7ch";
    };
    sourceRoot = "Locale-gettext-${version}";
    module = "Locale::gettext";

    extraRuntimeDeps = [gettext];
    makefilePLArgs = [''CCFLAGS=""'' ''LDFLAGS=""''];
    makeFlags = [''SHELL="$CONFIG_SHELL"''];

    postInstall = ''
      mkdir -p "$out/share/licenses/perl-locale-gettext"
      cp README "$out/share/licenses/perl-locale-gettext/"
    '';

    description = "Perl interface to gettext message translation";
    homepage = "https://metacpan.org/dist/Locale-gettext";
    license = "Artistic-1.0-Perl OR GPL-1.0-or-later";
  }
