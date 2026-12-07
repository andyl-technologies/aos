##! perl-clone — Recursive Perl data cloning
{
  lib,
  mkDerivation,
  fetchurl,
  buildPackages,
  gnumake,
  perl,
  perl-b-cow,
  stdenv,
}: let
  version = "0.46";
  xsCross = import ../build-support/_perl-xs-cross-config.nix {
    inherit buildPackages lib perl stdenv;
  };
  runtimeClosureManifest = builtins.toString perl;
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-clone";
    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "A nested hash containing an array reference.";
        operation = "Deep-clone the structure and mutate only the clone.";
        expected = "The clone is independent and the source array remains unchanged.";
        script = "use strict; use warnings; use Clone qw(clone);\nmy $source = { values => [1, 2] };\nmy $copy = clone($source);\npush @{$copy->{values}}, 3;\ndie \"clone shares nested storage\" unless @{$source->{values}} == 2 && @{$copy->{values}} == 3;\n";
      };
      badInput = {
        input = "A clone request with its required scalar argument omitted.";
        operation = "Invoke Clone::clone without an input value.";
        expected = "Clone rejects the call for having too few arguments.";
        script = "use strict; use warnings; use Clone qw(clone);\neval q{ clone() };\ndie \"missing input accepted\" unless $@ =~ /Not enough arguments/;\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/G/GA/GARU/Clone-${version}.tar.gz"];
      hash = "sha256-qt7tXkyL1rvfaMDdAGbLUT4Wq55bQ4LcSgqv1ViQaXs=";
    };

    buildDeps = [gnumake xsCross.buildPerl] ++ lib.optionals (!stdenv.isCross) [perl-b-cow];
    runtimeDeps = [perl];
    propagatedDeps = [];

    phases =
      [
        {
          name = "unpack";
          script = ''
            tar xf "$src"
            cd Clone-${version}
          '';
        }
        {
          name = "configure";
          script = ''
            ${xsCross.setup}
            ${xsCross.buildPerl}/bin/perl Makefile.PL INSTALL_BASE="$out" CC="$CC" LD="$CC"
          '';
        }
        {
          name = "build";
          script = ''make -j"$NIX_BUILD_CORES"'';
        }
      ]
      ++ lib.optionals (!stdenv.isCross) [
        {
          name = "check";
          script = ''PERL5LIB=${perl-b-cow}/lib/perl5 make test'';
        }
      ]
      ++ [
        {
          name = "install";
          script = ''
            make install
            cp -a "$out"/lib/perl5/*-thread-multi*/. "$out/lib/perl5/"
            rm -f "$out"/lib/perl5/*/*/perllocal.pod "$out"/lib/perl5/*/*/.packlist

            # The XS module does not retain the interpreter used to load it.
            mkdir -p "$out/nix-support"
            echo '${runtimeClosureManifest}' > "$out/nix-support/runtime-closure"

            ${lib.optionalString (!stdenv.isCross) ''
              PERL5LIB="$out/lib/perl5" ${xsCross.buildPerl}/bin/perl -MClone -e 1
            ''}
          '';
        }
      ];

    meta = {
      description = "Recursively copies Perl data structures";
      homepage = "https://metacpan.org/dist/Clone";
      license = "Artistic-1.0-Perl OR GPL-1.0-or-later";
    };
  }
