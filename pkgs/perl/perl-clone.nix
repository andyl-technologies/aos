##! perl-clone — Recursive Perl data cloning
{
  lib,
  mkDerivation,
  fetchurl,
  buildPackages,
  perl,
  perl-b-cow,
  stdenv,
}: let
  version = "0.46";
in
  import ../build-support/_perl-xs-module.nix {inherit lib mkDerivation buildPackages perl stdenv;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-clone";
    inherit version;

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

    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/G/GA/GARU/Clone-${version}.tar.gz"];
      hash = "sha256-qt7tXkyL1rvfaMDdAGbLUT4Wq55bQ4LcSgqv1ViQaXs=";
    };
    sourceRoot = "Clone-${version}";
    module = "Clone";
    checkDeps = [perl-b-cow];

    description = "Recursively copies Perl data structures";
    homepage = "https://metacpan.org/dist/Clone";
    license = "Artistic-1.0-Perl OR GPL-1.0-or-later";
  }
