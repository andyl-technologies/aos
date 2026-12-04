##! perl-class-method-modifiers — Moose-style method modifiers for Perl
{
  lib,
  mkDerivation,
  buildPackages,
  fetchurl,
  perl,
}: let
  version = "2.15";
in
  import ../build-support/_perl-module.nix {inherit mkDerivation buildPackages perl;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-class-method-modifiers";
    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "A class method with an after modifier that records one invocation.";
        operation = "Install the modifier and call the method.";
        expected = "Class::Method::Modifiers preserves the return value and runs the modifier once.";
        script = "use strict; use warnings;\n{ package Qualified::Class; sub value { \"qualified\" } }\n{ package Qualified::Class; use Class::Method::Modifiers; our $calls = 0; after value => sub { $calls++ }; }\ndie \"method result changed\" unless Qualified::Class->value eq \"qualified\";\ndie \"modifier did not run\" unless $Qualified::Class::calls == 1;\n";
      };
      badInput = {
        input = "A modifier targeting a method absent from the class.";
        operation = "Install an after modifier for the nonexistent method.";
        expected = "Class::Method::Modifiers rejects the missing target.";
        script = "use strict; use warnings; use Class::Method::Modifiers qw(install_modifier);\n{ package Qualified::Empty; }\neval { install_modifier(\"Qualified::Empty\", \"after\", \"qualification_missing\", sub {}) };\ndie \"missing method accepted\" unless $@;\n";
      };
    };

    inherit version;
    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/E/ET/ETHER/Class-Method-Modifiers-${version}.tar.gz"];
      hash = "sha256-Zc2Fv+R10GbpGG96jMY2BwmFswsOuxzehoHPBiwuFfw=";
    };
    sourceRoot = "Class-Method-Modifiers-${version}";
    module = "Class::Method::Modifiers";
    description = "Provides Moose-style method modifiers";
    homepage = "https://metacpan.org/dist/Class-Method-Modifiers";
    license = "Artistic-1.0-Perl OR GPL-1.0-or-later";
  }
