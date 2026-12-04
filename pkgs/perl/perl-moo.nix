##! perl-moo — Minimal object system for Perl
{
  lib,
  mkDerivation,
  buildPackages,
  fetchurl,
  perl,
  perl-class-method-modifiers,
  perl-module-runtime,
  perl-role-tiny,
  perl-sub-quote,
}: let
  version = "2.005005";
in
  import ../build-support/_perl-module.nix {inherit mkDerivation buildPackages perl;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-moo";
    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "A class with one required read-only name attribute.";
        operation = "Construct the object and call a method derived from the attribute.";
        expected = "Moo initializes the attribute and the method returns qualified.";
        script = "BEGIN {\n    $SIG{__WARN__} = sub {\n        my ($warning) = @_;\n        die $warning unless $warning =~ /Possible attempt to escape whitespace in qw\\(\\) list .*Sub\\/Quote\\.pm line 64/;\n    };\n}\n\nuse strict; use warnings;\n{ package Qualified::Moo; use Moo; has name => (is => \"ro\", required => 1); sub label { shift->name } }\nmy $object = Qualified::Moo->new(name => \"qualified\");\ndie \"wrong object value\" unless $object->label eq \"qualified\";\n";
      };
      badInput = {
        input = "An object construction request missing its required name attribute.";
        operation = "Construct the Moo class without the required value.";
        expected = "Moo rejects construction and names the missing attribute.";
        script = "BEGIN {\n    $SIG{__WARN__} = sub {\n        my ($warning) = @_;\n        die $warning unless $warning =~ /Possible attempt to escape whitespace in qw\\(\\) list .*Sub\\/Quote\\.pm line 64/;\n    };\n}\n\nuse strict; use warnings;\n{ package Qualified::Moo; use Moo; has name => (is => \"ro\", required => 1); }\neval { Qualified::Moo->new() };\ndie \"missing required attribute accepted\" unless $@ =~ /name/;\n";
      };
    };

    inherit version;
    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/H/HA/HAARG/Moo-${version}.tar.gz"];
      hash = "sha256-+1opUmSfrtBzc/Igt4AEqcaro4dzkTN0DBdw6bH0sQg=";
    };
    sourceRoot = "Moo-${version}";
    module = "Moo";
    dependencies = [
      perl-class-method-modifiers
      perl-module-runtime
      perl-role-tiny
      perl-sub-quote
    ];
    description = "Provides a minimal object system for Perl";
    homepage = "https://metacpan.org/dist/Moo";
    license = "Artistic-1.0-Perl OR GPL-1.0-or-later";
  }
