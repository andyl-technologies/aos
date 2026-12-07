##! perl-readonly — Read-only Perl values
{
  lib,
  mkDerivation,
  buildPackages,
  fetchurl,
  perl,
}: let
  version = "2.05";
in
  import ../build-support/_perl-module.nix {inherit mkDerivation buildPackages perl;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-readonly";
    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "A scalar initialized to the value qualified.";
        operation = "Declare it read-only and read the stored value.";
        expected = "Readonly preserves the exact scalar value.";
        script = "use strict; use warnings; use Readonly;\nReadonly my $value => \"qualified\";\ndie \"wrong readonly value\" unless $value eq \"qualified\";\n";
      };
      badInput = {
        input = "An assignment that attempts to replace a read-only scalar.";
        operation = "Mutate the protected value.";
        expected = "Readonly rejects the assignment and preserves the original value.";
        script = "use strict; use warnings; use Readonly;\nReadonly my $value => \"qualified\";\neval { $value = \"changed\"; };\ndie \"readonly assignment accepted\" unless $@ && $value eq \"qualified\";\n";
      };
    };

    inherit version;
    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/S/SA/SANKO/Readonly-${version}.tar.gz"];
      hash = "sha256-SyNUJJGvAQ1EpcfIYSRHOKzHSrq65riDjTVN+xlGK14=";
    };
    sourceRoot = "Readonly-${version}";
    module = "Readonly";
    description = "Creates read-only Perl scalars, arrays, and hashes";
    homepage = "https://metacpan.org/dist/Readonly";
    license = "Artistic-2.0";
  }
