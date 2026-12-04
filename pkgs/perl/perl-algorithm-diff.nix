##! perl-algorithm-diff — Intelligent differences between Perl sequences
{
  lib,
  mkDerivation,
  buildPackages,
  fetchurl,
  perl,
}: let
  version = "1.1903";
in
  import ../build-support/_perl-module.nix {inherit mkDerivation buildPackages perl;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-algorithm-diff";
    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "The sequences alpha, beta, gamma and alpha, delta, gamma.";
        operation = "Compute their longest common subsequence through Algorithm::Diff.";
        expected = "The module returns alpha and gamma in order.";
        script = "use strict; use warnings; use Algorithm::Diff qw(LCS);\nmy @common = LCS([qw(alpha beta gamma)], [qw(alpha delta gamma)]);\ndie \"wrong common sequence\" unless join(\",\", @common) eq \"alpha,gamma\";\n";
      };
      badInput = {
        input = "A scalar supplied where Algorithm::Diff requires a sequence reference.";
        operation = "Attempt to compute a diff with the malformed operand.";
        expected = "Algorithm::Diff rejects the non-array sequence.";
        script = "use strict; use warnings; use Algorithm::Diff ();\neval { Algorithm::Diff::diff(\"not-an-array\", []) };\ndie \"invalid sequence accepted\" unless $@;\n";
      };
    };

    inherit version;
    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/T/TY/TYEMQ/Algorithm-Diff-${version}.tar.gz"];
      hash = "sha256-MOhKxLMdQLZik/exIhMxxaUFYaOdWA2FAE2cH/+ZF1E=";
    };
    sourceRoot = "Algorithm-Diff-${version}";
    module = "Algorithm::Diff";
    description = "Computes intelligent differences between Perl sequences";
    homepage = "https://metacpan.org/dist/Algorithm-Diff";
    license = "Artistic-1.0-Perl OR GPL-1.0-or-later";
  }
