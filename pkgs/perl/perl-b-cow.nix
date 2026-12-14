##! perl-b-cow — Copy-on-write inspection helpers for Perl
{
  lib,
  mkDerivation,
  fetchurl,
  buildPackages,
  perl,
  stdenv,
}: let
  version = "0.007";
in
  import ../build-support/_perl-xs-module.nix {inherit lib mkDerivation buildPackages perl stdenv;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-b-cow";
    inherit version;

    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "A Perl string eligible for copy-on-write storage.";
        operation = "Inspect copy-on-write capability and its maximum reference count.";
        expected = "B::COW reports support and a positive reference-count limit.";
        script = "use strict; use warnings; use B::COW qw(can_cow cowrefcnt_max);\ndie \"copy-on-write unavailable\" unless can_cow();\ndie \"invalid reference limit\" unless cowrefcnt_max() > 0;\n";
      };
      badInput = {
        input = "An export name outside B::COW's documented API.";
        operation = "Import the unsupported symbol from B::COW.";
        expected = "The module's Exporter contract rejects the unknown symbol.";
        script = "use strict; use warnings;\neval q{ use B::COW qw(qualification_invalid); 1 };\ndie \"invalid export accepted\" unless $@ =~ /not exported/;\n";
      };
    };

    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/A/AT/ATOOMIC/B-COW-${version}.tar.gz"];
      hash = "sha256-EpDa8ifosJiJoxzxguKRBvHPnxpOm/d1L53pLtEVi0Q=";
    };
    sourceRoot = "B-COW-${version}";
    module = "B::COW";

    description = "Copy-on-write inspection helpers for Perl internals";
    homepage = "https://metacpan.org/dist/B-COW";
    license = "Artistic-1.0-Perl OR GPL-1.0-or-later";
  }
