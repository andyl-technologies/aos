##! perl-io-tty — Pseudo-terminal support for Perl
{
  lib,
  mkDerivation,
  fetchurl,
  buildPackages,
  perl,
  stdenv,
}: let
  version = "1.20";
in
  import ../build-support/_perl-xs-module.nix {inherit lib mkDerivation buildPackages perl stdenv;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-io-tty";
    inherit version;

    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "A request for a fresh pseudo-terminal pair.";
        operation = "Allocate the pair with IO::Pty and inspect the slave terminal name.";
        expected = "IO::Pty returns a master and a slave with a nonempty terminal path.";
        script = "use strict; use warnings; use IO::Pty;\nmy $master = IO::Pty->new;\nmy $slave = $master->slave;\ndie \"pseudo-terminal unavailable\" unless $master && $slave && $slave->ttyname;\n$slave->close; $master->close;\n";
      };
      badInput = {
        input = "A pseudo-terminal request using invalid file descriptor -1.";
        operation = "Construct IO::Tty from the invalid descriptor.";
        expected = "IO::Tty declines the invalid descriptor.";
        script = "use strict; use warnings; use IO::Tty;\nmy $tty = eval { IO::Tty->new_from_fd(-1, \"r\") };\ndie \"invalid descriptor accepted\" if defined $tty;\n";
      };
    };

    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/T/TO/TODDR/IO-Tty-${version}.tar.gz"];
      hash = "sha256-sVMJ/IViOJMonLmyuI36ntHmkVa3XymThVOkW+bXMK8=";
    };
    sourceRoot = "IO-Tty-${version}";
    module = "IO::Tty";
    makefilePLArgs = [''CCFLAGS=""'' ''LDFLAGS=""''];

    description = "Low-level pseudo-terminal allocation and terminal constants for Perl";
    homepage = "https://metacpan.org/dist/IO-Tty";
    license = "Artistic-1.0-Perl OR GPL-1.0-or-later";
  }
