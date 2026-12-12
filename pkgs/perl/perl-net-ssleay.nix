##! perl-net-ssleay — OpenSSL bindings for Perl
{
  lib,
  mkDerivation,
  fetchurl,
  buildPackages,
  perl,
  openssl,
  stdenv,
  zlib,
}: let
  version = "1.96";
in
  import ../build-support/_perl-xs-module.nix {inherit lib mkDerivation buildPackages perl stdenv;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-net-ssleay";
    inherit version;

    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "A request for the linked TLS library version.";
        operation = "Query OpenSSL through Net::SSLeay's public version API.";
        expected = "The binding returns a nonempty OpenSSL version string.";
        script = "use strict; use warnings; use Net::SSLeay;\nmy $version = Net::SSLeay::SSLeay_version(0);\ndie \"TLS version unavailable\" unless defined($version) && $version =~ /OpenSSL/;\n";
      };
      badInput = {
        input = "Text without a PEM certificate boundary.";
        operation = "Decode the malformed text through Net::SSLeay's X.509 BIO API.";
        expected = "The decoder returns no certificate object and records an OpenSSL error.";
        script = "use strict; use warnings; use Net::SSLeay;\nmy $bio = Net::SSLeay::BIO_new(Net::SSLeay::BIO_s_mem());\nNet::SSLeay::BIO_write($bio, \"not a certificate\");\nmy $certificate = Net::SSLeay::PEM_read_bio_X509($bio);\nNet::SSLeay::BIO_free($bio);\ndie \"malformed certificate accepted\" if $certificate;\ndie \"rejection lacked TLS error\" unless Net::SSLeay::ERR_get_error();\n";
      };
    };

    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/C/CH/CHRISN/Net-SSLeay-${version}.tar.gz"];
      hash = "sha256-qyE2kWhfsqV2xmnLyNkmb4FloxVjrRW3xAMLlK38B1M=";
    };
    sourceRoot = "Net-SSLeay-${version}";
    module = "Net::SSLeay";

    extraBuildDeps = lib.optionals stdenv.isCross [buildPackages.openssl];
    extraRuntimeDeps = [openssl zlib];
    propagatedDeps = [openssl zlib];

    # Backport upstream's OpenSSL 4 support through merge a55abab.
    patches = [./net-ssleay-openssl-4.patch];
    postPatch = lib.optionalString stdenv.isCross ''
      # The target OpenSSL CLI cannot run during configure on Linux.
      grep -Fq 'my $exec   = find_openssl_exec($prefix);' Makefile.PL
      sed -i 's|my $exec   = find_openssl_exec($prefix);|my $exec   = "${buildPackages.openssl}/bin/openssl";|' Makefile.PL
    '';

    preConfigure = ''
      export OPENSSL_PREFIX=${openssl}
    '';
    doCheck = false;

    description = "OpenSSL bindings for Perl";
    homepage = "https://metacpan.org/dist/Net-SSLeay";
    license = "Artistic-2.0";
  }
