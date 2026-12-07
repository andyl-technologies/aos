##! perl-lwp-mediatypes — MIME type inference for Perl
{
  lib,
  mkDerivation,
  buildPackages,
  fetchurl,
  perl,
}: let
  version = "6.04";
in
  import ../build-support/_perl-module.nix {inherit mkDerivation buildPackages perl;} {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "perl-lwp-mediatypes";
    smokeTest = lib.qualification.perlScriptProbe {
      primary = {
        input = "The archive name qualification.tar.gz.";
        operation = "Infer its media type and content encoding.";
        expected = "LWP::MediaTypes identifies application/x-tar with gzip encoding.";
        script = "use strict; use warnings; use LWP::MediaTypes qw(guess_media_type);\nmy ($type, $encoding) = guess_media_type(\"qualification.tar.gz\");\ndie \"wrong media inference\" unless $type eq \"application/x-tar\" && $encoding eq \"gzip\";\n";
      };
      badInput = {
        input = "An unregistered application/qualification-invalid media type.";
        operation = "Request a preferred filename suffix for the unknown media type.";
        expected = "LWP::MediaTypes returns no suffix.";
        script = "use strict; use warnings; use LWP::MediaTypes qw(media_suffix);\nmy $suffix = media_suffix(\"application/qualification-invalid\");\ndie \"unknown media type accepted\" if defined $suffix;\n";
      };
    };

    inherit version;
    src = fetchurl {
      urls = ["https://cpan.metacpan.org/authors/id/O/OA/OALDERS/LWP-MediaTypes-${version}.tar.gz"];
      hash = "sha256-jxvKEtqxahwqfAOknF5YzOQab+yVGfCq37qNrZl5Gdk=";
    };
    sourceRoot = "LWP-MediaTypes-${version}";
    module = "LWP::MediaTypes";
    description = "Infers MIME types from file names and URLs";
    homepage = "https://metacpan.org/dist/LWP-MediaTypes";
    license = "Artistic-1.0-Perl OR GPL-1.0-or-later";
  }
