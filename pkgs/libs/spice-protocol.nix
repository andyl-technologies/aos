##! spice-protocol — SPICE display and device protocol headers
{
  lib,
  mkMesonPackage,
  fetchurl,
  stdenv,
}: let
  version = "0.14.5";
in
  mkMesonPackage {
    # Only public protocol headers and pkg-config metadata are installed.
    platformSupport = lib.packagePlatform.presets.anyHostPublic;

    pname = "spice-protocol";
    inherit version;

    src = fetchurl {
      urls = ["https://www.spice-space.org/download/releases/spice-protocol-${version}.tar.xz"];
      hash = "sha256-uvWESfbonRn0dYma1fuRlv3EbAPMUyM/TjnPKXj5z/c=";
    };

    runtimeDeps = [];

    # Preserve wire prefixes while allowing real variable-length tails
    # under strict flexible-array bounds checking. Empty records and
    # nested variable-length display records retain their special layout.
    postUnpack = ''
      patch --batch -p1 < ${./spice-protocol-flexible-arrays.patch}
    '';

    doCrossCheck = true;
    checkPhase = ''
      gcc -std=c11 -O2 -Wall -Wextra -Werror -fstrict-flex-arrays=3 \
        -I. ${./tests/spice-protocol-layout.c} \
        -o spice-protocol-layout
      ${
        if stdenv.isCross
        then ""
        else "./spice-protocol-layout"
      }
    '';

    postInstall = ''
      # These public headers are the complete upstream package. Keep the
      # protocol license with them for corresponding-source consumers.
      mkdir -p "$out/share/licenses/spice-protocol"
      cp COPYING "$out/share/licenses/spice-protocol/COPYING"
      test -s "$out/include/spice-1/spice/qxl_dev.h"
      test -s "$out/share/pkgconfig/spice-protocol.pc"
    '';

    meta = {
      description = "SPICE display, QXL and guest device protocol headers";
      homepage = "https://www.spice-space.org/";
      license = "BSD-3-Clause";
    };
  }
