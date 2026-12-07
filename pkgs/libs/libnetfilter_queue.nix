##! libnetfilter_queue — Userspace API to packets queued by the kernel packet filter
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  pkg-config,
  libmnl,
  libnfnetlink,
}: let
  version = "1.0.5";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "libnetfilter_queue";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-lnetfilter_queue"];
      primary = {
        input = "A minimal IPv4 packet buffer whose second byte is replaced with Z.";
        operation = "Allocate and modify the packet through pktb_mangle.";
        expected = "The packet buffer records the replacement and its mangled state.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"libnetfilter_queue primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"libnetfilter_queue rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <stdbool.h>\n#include <stdint.h>\n#include <sys/socket.h>\n#include <libnetfilter_queue/pktbuff.h>\nint main(void) {\n    unsigned char packet[20] = {0x45};\n    struct pkt_buff *buffer = pktb_alloc(AF_INET, packet, sizeof(packet), 8);\n    if (buffer == NULL) return 2;\n    int status = pktb_mangle(buffer, 0, 1, 1, \"Z\", 1);\n    int valid = status == 1 && pktb_data(buffer)[1] == 'Z' && pktb_mangled(buffer);\n    pktb_free(buffer);\n    return valid ? pass() : 3;\n}\n\n";
        stdout = "libnetfilter_queue primary passed\n";
      };
      badInput = {
        input = "A packet replacement larger than the buffer's available tail room.";
        operation = "Apply the oversized replacement through pktb_mangle.";
        expected = "The packet buffer rejects the replacement with status 0.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"libnetfilter_queue primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"libnetfilter_queue rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <stdbool.h>\n#include <stdint.h>\n#include <sys/socket.h>\n#include <libnetfilter_queue/pktbuff.h>\nint main(void) {\n    unsigned char packet[20] = {0x45};\n    char replacement[100] = {0};\n    struct pkt_buff *buffer = pktb_alloc(AF_INET, packet, sizeof(packet), 8);\n    if (buffer == NULL) return 2;\n    int status = pktb_mangle(buffer, 0, 1, 1, replacement, sizeof(replacement));\n    pktb_free(buffer);\n    return status == 0 ? reject() : 3;\n}\n\n";
        stderr = "libnetfilter_queue rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://www.netfilter.org/projects/libnetfilter_queue/files/libnetfilter_queue-${version}.tar.bz2"
      ];
      hash = "sha256-+f88ETBdbgPYFAWVe9wRrqGODTFcPj9I2lOiS6JRufU=";
    };

    buildDeps = [
      gnumake
      pkg-config
    ];
    runtimeDeps = [
      libmnl
      libnfnetlink
    ];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd libnetfilter_queue-${version}
        '';
      }
      {
        name = "configure";
        script = ''
          ./configure \
            --prefix=$out \
            --disable-static \
            --enable-shared
        '';
      }
      {
        name = "build";
        script = ''
          make -j$NIX_BUILD_CORES
        '';
      }
      {
        name = "install";
        script = ''
          make install
        '';
      }
    ];

    meta = {
      description = "libnetfilter_queue — userspace API to packets queued by the kernel packet filter";
      homepage = "https://www.netfilter.org/projects/libnetfilter_queue/";
      license = "GPL-2.0-only";
    };
  }
