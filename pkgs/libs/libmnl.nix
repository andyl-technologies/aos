##! libmnl — Minimalistic Netlink library
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "1.0.5";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "libmnl";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-lmnl"];
      primary = {
        input = "A buffer for one Netlink request header.";
        operation = "Construct the header and validate its declared message length.";
        expected = "libmnl recognizes the complete header as a valid message.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"libmnl primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"libmnl rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <linux/netlink.h>\n#include <libmnl/libmnl.h>\nint main(void) {\n    char buffer[4096] = {0};\n    struct nlmsghdr *header = mnl_nlmsg_put_header(buffer);\n    header->nlmsg_type = 42;\n    return header->nlmsg_len == NLMSG_HDRLEN && mnl_nlmsg_ok(header, header->nlmsg_len) ? pass() : 2;\n}\n\n";
        stdout = "libmnl primary passed\n";
      };
      badInput = {
        input = "A Netlink buffer one byte shorter than its declared header.";
        operation = "Validate the truncated length through mnl_nlmsg_ok.";
        expected = "libmnl rejects the incomplete message.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"libmnl primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"libmnl rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <linux/netlink.h>\n#include <libmnl/libmnl.h>\nint main(void) {\n    char buffer[4096] = {0};\n    struct nlmsghdr *header = mnl_nlmsg_put_header(buffer);\n    if (mnl_nlmsg_ok(header, NLMSG_HDRLEN - 1)) return 2;\n    return reject();\n}\n\n";
        stderr = "libmnl rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://www.netfilter.org/projects/libmnl/files/libmnl-${version}.tar.bz2"
      ];
      hash = "sha256-J0ubkZ7zFSv7PaOhPJUN1g1uK81UIw/+yimNA7QNBSU=";
    };

    buildDeps = [gnumake];
    runtimeDeps = [];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd libmnl-${version}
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

    checks = {
      testing,
      self,
      pkgs,
    }: {
      link = testing.mkLinkCheck {
        pname = "lib-libmnl";
        library = self;
        libs = ["-lmnl"];
        testSource = ''
          #include <libmnl/libmnl.h>
          #include <stdio.h>
          int main() {
            /* mnl_socket_open may fail in sandbox; we test symbol resolution */
            struct mnl_socket *nl = mnl_socket_open(0);
            if (nl) mnl_socket_close(nl);
            printf("libmnl: PASS\n");
            return 0;
          }
        '';
      };
    };

    meta = {
      description = "libmnl — minimalistic Netlink communication library";
      homepage = "https://www.netfilter.org/projects/libmnl/";
      license = "LGPL-2.1-or-later";
    };
  }
