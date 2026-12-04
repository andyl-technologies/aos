##! Cyrus SASL — Pluggable authentication framework
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  pkg-config,
  file,
  krb5,
  libxcrypt,
  openssl,
  sqlite,
  stdenv,
  buildPackages,
}: let
  version = "2.1.28";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "cyrus-sasl";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-lsasl2"];
      compileStderr = "";
      primary = {
        input = "The ASCII bytes 42.";
        operation = "Encode and decode the bytes with the SASL Base64 utility API.";
        expected = "The API returns the expected value and the consumer prints the fixed success line.";
        source = "#include <stdio.h>\n#include <string.h>\n#include <sasl/saslutil.h>\n\nint main(void) {\n    char encoded[16];\n    char decoded[16];\n    unsigned encoded_length = 0;\n    unsigned decoded_length = 0;\n    if (sasl_encode64(\"42\", 2, encoded, sizeof(encoded), &encoded_length) != SASL_OK\n        || encoded_length != 4 || strcmp(encoded, \"NDI=\") != 0\n        || sasl_decode64(encoded, encoded_length, decoded, sizeof(decoded), &decoded_length) != SASL_OK\n        || decoded_length != 2 || memcmp(decoded, \"42\", 2) != 0) {\n        return 2;\n    }\n    return puts(\"cyrus-sasl api passed\") == EOF;\n}\n";
        output = "primary-consumer";
        stdout = "cyrus-sasl api passed\n";
      };
      badInput = {
        input = "A Base64 string containing characters outside the alphabet.";
        operation = "Decode the malformed text with sasl_decode64.";
        expected = "The API reports rejection and the consumer emits the fixed diagnostic and rejection status.";
        source = "#include <stdio.h>\n#include <sasl/saslutil.h>\n\nint main(void) {\n    char output[16];\n    unsigned output_length = 0;\n    if (sasl_decode64(\"%%%?\", 4, output, sizeof(output), &output_length) == SASL_OK) {\n        return 2;\n    }\n    fputs(\"cyrus-sasl rejected invalid input\\n\", stderr);\n    return 7;\n}\n";
        output = "bad-input-consumer";
        stderr = "cyrus-sasl rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/cyrusimap/cyrus-sasl/releases/download/cyrus-sasl-${version}/cyrus-sasl-${version}.tar.gz"
      ];
      hash = "sha256-fM/Gq9Ae1nwaCSSzU+Um8bdmsh9C1FYu5jWo6/xbs4w=";
    };

    buildDeps = [gnumake pkg-config file];
    runtimeDeps =
      [krb5 openssl sqlite]
      ++ (
        if stdenv.hostPlatform.isLinux
        then [libxcrypt]
        else []
      );
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script =
          ''
            tar xf $src
            cd cyrus-sasl-${version}

            # Cyrus SASL 2.1.28 relied on transitive time declarations which
            # current C compilers no longer accept. Both files call time(), and
            # saslutil.c additionally calls clock().
            sed -i '1i #include <time.h>' lib/saslutil.c plugins/cram.c
            # Libtool's generated configure test hard-codes a host FHS path.
            sed -i 's|/usr/bin/file|${buildPackages.file}/bin/file|g' configure
          ''
          + (
            if stdenv.isCross && stdenv.hostPlatform.isDarwin
            then ''
              # Modern Clang rejects pointer-to-array and pointer-to-struct
              # arguments where this legacy scrub helper expects bytes.
              sed -i \
                -e 's/MD5_memset(&k_ipad,/MD5_memset(k_ipad,/' \
                -e 's/MD5_memset(&k_opad,/MD5_memset(k_opad,/' \
                -e 's/MD5_memset(&tk,/MD5_memset(tk,/' \
                -e 's/MD5_memset(&hmac,/MD5_memset((POINTER) \&hmac,/' \
                -e 's/MD5_memset(hmac, 0/MD5_memset((POINTER) hmac, 0/' \
                saslauthd/md5.c
            ''
            else ""
          );
      }
      {
        name = "configure";
        script =
          if stdenv.isCross && stdenv.hostPlatform.isDarwin
          then ''
            # Cyrus SASL uses K&R-style prototype compatibility macros. C23
            # changes empty parameter lists to mean no parameters, so build
            # this release in the dialect its configure logic expects.
            export CFLAGS="''${CFLAGS:-} -std=gnu17"

            # makemd5 generates a target header and executes on Linux. Isolate
            # its compiler from target SDK paths and arm64 PAC hardening.
            native_cc="$BUILD_CC"
            mkdir -p .aos-build-tools
            cat > .aos-build-tools/cc-for-build <<EOF
            #!$CONFIG_SHELL
            native_hardening=
            for token in \$AOS_HARDENING_ENABLE; do
              case "\$token" in
                pacret) ;;
                *) native_hardening="\$native_hardening \$token" ;;
              esac
            done
            export AOS_HARDENING_ENABLE="\$native_hardening"
            unset AOS_TARGET_ARCH AOS_TARGET_PLATFORM
            unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH
            unset MACOSX_DEPLOYMENT_TARGET NIX_CFLAGS_COMPILE NIX_LDFLAGS SDKROOT
            exec "$native_cc" "\$@"
            EOF
            chmod +x .aos-build-tools/cc-for-build
            export CC_FOR_BUILD="$PWD/.aos-build-tools/cc-for-build"
            export CPPFLAGS_FOR_BUILD=
            export LDFLAGS_FOR_BUILD=

            # MIT Kerberos installs the SPNEGO mechanism and all of the
            # configure test's GSSAPI symbols linked successfully. The final
            # probe enumerates mechanisms at runtime, which a Linux builder
            # cannot do with the Mach-O test executable.
            export ac_cv_gssapi_supports_spnego=yes
            ./configure \
              $configureFlags \
              --prefix=$out \
              --enable-shared \
              --enable-static \
              --enable-gssapi \
              --enable-scram \
              --with-openssl=${openssl} \
              --with-sqlite3=${sqlite}
          ''
          else
            lib.optionalString (stdenv.isCross && stdenv.hostPlatform.isLinux) ''
              # MIT Kerberos includes SPNEGO; configure otherwise tries to run
              # its mechanism-enumeration executable while cross compiling.
              export ac_cv_gssapi_supports_spnego=yes
            ''
            + ''
              # Cyrus SASL uses K&R-style prototype compatibility macros. C23
              # changes empty parameter lists to mean no parameters, so build
              # this release in the dialect its configure logic expects.
              export CFLAGS="''${CFLAGS:-} -std=gnu17"

              ./configure \
                $configureFlags \
                --prefix=$out \
                --enable-shared \
                --enable-static \
                --enable-gssapi \
                --enable-scram \
                --with-openssl=${openssl} \
                --with-sqlite3=${sqlite}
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
        script =
          if stdenv.hostPlatform.isDarwin
          then ''
            # Keep upstream's replacement SASL2 framework, but root its
            # otherwise hard-coded /Library destination in this package.
            make install framedir="$out/Library/Frameworks/SASL2.framework"
          ''
          else ''
            make install
          '';
      }
    ];

    checks = {
      testing,
      self,
      ...
    }: {
      cli = testing.mkToolCheck {
        pname = "tool-sasl2";
        tool = self;
        command = "${self}/sbin/pluginviewer -s";
      };

      soname = testing.mkSONAMECheck {
        pkg = self;
        libs = ["libsasl2.so"];
      };
    };

    meta = {
      description = "Cyrus Simple Authentication and Security Layer";
      homepage = "https://www.cyrusimap.org/sasl/";
      license = "BSD-3-Clause";
    };
  }
