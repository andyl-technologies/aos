##! MariaDB — Community relational database server
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  cmake,
  bison,
  git,
  pkg-config,
  perl,
  python3,
  boost,
  bzip2,
  curl,
  fmt,
  icu,
  jemalloc,
  libaio,
  libevent,
  liburing,
  libxcrypt,
  linux-pam,
  lz4,
  ncurses,
  numactl,
  openssl,
  pcre2,
  rpcsvc-proto,
  snappy,
  systemd,
  xz,
  zlib,
  zstd,
  openpam,
  stdenv,
  buildPackages,
  bash,
  coreutils,
  sed,
  writeShellScriptBin,
  service-management,
  aos-filesystem-provider,
}: let
  version = "12.3.3";
  isDarwin = stdenv.hostPlatform.isDarwin;
  isLinuxCross = stdenv.isCross && stdenv.hostPlatform.isLinux;
  source = fetchurl {
    urls = [
      "https://archive.mariadb.org/mariadb-${version}/source/mariadb-${version}.tar.gz"
    ];
    hash = "sha256-6Z1zn9SlX5oR3qe9IoeiYmc+KHVQrzBxyEad0r7AwWM=";
  };
  messagePackVersion = "2.1.1";
  messagePack = mkDerivation {
    pname = "msgpack-c";
    version = messagePackVersion;
    src = fetchurl {
      urls = [
        "https://github.com/msgpack/msgpack-c/archive/refs/tags/cpp-${messagePackVersion}.tar.gz"
      ];
      hash = "sha256-1r7xLZWYFqOcemly8/FsByTkx/8JJ+tZo1JH3IJntgk=";
    };

    buildDeps =
      if stdenv.isCross
      then [buildPackages.cmake]
      else [cmake];
    runtimeDeps = [];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd msgpack-c-cpp-${messagePackVersion}

          # This transition deliberately advances into the generic state
          # handler. Make that intent explicit for AOS's -Werror build.
          sed -i '/^            default:$/i\\            /* fall through */' \
            include/msgpack/unpack_template.h
        '';
      }
      {
        name = "configure";
        script = ''
          cmake -S . -B build \
            $cmakeFlags \
            -DCMAKE_INSTALL_PREFIX=$out \
            -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
            -DMSGPACK_ENABLE_CXX=OFF \
            -DMSGPACK_BUILD_EXAMPLES=OFF \
            -DMSGPACK_BUILD_TESTS=OFF
        '';
      }
      {
        name = "build";
        script = ''
          cmake --build build --parallel $NIX_BUILD_CORES
        '';
      }
      {
        name = "install";
        script = ''
          cmake --install build
        '';
      }
    ];

    meta = {
      description = "MessagePack C serialization library";
      homepage = "https://msgpack.org/";
      license = "BSL-1.0";
    };
  };

  # MariaDB exports six build-time generators for cross builds. Build that
  # small target with the native package set and import it into the Darwin
  # CMake graph so no Mach-O executable is ever run on Linux.
  nativeGenerators =
    if !isDarwin
    then null
    else
      buildPackages.mkDerivation {
        pname = "mariadb-build-generators";
        inherit version;
        src = source;

        buildDeps = [
          buildPackages.gnumake
          buildPackages.cmake
          buildPackages.bison
          buildPackages.git
          buildPackages.pkg-config
          buildPackages.perl
          buildPackages.python3
          buildPackages.ncurses
          buildPackages.openssl
        ];
        runtimeDeps = [buildPackages.fmt];
        propagatedDeps = [];

        phases = [
          {
            name = "unpack";
            script = ''
              tar xf $src
              cd mariadb-${version}
            '';
          }
          {
            name = "configure";
            script = ''
              cmake -S . -B build \
                -DCMAKE_INSTALL_PREFIX=$out \
                -DCMAKE_C_FLAGS="-ffile-prefix-map=$PWD=. -fdebug-prefix-map=$PWD=." \
                -DCMAKE_CXX_FLAGS="-ffile-prefix-map=$PWD=. -fdebug-prefix-map=$PWD=." \
                -DBUILD_CONFIG=mysql_release \
                -DFEATURE_SET=small \
                -DWITH_SSL=system \
                -DOPENSSL_ROOT_DIR=${buildPackages.openssl} \
                -DWITH_ZLIB=bundled \
                -DWITH_PCRE=bundled \
                -DWITH_LIBFMT=system \
                -DHAVE_SYSTEM_LIBFMT:BOOL=ON \
                -DLIBFMT_INCLUDE_DIR=${buildPackages.fmt}/include \
                -DLibfmt_core_h=${buildPackages.fmt}/include/fmt/core.h \
                -DCURSES_LIBRARY=${buildPackages.ncurses}/lib/libncursesw.so \
                -DCURSES_INCLUDE_PATH=${buildPackages.ncurses}/include \
                -DWITH_JEMALLOC:STRING=no \
                -DWITH_NUMA:BOOL=OFF \
                -DIGNORE_AIO_CHECK:BOOL=ON \
                -DWITH_SYSTEMD:STRING=no \
                -DWITH_UNIT_TESTS:BOOL=OFF \
                -DPLUGIN_AUTH_PAM:STRING=NO \
                -DAWS_SDK_EXTERNAL_PROJECT:BOOL=OFF
            '';
          }
          {
            name = "build";
            script = ''
              cmake --build build --parallel $NIX_BUILD_CORES \
                --target import_executables
            '';
          }
          {
            name = "install";
            script = ''
              cp build/import_executables.cmake import_executables.cmake
              mkdir -p "$out/bin"
              for generator in \
                comp_err comp_sql factorial uca-dump gen_lex_hash gen_lex_token; do
                generator_path=$(find build -type f -name "$generator" -perm -u+x -print -quit)
                test -n "$generator_path"
                cp "$generator_path" "$out/bin/$generator"
                sed -i \
                  "s|^  IMPORTED_LOCATION_RELWITHDEBINFO \".*/$generator\"$|  IMPORTED_LOCATION_RELWITHDEBINFO \"$out/bin/$generator\"|" \
                  import_executables.cmake
              done
              cp import_executables.cmake "$out/import_executables.cmake"
            '';
          }
        ];
      };
  control = writeShellScriptBin "mariadb-control" ''
    set -euo pipefail

    program_dir="''${0%/*}"
    case "''${1:-}" in
      init)
        config=$2
        state=$3
        if [[ ! -d "$state/mysql" ]]; then
          exec "$program_dir/mariadb-install-db" \
            --defaults-file="$config" \
            --auth-root-authentication-method=socket \
            --force \
            --skip-test-db
        fi
        ;;
      run)
        config=$2
        exec "$program_dir/mariadbd" --defaults-file="$config"
        ;;
      *) echo "usage: mariadb-control init CONFIG STATE | mariadb-control run CONFIG" >&2; exit 64 ;;
    esac
  '';
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "mariadb";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A client option group declaring a user and TCP port.";
        operation = "Read the group through my_print_defaults.";
        expected = "MariaDB prints the two normalized command-line options in declaration order.";
        argv = ["@out@/bin/my_print_defaults" "--defaults-file=@work@/primary/my.cnf" "client"];
        files = {
          "my.cnf" = "[client]\nuser=qualification\nport=4242\n";
        };
        stdout = "--user=qualification\n--port=4242\n";
        stderr = "";
      };
      badInput = {
        input = "An option file with an unterminated client group header.";
        operation = "Read the malformed option file through my_print_defaults.";
        expected = "MariaDB rejects the group syntax with status 2.";
        argv = [
          "@out@/bin/my_print_defaults"
          "--defaults-file=@work@/bad-input/my.cnf"
          "client"
        ];
        files = {
          "my.cnf" = "[client\nuser=qualification\n";
        };
        exitCode = 2;
        stdout = "";
      };
    };

    # MariaDB second-component changes are server-series upgrades,
    # requiring migration and incompatibility review.
    # https://mariadb.com/docs/server/clients-and-utilities/deployment-tools/mariadb-upgrade
    version = "=${version}";

    src = source;

    buildDeps =
      if isDarwin
      then [
        buildPackages.gnumake
        buildPackages.cmake
        buildPackages.bison
        buildPackages.git
        buildPackages.pkg-config
        buildPackages.perl
        buildPackages.python3
        buildPackages.rpcsvc-proto
      ]
      else [
        gnumake
        cmake
        bison
        git
        pkg-config
        perl
        python3
        boost.dev
        rpcsvc-proto
      ];
    runtimeDeps =
      if isDarwin
      then [
        boost
        boost.dev
        bzip2
        curl
        fmt
        icu
        jemalloc
        libevent
        lz4
        messagePack
        ncurses
        openpam
        openssl
        pcre2
        snappy
        xz
        zlib
        zstd
      ]
      else
        [
          boost
          bzip2
          curl
          fmt
          icu
          jemalloc
          libaio
          libevent
          liburing
          lz4
          messagePack
          ncurses
          numactl
          linux-pam
          # The server and backup tool link crypt directly on Linux.
          libxcrypt
          openssl
          pcre2
          snappy
          systemd
          xz
          zlib
          zstd
        ]
        ++ [bash coreutils sed control];
    propagatedDeps = [];
    module = ./_mariadb;
    moduleDeps = [service-management aos-filesystem-provider];

    phases = [
      {
        name = "unpack";
        script =
          if isDarwin
          then ''
            tar xf $src
            cd mariadb-${version}

            # Cross probes can leave these optional warning checks unset.
            # CMake still needs a valid condition in each generator expression.
            patch -p1 < ${./mariadb-patches/0001-valid-optional-zip-flags.patch}

            # MariaDB's generic hardening probe tests ELF-only -z flags with
            # CMake's cross static-library mode, which cannot reject linker
            # options. The AOS wrapper already injects the corresponding
            # Darwin hardening, so keep SECURITY_HARDENED enabled while
            # omitting only this inapplicable upstream ELF flag block.
            sed -i \
              's/IF(SECURITY_HARDENED AND /IF(SECURITY_HARDENED AND NOT APPLE AND /' \
              CMakeLists.txt

            # mysql.cc assumes every Apple SDK supplies the system libedit
            # compatibility header even after CMake selected MariaDB's bundled
            # readline implementation. The public source SDK intentionally has
            # no host-provided libedit; include the implementation selected by
            # MYSQL_CHECK_READLINE through MY_READLINE_INCLUDE_DIR instead.
            sed -i \
              '/#  include <editline\/readline.h>/a\#  include <history.h>' \
              client/mysql.cc
            sed -i \
              's|#  include <editline/readline.h>|#  include <readline.h>|' \
              client/mysql.cc
          ''
          else ''
            tar xf $src
            cd mariadb-${version}
          '';
      }
      {
        name = "configure";
        script =
          if isDarwin
          then ''
            AOS_FMT=${fmt} \
            AOS_LIBEVENT=${libevent} \
            AOS_MESSAGE_PACK=${messagePack} \
            AOS_NCURSES=${ncurses} \
            AOS_LZ4=${lz4} \
            AOS_BZIP2=${bzip2} \
            AOS_SNAPPY=${snappy} \
            AOS_ZSTD=${zstd} \
            AOS_BOOST_DEV=${boost.dev} \
            AOS_NATIVE_GENERATORS=${nativeGenerators} \
            "$CONFIG_SHELL" ${./_mariadb/configure-darwin.sh}
          ''
          else ''
            AOS_IS_LINUX_CROSS=${
              if isLinuxCross
              then "1"
              else "0"
            } \
            ${lib.optionalString isLinuxCross ''
              AOS_LINUX_SYSTEM_PROCESSOR=${stdenv.hostPlatform.parsed.cpu.name} \
            ''}AOS_FMT=${fmt} \
            AOS_LIBEVENT=${libevent} \
            AOS_MESSAGE_PACK=${messagePack} \
            AOS_NCURSES=${ncurses} \
            AOS_LZ4=${lz4} \
            AOS_BZIP2=${bzip2} \
            AOS_SNAPPY=${snappy} \
            AOS_ZSTD=${zstd} \
            AOS_LIBAIO=${libaio} \
            AOS_LIBURING=${liburing} \
            AOS_BOOST_DEV=${boost.dev} \
            "$CONFIG_SHELL" ${./_mariadb/configure-linux.sh}
          '';
      }
      {
        name = "build";
        script = ''
          (
            cd build
            make -j$NIX_BUILD_CORES
          )
        '';
      }
      {
        name = "install";
        script = ''
          AOS_IS_DARWIN=${
            if isDarwin
            then "1"
            else "0"
          } \
          AOS_IS_LINUX_CROSS=${
            if isLinuxCross
            then "1"
            else "0"
          } \
          ${lib.optionalString isLinuxCross ''
            AOS_STDENVC_CC=${stdenv.cc} \
          ''}AOS_BASH=${bash} \
          AOS_CONTROL=${control} \
          "$CONFIG_SHELL" ${./_mariadb/install.sh}
        '';
      }
    ];

    meta = {
      description = "MariaDB community relational database server";
      homepage = "https://mariadb.org/";
      license = "GPL-2.0-only";
    };

    checks = {
      testing,
      self,
      pkgs,
      ...
    }: let
      secret = name: name;
      evaluate = settings:
        lib.evalPackageModules {
          scope = ["package-check" "mariadb"];
          packages = [self];
          operatorModules = [{aos.mariadb = settings;}];
        };
      variants = [
        {
          tls = false;
          ca = false;
          admin = false;
          replication = false;
        }
        {
          tls = false;
          ca = false;
          admin = false;
          replication = true;
        }
        {
          tls = false;
          ca = false;
          admin = true;
          replication = false;
        }
        {
          tls = false;
          ca = false;
          admin = true;
          replication = true;
        }
        {
          tls = true;
          ca = false;
          admin = false;
          replication = false;
        }
        {
          tls = true;
          ca = false;
          admin = false;
          replication = true;
        }
        {
          tls = true;
          ca = false;
          admin = true;
          replication = false;
        }
        {
          tls = true;
          ca = false;
          admin = true;
          replication = true;
        }
        {
          tls = true;
          ca = true;
          admin = false;
          replication = false;
        }
        {
          tls = true;
          ca = true;
          admin = false;
          replication = true;
        }
        {
          tls = true;
          ca = true;
          admin = true;
          replication = false;
        }
        {
          tls = true;
          ca = true;
          admin = true;
          replication = true;
        }
      ];
      configFor = variant: {
        enable = true;
        bindAddress = "127.0.0.1";
        maxConnections = 200;
        tls =
          {enable = variant.tls;}
          // lib.optionalAttrs variant.tls {
            certificate.name = secret "tls-certificate";
            privateKey.name = secret "tls-private-key";
          }
          // lib.optionalAttrs variant.ca {
            ca.name = secret "tls-ca";
          };
        bootstrap =
          lib.optionalAttrs variant.admin {
            adminSql.name = secret "admin-bootstrap-sql";
          }
          // lib.optionalAttrs variant.replication {
            replicationSql.name = secret "replication-bootstrap-sql";
          };
      };
      evaluations = builtins.map (variant: evaluate (configFor variant)) variants;
      evaluated = builtins.elemAt evaluations ((builtins.length evaluations) - 1);
      plainEvaluated = builtins.head evaluations;
      disabled = evaluate {};
      assertionsHold = result:
        builtins.all (assertion: assertion.assertion) result.config.assertions;
      invalidTls = evaluate {
        enable = true;
        tls = {
          enable = true;
          certificate.name = secret "tls-certificate";
        };
      };
      disabledTlsCredentials = evaluate {
        tls.certificate.name = secret "tls-certificate";
      };
      disabledIncompleteTls = evaluate {
        tls.enable = true;
      };
      lifecycleConfig = pkgs.writeTextFile {
        name = "mariadb-lifecycle-config";
        destination = "/my.cnf";
        # This fixture exercises the packaged binary. Production paths come
        # only from typed operation outputs in the package module.
        text = ''
          [client]
          socket=/run/mariadb/mariadb.sock
          port=3306

          [mariadbd]
          bind-address=127.0.0.1
          port=3306
          socket=/run/mariadb/mariadb.sock
          pid-file=/run/mariadb/mariadb.pid
          datadir=/var/lib/aos-pkg-mariadb
          log-error=/var/log/mariadb/error.log
          character-set-server=utf8mb4
          collation-server=utf8mb4_uca1400_ai_ci
          max-connections=200
          skip-name-resolve=ON
          sql-mode=STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION
          skip-ssl
        '';
      };
      nativeTests = import ./_mariadb/native-tests.nix {inherit lib evaluations evaluated plainEvaluated disabled invalidTls disabledTlsCredentials disabledIncompleteTls;};
      contractHolds = builtins.all (value: value) (builtins.attrValues nativeTests);
    in {
      version = testing.mkToolCheck {
        pname = "storage-mariadb";
        tool = self;
        # Do not consult the host's /etc/my.cnf.d while checking the packaged
        # server binary.
        command = "mariadbd --no-defaults --version";
      };

      features = testing.mkVMTest {
        name = "storage-mariadb-features";
        rootfsDeps = [self];
        testScript = ''
          features=${self}/share/aos-build-features/mariadb-cmake-cache.txt
          grep '^BUILD_CONFIG:.*=mysql_release$' "$features"
          grep '^FEATURE_SET:.*=community$' "$features"
          grep '^WITH_SSL:.*=system$' "$features"
          grep '^WITH_ZLIB:.*=system$' "$features"
          grep '^WITH_ZSTD:.*=system$' "$features"
          grep '^WITH_PCRE:.*=system$' "$features"
          grep '^GRN_WITH_LIBEVENT:STRING=${libevent}$' "$features"
          grep '^GRN_WITH_MESSAGE_PACK:STRING=${messagePack}$' "$features"
          grep '^WITH_JEMALLOC:STRING=yes$' "$features"
          grep '^WITH_NUMA:BOOL=ON$' "$features"
          grep '^WITH_LIBURING:BOOL=ON$' "$features"
          grep '^WITH_ROCKSDB_BZip2:STRING=ON$' "$features"
          grep '^WITH_ROCKSDB_LZ4:STRING=ON$' "$features"
          grep '^WITH_ROCKSDB_Snappy:STRING=ON$' "$features"
          grep '^WITH_ROCKSDB_ZSTD:STRING=ON$' "$features"
          grep '^WITH_SYSTEMD:STRING=yes$' "$features"
          grep '^WITH_UNIT_TESTS:BOOL=ON$' "$features"
          grep '^AWS_SDK_EXTERNAL_PROJECT:BOOL=OFF$' "$features"
        '';
      };

      native-module-contract =
        if contractHolds
        then
          pkgs.runCommand "storage-mariadb-native-module-contract" {} ''
            mkdir -p "$out"
            printf '%s\n' PASS >"$out/result"
          ''
        else throw "the MariaDB native module contract checks failed";

      lifecycle = import ./_mariadb-tests/lifecycle.nix {
        inherit testing self;
        renderedFile = lifecycleConfig;
        coreutils = pkgs.coreutils;
        grep = pkgs.grep;
        iproute2 = pkgs.iproute2;
        sed = pkgs.sed;
      };
    };
  }
