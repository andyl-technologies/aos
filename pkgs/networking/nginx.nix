##! nginx — High-performance HTTP and reverse proxy server
{
  mkDerivation,
  mkUpstream,
  gnumake,
  lib,
  openssl,
  pcre2,
  zlib,
  stdenv,
  service-management,
  aos-filesystem-provider,
}: let
  upstream = mkUpstream {
    schema = "aos.package-update/v1";
    unitId = "nginx-1";
    family = "nginx";
    stream = "1";
    owner = "pkgs/networking/nginx.nix";
    classification = "automatic";
    package = {
      currentVersion = "1.31.5";
      versionProjection = {
        kind = "component-field";
        component = "main";
        field = "comparisonVersion";
      };
    };
    components.main = {
      current = {
        upstreamId = "release-1.31.5";
        comparisonVersion = "1.31.5";
      };
      discovery = {
        primary = {
          provider = "github-tags";
          repository = "nginx/nginx";
          tagPrefix = "release-";
        };
        advisors.repology.project = "nginx";
      };
      releasePolicy = {
        strategy = "latest-in-series";
        versionScheme = "semver";
        series.major = 1;
        allowPrerelease = false;
        minimumAgeDays = 3;
      };
      sources.source = {
        fetcher = "fetchurl";
        urlTemplates = [
          {
            scheme = "https";
            authority = "nginx.org";
            path = [
              "download"
              {
                parts = [
                  {literal = "nginx-";}
                  {
                    componentField = {
                      component = "main";
                      field = "comparisonVersion";
                    };
                  }
                  {literal = ".tar.gz";}
                ];
              }
            ];
          }
        ];
        hash = "sha256-6VFgfVNINmJL02trRacdv7BVI33q43ONprvzJw2tonk=";
        hashMode = "flat";
        allowedRedirectHosts = ["nginx.org"];
      };
    };
    policy = {
      lifecycle = "supported";
      riskFloor = "high";
    };
  };
  version = upstream.version;
  linkerOptions =
    if stdenv.hostPlatform.isDarwin
    then "-L${openssl}/lib -L${pcre2}/lib -L${zlib}/lib -Wl,-rpath,${openssl}/lib -Wl,-rpath,${pcre2}/lib -Wl,-rpath,${zlib}/lib"
    else "-L${openssl}/lib -L${pcre2}/lib -L${zlib}/lib -Wl,-rpath,${openssl}/lib:${pcre2}/lib:${zlib}/lib";
in
  mkDerivation {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
        {
          abi = ["darwin"];
          cpu = ["x86_64" "aarch64"];
          os = ["darwin"];
        }
      ];
      target = [];
      role = "public-package";
    };
    pname = "nginx";
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "Nginx reports successful configuration validation.";
        "files" = {
          "nginx.conf" = "daemon off;\nmaster_process off;\nerror_log stderr;\npid @work@/primary/nginx.pid;\nevents {}\nhttp {}\n";
        };
        "input" = "A minimal Nginx configuration with empty events and HTTP blocks.";
        "operation" = "Parse and validate the configuration through nginx -t.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/nginx"
              "-t"
              "-p"
              "@work@/primary/"
              "-c"
              "nginx.conf"
            ];
            "exit_code" = 0;
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "Nginx rejects the unknown directive with status 1.";
        "files" = {
          "nginx.conf" = "qualification_directive_does_not_exist on;\n";
        };
        "input" = "An Nginx configuration containing an unknown top-level directive.";
        "operation" = "Parse and validate the malformed configuration through nginx -t.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/nginx"
              "-t"
              "-p"
              "@work@/bad-input/"
              "-c"
              "nginx.conf"
            ];
            "exit_code" = 1;
            "observes_rejection" = true;
          }
        ];
      };
    };

    # Configuration directives can be removed within the 1.x series.
    # https://nginx.org/en/CHANGES
    version = "=${version}";

    src = upstream.components.main.sources.source;
    update = upstream.forPackage {member = "nginx";};

    buildDeps = [gnumake];
    runtimeDeps = [openssl pcre2 zlib];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd nginx-${version}
        '';
      }
      {
        name = "configure";
        script = ''
          ${
            if stdenv.hostPlatform.isDarwin
            then ''
                            # Nginx's crossbuild option selects the target OS, but its
                            # feature harness still attempts to execute probe binaries.
                            # Darwin capabilities are compile/link probes here; the one
                            # explicit historical kqueue bug probe remains conservative.
                            sed -i '0,/ngx_feature_run=yes/s//ngx_feature_run=no/' auto/cc/name
                            sed -i 's/ngx_feature_run=yes/ngx_feature_run=no/g' auto/os/darwin auto/unix
              sed -i "s|/bin/sh|$CONFIG_SHELL|g" auto/feature
              sed -i 's/if $NGX_AUTOTEST >\/dev\/null 2>\&1; then/if true; then/' auto/endianness

                            # All supported Darwin targets use the LP64 ABI. Nginx's
                            # bespoke sizeof probe unconditionally executes its output,
                            # unlike the feature harness disabled above, so provide the
              # target ABI values while retaining the compile/link probe.
                            sed -i '
                              /^if \[ -x \$NGX_AUTOTEST \]; then$/,/^fi$/c\
              case "$ngx_type" in\
                int|sig_atomic_t) ngx_size=4 ;;\
                *) ngx_size=8 ;;\
              esac\
              echo " $ngx_size bytes"
              ' auto/types/sizeof

              # Upstream implements file AIO only for FreeBSD and Linux. Its
              # kqueue probe is too weak for Darwin's sigevent layout and
              # otherwise enables FreeBSD-only source that cannot compile.
            ''
            else ""
          }
          ./configure \
            ${
            if stdenv.hostPlatform.isDarwin
            then "--crossbuild=Darwin:23.0:${stdenv.hostPlatform.darwinArch}"
            else ""
          } \
            --prefix=$out \
            --sbin-path=$out/bin/nginx \
            --modules-path=$out/lib/nginx/modules \
            --conf-path=/etc/nginx/nginx.conf \
            --error-log-path=/var/log/nginx/error.log \
            --http-log-path=/var/log/nginx/access.log \
            --pid-path=/run/nginx/nginx.pid \
            --lock-path=/run/nginx/nginx.lock \
            --http-client-body-temp-path=/var/lib/nginx/client_body \
            --http-proxy-temp-path=/var/lib/nginx/proxy \
            --http-fastcgi-temp-path=/var/lib/nginx/fastcgi \
            --http-uwsgi-temp-path=/var/lib/nginx/uwsgi \
            --http-scgi-temp-path=/var/lib/nginx/scgi \
            --user=nginx \
            --group=nginx \
            --with-compat \
            ${
            if stdenv.hostPlatform.isDarwin
            then ""
            else "--with-file-aio"
          } \
            --with-threads \
            --with-http_ssl_module \
            --with-http_v2_module \
            --with-http_v3_module \
            --with-http_realip_module \
            --with-http_addition_module \
            --with-http_sub_module \
            --with-http_dav_module \
            --with-http_flv_module \
            --with-http_mp4_module \
            --with-http_gunzip_module \
            --with-http_gzip_static_module \
            --with-http_auth_request_module \
            --with-http_random_index_module \
            --with-http_secure_link_module \
            --with-http_slice_module \
            --with-http_stub_status_module \
            --with-mail \
            --with-mail_ssl_module \
            --with-stream \
            --with-stream_ssl_module \
            --with-stream_ssl_preread_module \
            --with-pcre-jit \
            --with-cc-opt="${
            if stdenv.hostPlatform.isDarwin
            then "-Wno-deprecated-declarations "
            else ""
          }-I${openssl}/include -I${pcre2}/include -I${zlib}/include" \
            --with-ld-opt="${linkerOptions}"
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
          installRoot="$TMPDIR/nginx-install"
          make install DESTDIR="$installRoot"
          mkdir -p "$out"
          cp -a "$installRoot$out/." "$out/"
          mkdir -p "$out/share/nginx"
          cp conf/mime.types "$out/share/nginx/mime.types"
          test -x $out/bin/nginx
          test -s $out/share/nginx/mime.types
        '';
      }
    ];

    module = ./_nginx;
    moduleDeps = [service-management aos-filesystem-provider];

    meta = {
      description = "nginx — high-performance HTTP and reverse proxy server";
      homepage = "https://nginx.org";
      license = "BSD-2-Clause";
      mainProgram = "nginx";
    };

    checks = {
      testing,
      self,
      pkgs,
      ...
    }: let
      credential = name: name;
      evaluate = settings:
        lib.evalPackageModules {
          scope = ["test" "nginx"];
          packages = [self];
          operatorModules = [
            {
              aos.services.nginx = settings;
              # These checks inspect the merged contract without invoking it.
              aos.abilities.serviceManagement.operations.realize.handler.program = self;
            }
          ];
        };
      disabled = evaluate {};
      cleartext = evaluate {
        enable = true;
        workerProcesses = 2;
        upstreams.application.servers = [{address = "127.0.0.1:3000";}];
        virtualHosts.default = {
          listen = [8080];
          serverNames = ["example.test"];
          locations."/".proxyPass = "http://application";
        };
      };
      tls = evaluate {
        enable = true;
        virtualHosts.default = {
          listen = [8443];
          tls.enable = true;
        };
        tlsCredentials = {
          certificate.name = credential "tls-certificate";
          privateKey.name = credential "tls-private-key";
        };
      };
      nativeTests = import ./_nginx/native-tests.nix {inherit lib self evaluate disabled cleartext tls;};
      contractHolds = builtins.all (value: value) (builtins.attrValues nativeTests);
    in
      {
        version = testing.mkToolCheck {
          pname = "tool-nginx";
          tool = self;
          command = "nginx -V 2>&1";
        };

        native-contract =
          if contractHolds
          then
            pkgs.runCommand "nginx-production-native-contract" {} ''
              mkdir -p "$out"
              printf '%s\n' PASS >"$out/result"
            ''
          else throw "the nginx native module contract checks failed";
      }
      // lib.optionalAttrs (
        pkgs.stdenv.hostPlatform.isLinux
        && builtins.elem pkgs.stdenv.hostPlatform.constraints.cpu ["aarch64" "x86_64"]
      ) {
        openssl-consumption = lib.mkArtifactConsumptionAudit {
          inherit pkgs;
          name = "nginx-openssl-linkage";
          consumer = self;
          consumerPath = "/bin/nginx";
          provider = openssl;
          providerPath = "/lib/libssl.so.4";
          targetPlatform = {
            system = pkgs.stdenv.hostPlatform.constraints.os;
            architecture = pkgs.stdenv.hostPlatform.constraints.cpu;
          };
          soname = "libssl.so.4";
          needed = [
            "libc.so.6"
            "libcrypto.so.4"
            "libpcre2-8.so.0"
            "libssl.so.4"
            "libz.so.1"
          ];
          searchPath = [
            "${pkgs.stdenv.glibc}/lib"
            "${openssl}/lib"
            "${pcre2}/lib"
            "${zlib}/lib"
          ];
          searchPathKind = "runpath";
          symbols = [
            {
              name = "SSL_read";
              version = "OPENSSL_4.0.0";
            }
          ];
          loader = "${pkgs.stdenv.glibc}/lib/${pkgs.stdenv.hostPlatform.dynamicLinker}";
          inspector = pkgs.buildPackages.aos;
        };
      };
  }
