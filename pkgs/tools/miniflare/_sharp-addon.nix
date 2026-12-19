##! Builds Sharp's native addon against AOS image libraries.
{
  mkDerivation,
  fetchurl,
  lib,
  buildPackages,
  stdenv,
  nodejs,
  nodeModules,
  vips,
}: let
  version = "0.35.4";
  nodeAddonApi = fetchurl {
    urls = ["https://github.com/nodejs/node-addon-api/archive/refs/tags/v8.9.2.tar.gz"];
    hash = "0sg244s6vshzcfnicxra6dv4466aicdq3l5dfrvh28avw187nbkn";
  };
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
  targetArch =
    if stdenv.hostPlatform.isAarch64
    then "arm64"
    else "x64";
in
  mkDerivation {
    pname = "sharp-addon";
    inherit version;
    src = null;
    buildDeps = [buildPackages.nodejs buildPackages.python3 buildPackages.gnumake buildPackages.pkg-config buildPackages.binutils];
    runtimeDeps = [nodejs vips];
    passthru.evidenceSources = [nodeAddonApi nodeModules];
    phases =
      [
        {
          name = "unpack";
          script = ''
            cp -R ${nodeModules} node_modules
            chmod -R u+w node_modules
            # The addon must use AOS libvips, never optional npm binaries.
            rm -rf node_modules/@img/sharp-*
            mkdir -p node_modules/node-addon-api
            tar xf ${nodeAddonApi} --strip-components=1 -C node_modules/node-addon-api
          '';
        }
        {
          name = "build";
          script =
            ''
              export SHARP_FORCE_GLOBAL_LIBVIPS=1
              export npm_config_arch=${targetArch}
            ''
            + lib.optionalString isDarwinCross ''
              export npm_config_platform=darwin
              export npm_config_libc=""
              DARWIN_TOOLS=$TMPDIR/darwin-tools
              mkdir -p "$DARWIN_TOOLS"
              cat > "$DARWIN_TOOLS/xcodebuild" <<'XCODEBUILDEOF'
              #!${buildPackages.bash}/bin/bash
              case "$*" in
                -version)
                  printf '%s\n' 'Xcode 16.0' 'Build version AOS'
                  ;;
                -showsdks)
                  printf '%s\n' 'macOS SDKs:' 'macOS ${stdenv.sdkVersion} -sdk macosx'
                  ;;
                *)
                  printf 'unsupported xcodebuild query:' >&2
                  printf ' %s' "$@" >&2
                  printf '\n' >&2
                  exit 2
                  ;;
              esac
              XCODEBUILDEOF
              cat > "$DARWIN_TOOLS/libtool" <<'LIBTOOLEOF'
              #!${buildPackages.bash}/bin/bash
              output=
              inputs=()
              while [ "$#" -gt 0 ]; do
                case "$1" in
                  -static)
                    shift
                    ;;
                  -o)
                    output=$2
                    shift 2
                    ;;
                  *)
                    inputs+=("$1")
                    shift
                    ;;
                esac
              done
              if [ -z "$output" ]; then
                printf '%s\n' 'libtool: missing -o output' >&2
                exit 2
              fi
              exec ${stdenv.cc}/bin/ar crs "$output" "''${inputs[@]}"
              LIBTOOLEOF
              cat > "$DARWIN_TOOLS/xcrun" <<'XCRUNEOF'
              #!${buildPackages.bash}/bin/bash
              if [ "$1" = "--sdk" ]; then
                shift 2
              fi
              case "$1" in
                --show-sdk-path|--show-sdk-platform-path)
                  printf '%s\n' '${stdenv.sdk}'
                  ;;
                --show-sdk-version|--show-sdk-platform-version)
                  printf '%s\n' '${stdenv.sdkVersion}'
                  ;;
                --show-sdk-build-version)
                  printf '%s\n' 'AOS'
                  ;;
                *)
                  printf 'unsupported xcrun query:' >&2
                  printf ' %s' "$@" >&2
                  printf '\n' >&2
                  exit 2
                  ;;
              esac
              XCRUNEOF
              chmod +x \
                "$DARWIN_TOOLS/libtool" \
                "$DARWIN_TOOLS/xcodebuild" \
                "$DARWIN_TOOLS/xcrun"
              export PATH="$DARWIN_TOOLS:$PATH"
            ''
            + ''
              cd node_modules/sharp/src
              ${buildPackages.nodejs}/bin/node \
                ${buildPackages.nodejs}/lib/node_modules/npm/node_modules/node-gyp/bin/node-gyp.js \
                rebuild --release --arch=${targetArch} --nodedir=${nodejs} \
                --python=${buildPackages.python3}/bin/python3${lib.optionalString isDarwinCross ''                \
                               -- \
                               -f make-mac \
                               -DOS=mac \
                               -Dtarget_arch=${targetArch} \
                               -Dmac_deployment_target=${stdenv.deploymentTarget}''}
            '';
        }
      ]
      ++ (
        if stdenv.isCross
        then []
        else [
          {
            name = "check";
            script = ''
              ${buildPackages.nodejs}/bin/node <<'JS'
              const assert = require('node:assert/strict');
              const sharp = require('../');

              async function checkFormats() {
                for (const format of ['png', 'jpeg', 'webp', 'avif', 'tiff', 'gif']) {
                  const encoded = await sharp({
                    create: {
                      width: 32, height: 24, channels: 3,
                      background: { r: 180, g: 70, b: 30 }
                    }
                  }).toFormat(format).toBuffer();
                  const decoded = await sharp(encoded).raw().toBuffer({ resolveWithObject: true });
                  assert.equal(decoded.info.width, 32);
                  assert.equal(decoded.info.height, 24);
                  assert.ok(decoded.data[0] > decoded.data[2], format);
                }
                const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="12" height="9"><rect width="12" height="9" fill="red"/></svg>');
                const rendered = await sharp(svg).raw().toBuffer({ resolveWithObject: true });
                assert.equal(rendered.info.width, 12);
                assert.equal(rendered.info.height, 9);
                assert.equal(rendered.data[0], 255);
                console.log('Sharp source addon: six format round trips and SVG rendering passed');
              }
              checkFormats().catch(error => { console.error(error); process.exitCode = 1; });
              JS
            '';
          }
        ]
      )
      ++ [
        {
          name = "install";
          script =
            ''
              mkdir -p "$out/lib" "$out/share/licenses/sharp-addon"
              cp build/Release/sharp-*.node "$out/lib/"
            ''
            + (
              if stdenv.hostPlatform.isDarwin
              then ''
                for addon in "$out"/lib/*.node; do
                  set --
                  for runtime_path in $(${stdenv.cc}/bin/objdump --macho --dylibs-used --rpaths "$addon" | grep -o '/nix/store/[^[:space:]/]*' | sort -u); do
                    set -- "$@" -e "$runtime_path"
                  done
                  nuke-refs "$@" "$addon"
                done
              ''
              else ''
                # Native addons need the same compiler-reference cleanup as shared
                # libraries, while retaining every linked runtime search path.
                for addon in "$out"/lib/*.node; do
                  set --
                  for runtime_path in $(patchelf --print-rpath "$addon" | tr ':' ' '); do
                    case "$runtime_path" in
                      /nix/store/*) set -- "$@" -e "$runtime_path" ;;
                    esac
                  done
                  nuke-refs "$@" "$addon"
                done
              ''
            )
            + ''
              cp ../LICENSE "$out/share/licenses/sharp-addon/"
              cp ../../node-addon-api/LICENSE.md "$out/share/licenses/sharp-addon/node-addon-api-LICENSE.md"
            '';
        }
      ];
    meta = {
      description = "Sharp native image-processing addon built from source";
      homepage = "https://sharp.pixelplumbing.com/";
      license = "Apache-2.0 AND MIT";
    };
  }
