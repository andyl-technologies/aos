##! Shared builder for uutils Rust utility suites under `pkgs/tools/`.
##! Underscore prefix = not auto-discovered. Imported by uutils-*.nix files.
{
  lib,
  mkCargoPackage,
  fetchurl,
  fetchCargoDeps ? null,
  fetchCargoVendor ? null,
}: {
  repo,
  pname ? "uutils-${repo}",
  version,
  revision ? null,
  tag ? null,
  srcUrl ?
    if revision != null
    then "https://github.com/uutils/${repo}/archive/${revision}.tar.gz"
    else "https://github.com/uutils/${repo}/archive/refs/tags/${tag}.tar.gz",
  srcHash,
  cargoHash,
  useCargoVendor ? false,
  cargoDepsSourceRoot ? null,
  platformSupport ? lib.packagePlatform.presets.linuxAndDarwinPublic,
  description,
  license ? "MIT",
  mainProgram,
  toolCheck,
  extraAttrs ? {},
}: let
  src = fetchurl {
    urls = [srcUrl];
    hash = srcHash;
  };
  cargoFetcher =
    if useCargoVendor
    then fetchCargoVendor
    else fetchCargoDeps;
  cargoDeps = cargoFetcher (
    {
      inherit src;
      hash = cargoHash;
    }
    // lib.optionalAttrs (cargoDepsSourceRoot != null) {
      sourceRoot = cargoDepsSourceRoot;
    }
  );
in
  mkCargoPackage (
    {
      inherit platformSupport pname version src cargoDeps;
      doCheck = false;

      checks = {
        testing,
        self,
        ...
      }: {
        tool = testing.mkToolCheck (
          {
            pname = "tool-${pname}";
            tool = self;
          }
          // toolCheck self
        );
      };

      meta = {
        inherit description license mainProgram;
        homepage = "https://github.com/uutils/${repo}";
      };
    }
    // extraAttrs
  )
