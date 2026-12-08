##! Builds K3s's Traefik release, including its complete embedded dashboard.
{
  mkGoPackage,
  fetchurl,
  fetchGoModules,
  buildPackages,
}: let
  version = "3.7.13";
  src = fetchurl {
    name = "traefik-v${version}.tar.gz";
    urls = ["https://github.com/traefik/traefik/archive/refs/tags/v${version}.tar.gz"];
    hash = "sha256-wc/1kmF0De86OT6ixNfH0BhOuOs5yIQCsm6zs+RzW5Y=";
  };
  modules = fetchGoModules {
    inherit src;
    name = "k3s-traefik-go-modules";
    hash = "sha256-iGtGGy3jsM5KnoWK097xcsBd1GhxuhseytW/bjeyy7w=";
  };
  dashboard = import ./_k3s-dashboard.nix {
    inherit src version buildPackages;
  };
in
  mkGoPackage {
    pname = "k3s-traefik";
    inherit version src;
    goModules = modules;
    goPackage = "./cmd/traefik";
    goOutput = "traefik";
    goEnv = {
      GOTOOLCHAIN = "local";
    };
    ldflags = "-s -w -X github.com/traefik/traefik/v3/pkg/version.Version=${version}";
    doCheck = false;
    runtimeDeps = [];
    passthru.evidenceSources = dashboard.passthru.evidenceSources;
    postUnpack = ''
      mkdir -p webui/static
      cp -r ${dashboard}/. webui/static/
      test -s webui/static/index.html
    '';
    postInstall = ''
      mkdir -p "$out/share/licenses/traefik"
      cp LICENSE.md "$out/share/licenses/traefik/"
    '';
    meta = {
      description = "Traefik ingress proxy and dashboard for K3s";
      homepage = "https://traefik.io/traefik/";
      license = "MIT";
    };
  }
