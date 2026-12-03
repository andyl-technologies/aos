##! Portable native configuration files with durable ownership receipts.
{
  stdenv,
  mkAosBazelFirstPartyPackage,
  mkAosCargoPackage,
  aosWorkspaceVendor,
  service-management,
}: let
  common = {
    pname = "aos-configuration-provider";
    version = "1";
    platformSupport = {
      build = [{os = ["linux" "darwin"];}];
      host = [{os = ["linux" "darwin"];}];
      target = [];
      role = "public-package";
    };
    module = ./_aos-configuration-provider;
    moduleDeps = [service-management];
    runtimeDeps = [];
    meta = {
      mainProgram = "aos-configuration-provider";
      description = "Durable portable configuration file reconciliation";
      license = "Apache-2.0";
    };
  };
in
  if stdenv.hostPlatform.isDarwin
  then
    mkAosCargoPackage (common
      // {
        cargoDeps = aosWorkspaceVendor;
        cargoRoot = "crates";
        cargoFlags = "-p aos-activation-config-files";
        cargoTestFlags = "-p aos-activation-config-files";
        preBuild = ''
          mkdir -p "$out/bin"
          cc -std=c11 -O2 -Wall -Wextra -Werror \
            ${./_aos-configuration-provider/account-lookup.c} \
            -o "$out/bin/aos-account-lookup"
          export AOS_ACCOUNT_LOOKUP="$out/bin/aos-account-lookup"
        '';
        doCheck = true;
      })
  else
    mkAosBazelFirstPartyPackage (common
      // {
        packageName = "aos-activation-config-files";
        packageVersion = "0.1.0";
        packageLabel = "//crates/activation/aos-activation-config-files:package";
        postInstall = ''
          cc -std=c11 -O2 -Wall -Wextra -Werror \
            ${./_aos-configuration-provider/account-lookup.c} \
            -o "$out/bin/aos-account-lookup"
          test -x "$out/bin/aos-configuration-provider"
          test -x "$out/bin/aos-account-lookup"
        '';
      })
