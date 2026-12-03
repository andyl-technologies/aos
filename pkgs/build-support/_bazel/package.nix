##! Installs an explicitly selected Bazel package through ordinary AOS fixup.
{
  pkgs,
  lib,
}: {
  pname,
  version,
  build,
  packageLabel,
  packageName ? pname,
  packageVersion ? version,
  extraPackages ? [],
  buildDeps ? [],
  runtimeDeps ? [],
  propagatedDeps ? [],
  meta ? {},
  platformSupport ? null,
  smokeTest ? null,
  module ? null,
  moduleDeps ? [],
  outputs ? null,
  outputPackages ? null,
  outputChecks ? null,
  disallowedReferences ? null,
  disallowedRequisites ? null,
  nukeRefsKeep ? null,
  NIX_LDFLAGS ? null,
  dontStrip ? null,
  dontPatchELF ? null,
  checks ? null,
  passthru ? {},
  preInstall ? "",
  postInstall ? "",
}: let
  installSpecs =
    [
      {
        label = packageLabel;
        name = packageName;
        version = packageVersion;
      }
    ]
    ++ extraPackages;
  installCommands =
    lib.concatMapStringsSep "\n" (spec: ''
      ${pkgs.buildPackages.python3}/bin/python3 ${../../../tools/bazel/metadata/install_package.py} \
        --build ${build} --label ${lib.escapeShellArg spec.label} \
        --name ${lib.escapeShellArg spec.name} --version ${lib.escapeShellArg spec.version} \
        --output "$out"
    '')
    installSpecs;
in
  pkgs.mkDerivation ({
      inherit pname version runtimeDeps propagatedDeps meta;
      src = null;
      sharedBuildCache = false;
      buildDeps = [pkgs.buildPackages.python3] ++ buildDeps;
      # Dynamic Bazel-linked binaries link libgcc_s from the AOS GCC runtime
      # toolchain; preserve it during reference scrubbing without polluting
      # each recipe's declared runtimeDeps (static binaries hold no reference).
      nukeRefsKeep =
        (
          if nukeRefsKeep != null
          then nukeRefsKeep
          else []
        )
        ++ [pkgs.gcc-libs];
      passthru = passthru // {bazelBuild = build;};
      phases = [
        {
          name = "install";
          script = ''
            ${preInstall}
            ${installCommands}
            ${postInstall}
          '';
        }
      ];
    }
    // lib.optionalAttrs (platformSupport != null) {inherit platformSupport;}
    // lib.optionalAttrs (smokeTest != null) {inherit smokeTest;}
    // lib.optionalAttrs (module != null) {inherit module moduleDeps;}
    // lib.optionalAttrs (outputs != null) {inherit outputs;}
    // lib.optionalAttrs (outputPackages != null) {inherit outputPackages;}
    // lib.optionalAttrs (outputChecks != null) {inherit outputChecks;}
    // lib.optionalAttrs (disallowedReferences != null) {inherit disallowedReferences;}
    // lib.optionalAttrs (disallowedRequisites != null) {inherit disallowedRequisites;}
    // lib.optionalAttrs (NIX_LDFLAGS != null) {inherit NIX_LDFLAGS;}
    // lib.optionalAttrs (dontStrip != null) {inherit dontStrip;}
    // lib.optionalAttrs (dontPatchELF != null) {inherit dontPatchELF;}
    // lib.optionalAttrs (checks != null) {inherit checks;})
