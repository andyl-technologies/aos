##! Adds installed user and system packages to authenticated login sessions.
{
  config,
  lib,
  dependencies ? {},
  package ? null,
  ...
}: let
  containerTarget = config.aos.initSystem.container or false;
  # Login follows the activated profile rather than image-only package paths.
  basePath = "/var/lib/profiles/system/current/bin:/var/lib/profiles/system/current/sbin";
  containerFallbackPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
  sessionPath = user:
    lib.concatStringsSep ":" (
      [
        "/run/wrappers/bin"
        "/var/lib/profiles/per-user/${user}/current/bin"
        "/var/lib/profiles/per-user/${user}/current/sbin"
      ]
      ++ lib.optionals (containerTarget && user != "root") [
        "/var/lib/profiles/per-user/root/current/bin"
        "/var/lib/profiles/per-user/root/current/sbin"
      ]
      ++ lib.optionals containerTarget [
        "/run/host/profile/bin"
        "/run/host/profile/sbin"
      ]
      ++ [
        "/var/lib/profiles/system/current/bin"
        "/var/lib/profiles/system/current/sbin"
      ]
      ++ (
        if containerTarget
        then [containerFallbackPath]
        else [basePath]
      )
    );
  rootContainerPath = sessionPath "root";
in {
  config = lib.optionalAttrs (package != null) (lib.mkIf ((config.aos.boot.stage or "host") == "host") {
    environment.sessionVariables.PATH = lib.mkDefault (sessionPath "@{PAM_USER}");
    aos.abilities.configuration.operations.file.effects.login-package-path.input = {
      path = "/etc/profile.d/10-apm-path.sh";
      mode = "0644";
      content =
        if containerTarget
        then ''
          # Resolve the current account rather than inheriting a caller's USER.
          aos_login_user=$(${dependencies.coreutils}/bin/id -un)
          case "$aos_login_user" in
            ""|*/*|.|..|root) export PATH="${rootContainerPath}" ;;
            *) export PATH="${sessionPath "$aos_login_user"}" ;;
          esac
          unset aos_login_user
        ''
        else ''
          # Resolve the current account rather than inheriting a caller's USER.
          aos_login_user=$(${dependencies.coreutils}/bin/id -un)
          case "$aos_login_user" in
            ""|*/*|.|..) ;;
            *) export PATH="${sessionPath "$aos_login_user"}" ;;
          esac
          unset aos_login_user
        '';
    };
  });
}
