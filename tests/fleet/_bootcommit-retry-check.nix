##! Exercises effective bootcommit retry dependencies with disposable manager units.
{
  lib,
  pkgs,
  transaction,
}: let
  candidates = name:
    builtins.filter
    (node: lib.drop (builtins.length node.identity - 3) node.identity == ["serviceManagement" "realize" name])
    (builtins.attrValues transaction.graph.nodes);
  required = name: let
    selected = candidates name;
  in
    if builtins.length selected != 1
    then throw "Bootcommit retry probe requires exactly one selected ${name} service effect"
    else (builtins.head selected).input;
  activation = required "control-plane.aos-activate";
  commit = required "configuration-evaluation.image-boot-commit";
  convergenceCandidates = candidates "package-profile-convergence.package-profile-convergence";
  convergence =
    if convergenceCandidates == []
    then null
    else required "package-profile-convergence.package-profile-convergence";
  unitName = service: let
    # The native handler uses the declared service name when no distinct
    # manager identity is authored; selected inputs preserve that null value.
    name =
      if service.manager_identity == null
      then service.service
      else service.manager_identity.name;
  in
    if name == ""
    then throw "Bootcommit retry probe requires a declared manager service name"
    else "${name}.service";
  hasConvergence = convergence != null && builtins.elem (unitName convergence) commit.dependencies.requires;
  roles =
    {
      inherit activation commit;
    }
    // lib.optionalAttrs hasConvergence {inherit convergence;};
  names = lib.mapAttrs (role: _: "aos-bootcommit-retry-probe-${role}.service") roles;
  mapping = lib.listToAttrs (lib.mapAttrsToList (role: service: {
      name = unitName service;
      value = names.${role};
    })
    roles);
  project = values: map (name: mapping.${name}) (builtins.filter (name: builtins.hasAttr name mapping) values);
  policy =
    lib.mapAttrs (_: service: {
      inherit (service.lifecycle) execution_model remain_after_exit restart restart_delay_millis start_timeout_millis;
      dependencies = {
        wants = project service.dependencies.wants;
        requires = project service.dependencies.requires;
        after = project service.dependencies.after;
      };
    })
    roles;
in
  # python
  ''
    RETRY_ROOT = "/run/aos-bootcommit-retry-probe"
    RETRY_NAMES = ${builtins.toJSON names}
    RETRY_POLICY = json.loads(${builtins.toJSON (builtins.toJSON policy)})
    RETRY_BASH = "${pkgs.bash}/bin/bash"
    RETRY_SYSTEMCTL = "${pkgs.systemd}/bin/systemctl"
  ''
  + builtins.readFile ./_bootcommit-retry-check.py
