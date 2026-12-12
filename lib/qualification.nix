##! Closed package-owned qualification probe authoring and projection.
{}: let
  schema = import ./qualification/schema.nix {};
  probes = import ./qualification/probes.nix {inherit schema;};
in
  schema.public // probes
