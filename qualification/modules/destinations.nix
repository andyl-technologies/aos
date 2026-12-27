##! Owns the publication destinations and the profile each one selects.
#
# A destination is one (surface role, registry tier, channel kind) triple. The
# exported table is closed: anything not listed here is not a destination and
# plan validation rejects it. The registry tier decides which channels exist
# and whether consumer-facing publication requires a staging promotion hop:
# - `production` registries carry every channel kind (`edge`, `candidate`,
#   `stable`) through a two-surface staging -> production pipeline gated by
#   `smoke`, `functional`, and `soak`.
# - `testing` registries carry `edge` only and allow direct single-surface
#   publication to `production/testing/edge` (`profile = "build"`, `after = []`)
#   without requiring a separate staging Hub, while keeping
#   `staging/testing/edge` valid when a maintainer configures a staging surface.
{
  config,
  lib,
  ...
}: let
  cfg = config.qualification;
  types = import ./_types.nix {inherit lib;};

  # Attribute keys double as the destination identity, so the key must agree
  # with the row; uniqueness then follows from attribute-set semantics.
  key = destination: "${destination.surface}/${destination.registry_tier}/${destination.channel}";

  destination = surface: registry_tier: channel: profile: {
    inherit surface registry_tier channel profile;
    # Production-tier consumer surfaces publish only what staging already holds.
    # Testing-tier production/edge publishes directly (after = []) so
    # experimental registries can target a single Hub or static surface.
    after = lib.optional (surface == "production" && registry_tier == "production") "staging";
  };

  # Only staging can precede another surface, and a staging destination
  # cannot wait on itself.
  orderedAfterStaging = row:
    builtins.all (role: role == "staging") row.after && (row.surface != "staging" || row.after == []);

  destinations = builtins.attrValues cfg.destinations;

  # An undeclared profile is reported by its own assertion; here it counts as
  # unreviewed/claimless so the messages do not depend on evaluation order.
  hasClaims = row:
    builtins.hasAttr row.profile cfg.profiles
    && cfg.profiles.${row.profile}.claims != "none";

  reviewedClaims = row:
    builtins.hasAttr row.profile cfg.profiles
    && (cfg.profiles.${row.profile}.claims == "none" || cfg.profiles.${row.profile}.review_threshold > 0);
in {
  options.qualification.destinations = lib.mkOption {
    type = lib.types.attrsOf types.destination;
    default = {};
    description = "Publication destinations keyed by `<surface>/<registry_tier>/<channel>`.";
  };

  config.qualification = {
    destinations = {
      "staging/testing/edge" = destination "staging" "testing" "edge" "build";
      "staging/production/edge" = destination "staging" "production" "edge" "build";
      "staging/production/candidate" = destination "staging" "production" "candidate" "build";
      "staging/production/stable" = destination "staging" "production" "stable" "build";
      "production/testing/edge" = destination "production" "testing" "edge" "build";
      "production/production/edge" = destination "production" "production" "edge" "smoke";
      "production/production/candidate" = destination "production" "production" "candidate" "functional";
      "production/production/stable" = destination "production" "production" "stable" "soak";
    };

    assertions = [
      {
        assertion = builtins.all (name: key cfg.destinations.${name} == name) (builtins.attrNames cfg.destinations);
        message = "Destination keys must equal `<surface>/<registry_tier>/<channel>`.";
      }
      {
        assertion = builtins.all (row: builtins.hasAttr row.profile cfg.profiles) destinations;
        message = "Destinations must select a declared profile.";
      }
      {
        assertion = builtins.all (row: row.registry_tier != "testing" || row.channel == "edge") destinations;
        message = "Testing registries carry the edge channel only.";
      }
      {
        # Supported channels publish assurance claims only after a human
        # review; edge makes no support promise and may rest on automated
        # evidence alone.
        assertion = builtins.all (row: row.channel == "edge" || reviewedClaims row) destinations;
        message = "Candidate and stable destinations with claims require at least one reviewer.";
      }
      {
        # Production-tier consumer surfaces always gate behind staging
        # qualification (`smoke`, `functional`, `soak`). Experimental `testing`
        # registries intentionally select `build` with `after = []` on
        # `production/testing/edge` so they can publish directly to one surface
        # without requiring a separate staging-to-production promotion hop.
        assertion = builtins.all (row:
          row.surface
          != "production"
          || row.registry_tier != "production"
          || (hasClaims row && row.after == ["staging"]))
        destinations;
        message = "Production-tier production destinations must select a profile with claims and follow staging.";
      }
      {
        assertion = builtins.all orderedAfterStaging destinations;
        message = "Destination prerequisites may name only the staging surface.";
      }
    ];
  };
}
