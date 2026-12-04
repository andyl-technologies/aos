##! Concise, closed constructor for conventional single-source GitHub units.
{mkUpstream}: {
  unitId,
  family,
  member ? family,
  stream,
  owner,
  classification ? "automatic",
  version,
  upstreamId,
  repository,
  provider ? "github-tags",
  tagPrefix ? "",
  repology ? null,
  major ? null,
  minor ? null,
  versionScheme ? "semver",
  minimumAgeDays ? 3,
  source,
  security ? null,
  artifacts ? {},
  riskFloor ? "normal",
  repairScope ? [],
  lifecycle ? "supported",
  successorUnit ? null,
  cohort ? null,
}: let
  advisors =
    if repology == null
    then {}
    else {repology.project = repology;};
  policy =
    {
      inherit lifecycle riskFloor repairScope;
    }
    // (
      if successorUnit == null
      then {}
      else {inherit successorUnit;}
    );
  upstream = mkUpstream ({
      schema = "aos.package-update/v1";
      inherit unitId family stream owner classification;
      package = {
        currentVersion = version;
        versionProjection = {
          kind = "component-field";
          component = "main";
          field = "comparisonVersion";
        };
      };
      components.main =
        {
          current = {
            inherit upstreamId;
            comparisonVersion = version;
          };
          discovery = {
            primary = {
              inherit provider;
              inherit repository tagPrefix;
            };
            inherit advisors;
          };
          releasePolicy =
            {
              strategy = "latest-in-series";
              inherit versionScheme;
              allowPrerelease = false;
              inherit minimumAgeDays;
            }
            // (
              if major == null
              then
                if minor == null
                then {}
                else throw "mkGithubUpstream: minor series requires a major series"
              else {
                series =
                  {inherit major;}
                  // (
                    if minor == null
                    then {}
                    else {inherit minor;}
                  );
              }
            );
          sources.source =
            {
              fetcher = "fetchurl";
              urlTemplates =
                source.urlTemplates
                or [
                  {
                    scheme = "https";
                    inherit (source) authority path;
                  }
                ];
              inherit (source) hash;
              hashMode = source.hashMode or "flat";
              allowedRedirectHosts =
                source.allowedRedirectHosts
                or (
                  if (builtins.head (source.urlTemplates or [{inherit (source) authority;}])).authority == "github.com"
                  then [
                    "codeload.github.com"
                    "github.com"
                    "objects.githubusercontent.com"
                    "release-assets.githubusercontent.com"
                  ]
                  else [source.authority]
                );
            }
            // (
              if source ? verification
              then {inherit (source) verification;}
              else {}
            );
        }
        // (
          if security == null
          then {}
          else {inherit security;}
        );
      inherit artifacts;
      inherit policy;
    }
    // (
      if cohort == null
      then {}
      else {inherit cohort;}
    ));
in {
  inherit (upstream) version components artifacts;
  update = upstream.forPackage {inherit member;};
  updateFor = member: upstream.forPackage {inherit member;};
  updateWithArtifacts = artifactDerivations:
    upstream.forPackage {
      inherit member;
      artifacts = artifactDerivations;
    };
  updateForWithArtifacts = member: artifactDerivations:
    upstream.forPackage {
      inherit member;
      artifacts = artifactDerivations;
    };
}
