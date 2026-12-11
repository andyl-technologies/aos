##! Build-time fixed-output archive fetcher for stdenv bootstrap and toolchains.
{system}: {
  url,
  hash,
  name ? builtins.baseNameOf url,
}:
builtins.derivation {
  inherit name system url;
  builder = "builtin:fetchurl";
  outputHash = hash;
  outputHashMode = "flat";
  outputHashAlgo = "sha256";
  preferLocalBuild = true;
}
