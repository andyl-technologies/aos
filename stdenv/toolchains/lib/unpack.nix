##! Shell snippet to unpack a flat archive FOD into an exact destination directory.
{
  src,
  dest,
  tar ? "tar",
  format ? null,
}: let
  resolvedFormat =
    if format != null
    then format
    else if builtins.match ".*\\.(tar\\.gz|tgz)$" (toString src.name) != null
    then "gz"
    else if builtins.match ".*\\.(tar\\.bz2|tbz2)$" (toString src.name) != null
    then "bz2"
    else if builtins.match ".*\\.(tar\\.xz|txz)$" (toString src.name) != null
    then "xz"
    else throw "stdenv/toolchains/lib/unpack.nix: unsupported archive '${src.name}'";

  decomp =
    if resolvedFormat == "gz"
    then "gzip -dc"
    else if resolvedFormat == "bz2"
    then "bzip2 -dc"
    else "xz -dc";
in ''
  rm -rf "$TMPDIR/.aos-unpack" "${dest}"
  mkdir -p "$TMPDIR/.aos-unpack"
  ${decomp} "${src}" | (cd "$TMPDIR/.aos-unpack" && ${tar} xf -)
  mv "$TMPDIR/.aos-unpack"/* "${dest}"
  rmdir "$TMPDIR/.aos-unpack"
''
