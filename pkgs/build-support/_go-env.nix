##! pkgs/build-support/_go-env.nix — Offline Go build environment shell snippet.
##!
##! Emits a shell fragment that configures an offline, sandbox-local Go
##! environment (`GOPATH`, `GOCACHE`, `GOPROXY=off`, `CGO_ENABLED`, optional
##! `GOFLAGS`, and cross-compilation `GOOS`/`GOARCH`), creates the cache and
##! workspace directories, and optionally links `$PWD` into `$GOPATH/src`.
{
  cgoEnabled ? false,
  goFlags ? "",
  gopath ? "$TMPDIR/go",
  createGopath ? (gopath == "$TMPDIR/go"),
  gopathImportPath ? null,
}: let
  cgoValue =
    if cgoEnabled
    then "1"
    else "0";
in
  ''
    export GOPATH="${gopath}"
    export GOCACHE="''${GOCACHE:-$TMPDIR/go-cache}"
    export GOPROXY=off
    export CGO_ENABLED=${cgoValue}
  ''
  + (
    if goFlags != ""
    then ''
      export GOFLAGS="${goFlags}"
    ''
    else ""
  )
  + ''
    if [ -n "''${AOS_CROSS_COMPILING:-}" ]; then
      export GOOS="$AOS_GOOS"
      export GOARCH="$AOS_GOARCH"
    fi
  ''
  + (
    if gopathImportPath != null
    then ''
      mkdir -p "$GOPATH/src/${builtins.dirOf gopathImportPath}" "$GOCACHE"
      ln -sfn "$PWD" "$GOPATH/src/${gopathImportPath}"
    ''
    else if createGopath
    then ''
      mkdir -p "$GOPATH" "$GOCACHE"
    ''
    else ''
      mkdir -p "$GOCACHE"
    ''
  )
