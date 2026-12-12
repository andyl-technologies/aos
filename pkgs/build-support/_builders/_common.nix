##! pkgs/build-support/_builders/_common.nix — Shared helpers for language package builders.
{lib}: {
  joinFlags = flags:
    if builtins.isList flags
    then builtins.concatStringsSep " " flags
    else flags;

  mkUnpackPhase = {
    sourceRoot ? null,
    postUnpack ? "",
    unpackCmd ? null,
  }: {
    name = "unpack";
    script =
      (
        if unpackCmd != null
        then ''
          ${unpackCmd}
        ''
        else ''
          if [ -d "$src" ]; then
            cp -r "$src" source
            chmod -R u+w source
          elif [ -f "$src" ]; then
            case "$src" in
              *.tar.gz|*.tgz)   tar xzf "$src" ;;
              *.tar.bz2|*.tbz2) tar xjf "$src" ;;
              *.tar.xz|*.txz)   tar xJf "$src" ;;
              *.tar.zst)        tar --zstd -xf "$src" ;;
              *.tar)            tar xf "$src" ;;
              *.zip)            unzip "$src" ;;
              *)                echo "Unknown archive format: $src"; exit 1 ;;
            esac
          else
            echo "Source not found: $src"
            exit 1
          fi
        ''
      )
      + (
        if sourceRoot != null
        then ''
          cd ${sourceRoot}
        ''
        else ''
          if [ -d source ]; then
            cd source
          else
            ndirs=$(ls -d */ 2>/dev/null | wc -l)
            if [ "$ndirs" -eq 1 ]; then
              cd "$(ls -d */)"
            fi
          fi
        ''
      )
      + lib.optionalString (postUnpack != "") "\n${postUnpack}\n";
  };

  # Re-thread `overrideAttrs` (and `override`) through a language wrapper so
  # wrapper-level args take effect when overridden (`doCheck`, `cargoTestFlags`,
  # `goTestFlags`, `bazelTarget`, etc.).
  addBuilderOverrides = builder: args: drv:
    drv
    // {
      override = f:
        builder (
          if builtins.isFunction f
          then f args
          else args // f
        );
      overrideAttrs = f:
        builder (
          args
          // (
            if builtins.isFunction f
            then f args
            else f
          )
        );
    };

  # Language builders consume dependency source bundles in addition to the
  # package's primary source. Keep both in the release evidence contract even
  # though these evaluation-only attributes do not enter the runtime closure.
  appendEvidenceSources = passthru: sources:
    passthru
    // {
      evidenceSources = (passthru.evidenceSources or []) ++ sources;
    };
}
