# OpenJDK marks its .app directories with Finder's bundle bit. Nix's Linux
# store serialization cannot represent macOS FinderInfo xattrs, while the
# complete .app directory layout is retained. Accept only that non-serializable
# metadata operation; fail closed if a future build needs any other behavior.
if [ "$#" -ne 3 ] || [ "$1" != "-a" ] || [ "$2" != "B" ]; then
  printf '%s\n' 'SetFile: only -a B <directory> is supported' >&2
  exit 2
fi
if [ ! -d "$3" ]; then
  printf 'SetFile: not a directory: %s\n' "$3" >&2
  exit 1
fi
exit 0
