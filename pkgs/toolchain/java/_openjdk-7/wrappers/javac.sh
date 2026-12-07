#!@SHELL@
# Parse args: extract -d <outdir>, -sourcepath, source files, filter flags
OUTDIR=""
SOURCEPATH=""
PREV=""
SRCFILES=""
FILTERED_ARGS=""
for arg in "$@"; do
  if [ "$PREV" = "-d" ]; then
    OUTDIR="$arg"
  fi
  if [ "$PREV" = "-sourcepath" ]; then
    SOURCEPATH="$arg"
  fi
  case "$arg" in
    @*) SRCFILES="$SRCFILES $arg" ;;
    *.java) SRCFILES="$SRCFILES $arg" ;;
  esac
  # Filter out -J flags (HotSpot JVM options not supported by ECJ/JamVM)
  # and javac-specific flags ECJ doesn't understand
  case "$arg" in
    -J*) ;; # skip HotSpot-specific JVM flags
    -Xbootclasspath*) ;; # skip javac-specific bootclasspath flags
    -XDignore*) ;; # skip javac-specific -XD flags
    -implicit:*) ;; # skip javac-specific -implicit flag
    -Xprefer:*) ;; # skip javac-specific -Xprefer flag
    *) FILTERED_ARGS="$FILTERED_ARGS $arg" ;;
  esac
  PREV="$arg"
done

# Helper: create a directory, removing any regular file that blocks the path
safe_mkdir() {
  target="$1"
  # Check each path component and fix files-where-dirs-should-be
  partial=""
  OLD_IFS2="$IFS"
  IFS="/"
  for component in $target; do
    IFS="$OLD_IFS2"
    if [ -z "$component" ]; then
      partial="/"
      continue
    fi
    partial="$partial$component"
    if [ -f "$partial" ] && [ ! -d "$partial" ]; then
      rm -f "$partial"
    fi
    partial="$partial/"
  done
  IFS="$OLD_IFS2"
  mkdir -p "$target" 2>/dev/null || true
}

# Pre-create output directories from sourcepath entries
if [ -n "$OUTDIR" ] && [ -n "$SOURCEPATH" ]; then
  OLD_IFS="$IFS"
  IFS=":"
  for sp in $SOURCEPATH; do
    IFS="$OLD_IFS"
    case "$sp" in
      /*) abs_sp="$sp" ;;
      *) abs_sp="$(cd "$sp" 2>/dev/null && pwd)" || abs_sp="" ;;
    esac
    if [ -n "$abs_sp" ] && [ -d "$abs_sp" ]; then
      find "$abs_sp" -type d 2>/dev/null | while read d; do
        rel=$(echo "$d" | sed "s|^$abs_sp/||; s|^$abs_sp||")
        if [ -n "$rel" ] && [ "$rel" != "$d" ]; then
          safe_mkdir "$OUTDIR/$rel"
        fi
      done
    fi
  done
  IFS="$OLD_IFS"
fi

# Also pre-create directories for individual source files
if [ -n "$OUTDIR" ]; then
  for arg in $SRCFILES; do
    case "$arg" in
      @*)
        argfile=$(echo "$arg" | sed 's/^@//')
        if [ -f "$argfile" ]; then
          while read f; do
            d=$(dirname "$f")
            pkg=$(echo "$d" | sed 's|.*/src/share/classes/||; s|.*/src/classes/||; s|.*/tools/src/||; s|.*/gensrc/||; s|^\.||')
            if [ -n "$pkg" ]; then
              safe_mkdir "$OUTDIR/$pkg"
            fi
          done < "$argfile"
        fi
        ;;
      *.java)
        d=$(dirname "$arg")
        pkg=$(echo "$d" | sed 's|.*/src/share/classes/||; s|.*/src/classes/||; s|.*/tools/src/||; s|.*/gensrc/||; s|^\.||')
        if [ -n "$pkg" ]; then
          safe_mkdir "$OUTDIR/$pkg"
        fi
        ;;
    esac
  done
fi

exec @ECJ@ $FILTERED_ARGS
