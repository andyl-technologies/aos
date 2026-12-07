#!@SHELL@
JAMVM=@JAMVM@
UNZIP=@UNZIP@

BOOTCP=""
JARFILE=""
SAW_JAR=false
TMPJVM=$(mktemp /tmp/java-jvm.XXXXXX)
TMPAPP=$(mktemp /tmp/java-app.XXXXXX)
for arg in "$@"; do
  if $SAW_JAR && [ -z "$JARFILE" ]; then
    JARFILE="$arg"
    continue
  fi
  case "$arg" in
    -XX:*) ;;
    -Xmx*|-Xms*|-Xss*) ;;
    -Xbootclasspath/p:*)
      BOOTCP="${arg#-Xbootclasspath/p:}"
      ;;
    -jar)
      SAW_JAR=true
      ;;
    *)
      if [ -z "$JARFILE" ] && ! $SAW_JAR; then
        printf '%s\n' "$arg" >> "$TMPJVM"
      else
        printf '%s\n' "$arg" >> "$TMPAPP"
      fi
      ;;
  esac
done

# If -jar points to javah.jar, redirect to gjavah (avoids NPE in langtools javah under JamVM)
GJAVAH=@GJAVAH@
case "$JARFILE" in
  *javah.jar)
    set --
    while IFS= read -r line; do set -- "$@" "$line"; done < "$TMPAPP" 2>/dev/null
    rm -f "$TMPJVM" "$TMPAPP"
    exec $GJAVAH "$@"
    ;;
esac

if [ -n "$JARFILE" ] && [ -n "$BOOTCP" ]; then
  MAINCLASS=$($UNZIP -p "$JARFILE" META-INF/MANIFEST.MF 2>/dev/null | while IFS= read -r mline; do
    case "$mline" in
      Main-Class:*) echo "$mline" | sed 's/Main-Class: *//;s/[[:space:]]*$//' ;;
    esac
  done)
  if [ -z "$MAINCLASS" ]; then
    echo "ERROR: Could not extract Main-Class from $JARFILE" >&2
    rm -f "$TMPJVM" "$TMPAPP"
    exit 1
  fi
  CP="$BOOTCP:$JARFILE"
  set --
  while IFS= read -r line; do set -- "$@" "$line"; done < "$TMPJVM" 2>/dev/null
  set -- "$@" "-cp" "$CP" "$MAINCLASS"
  while IFS= read -r line; do set -- "$@" "$line"; done < "$TMPAPP" 2>/dev/null
  rm -f "$TMPJVM" "$TMPAPP"
  exec $JAMVM "$@"
elif [ -n "$JARFILE" ]; then
  set --
  while IFS= read -r line; do set -- "$@" "$line"; done < "$TMPJVM" 2>/dev/null
  set -- "$@" "-jar" "$JARFILE"
  while IFS= read -r line; do set -- "$@" "$line"; done < "$TMPAPP" 2>/dev/null
  rm -f "$TMPJVM" "$TMPAPP"
  exec $JAMVM "$@"
else
  set --
  while IFS= read -r line; do set -- "$@" "$line"; done < "$TMPJVM" 2>/dev/null
  while IFS= read -r line; do set -- "$@" "$line"; done < "$TMPAPP" 2>/dev/null
  rm -f "$TMPJVM" "$TMPAPP"
  exec $JAMVM "$@"
fi
