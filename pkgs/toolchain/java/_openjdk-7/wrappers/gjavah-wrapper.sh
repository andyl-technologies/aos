#!@SHELL@
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "-d" ]; then
    CLASSDIR=$(echo "$arg" | sed 's|/CClassHeaders.*$|/classes|')
    if [ -d "$CLASSDIR" ]; then
      exec @GJAVAH@ -classpath "$CLASSDIR" "$@"
    fi
  fi
  PREV="$arg"
done
exec @GJAVAH@ "$@"
