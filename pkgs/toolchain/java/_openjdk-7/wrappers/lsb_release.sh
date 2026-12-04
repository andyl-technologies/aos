#!@SHELL@
case "$1" in
  -ds|-is) printf '%s\n' AOS ;;
  *) exit 2 ;;
esac
