#!@SHELL@
# Usage: copy-props.sh <srcdir> <destdir> <includes> <jdk_version> <release> <full_version>
srcdir="$1"; destdir="$2"; includes="$3"
jdk_version="$4"; release="$5"; full_version="$6"
find "$srcdir" -name '*.properties-template' | while read f; do
  rel=$(echo "$f" | sed "s|^$srcdir/||")
  dest="$destdir/$(echo "$rel" | sed 's/.properties-template$/.properties/')"
  mkdir -p "$(dirname "$dest")"
  sed "s|\$(JDK_VERSION)|$jdk_version|g; s|\$(RELEASE)|$release|g; s|\$(FULL_VERSION)|$full_version|g" "$f" > "$dest"
  chmod u+w "$dest" 2>/dev/null || true
done
