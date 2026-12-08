# Pre-create output directory trees to work around JamVM/GNU Classpath's
# File.mkdirs() bug (which creates intermediate paths as regular files).
# Invoked via $CONFIG_SHELL with mode argument: "lib-rt" or "build-dirs".
set -eu

mode="${1:?expected mode: lib-rt or build-dirs}"

case "$mode" in
  lib-rt)
    mkdir -p lib/rt
    for srcdir in \
      openjdk-boot/jdk/src/share/classes \
      openjdk-boot/langtools/src/share/classes \
      openjdk/jdk/src/share/classes \
      openjdk/langtools/src/share/classes; do
      if [ -d "$srcdir" ]; then
        find "$srcdir" -name '*.java' -print | while read -r f; do
          d=$(dirname "$f" | sed "s|^$srcdir/||")
          if [ -n "$d" ] && [ "$d" != "." ]; then
            mkdir -p "lib/rt/$d"
          fi
        done
      fi
    done

    # Also fix any existing "file where directory should be" problems
    for d in lib/rt/sun lib/rt/java lib/rt/javax lib/rt/com lib/rt/org; do
      if [ -f "$d" ]; then
        rm "$d"
        mkdir -p "$d"
      fi
    done
    ;;

  build-dirs)
    # Pre-create output directories that OpenJDK Makefiles check for
    mkdir -p openjdk.build-boot openjdk.build

    # Pre-create directories and files that Release.gmk expects in classes/
    # for tools.jar (some JAXB/XJC/APT classes may not be compiled in boot builds)
    for builddir in openjdk.build-boot openjdk.build; do
      for d in \
        com/sun/tools/internal/xjc com/sun/tools/internal/ws \
        com/sun/tools/internal/jxc com/sun/istack/internal/tools \
        com/sun/istack/internal/ws com/sun/codemodel \
        com/sun/xml/internal/rngom com/sun/xml/internal/xsom \
        com/sun/xml/internal/dtdparser org/relaxng/datatype \
        com/sun/mirror sun/applet; do
        mkdir -p "$builddir/classes/$d"
      done
      # Create empty META-INF service files that jar expects
      mkdir -p "$builddir/classes/META-INF/services"
      for svc in \
        com.sun.mirror.apt.AnnotationProcessorFactory \
        com.sun.tools.xjc.Plugin \
        com.sun.tools.attach.spi.AttachProvider \
        com.sun.jdi.connect.Connector \
        com.sun.jdi.connect.spi.TransportService; do
        touch "$builddir/classes/META-INF/services/$svc"
      done
    done

    # Pre-create ALL output directories for ant and make builds
    for builddir in openjdk.build-boot openjdk.build; do
      for component in langtools corba jaxp jaxws; do
        for subdir in \
          build/toolclasses build/classes build/gensrc build/ant-tmp \
          build/bootstrap/toolclasses build/bootstrap/classes \
          build/bootstrap/gensrc \
          dist/lib dist/bin dist/share \
          btclasses btjars; do
          mkdir -p "$builddir/$component/$subdir"
        done
      done
    done

    # Pre-create package directories in btclasses from corba/jaxp/jaxws source
    # (these components use Make+javac directly, not ant)
    for builddir in openjdk.build-boot openjdk.build; do
      for dir in openjdk-boot openjdk; do
        for component in corba jaxp jaxws; do
          for srcdir in "$dir/$component/src/share/classes" "$dir/$component/make/tools/src"; do
            if [ -d "$srcdir" ]; then
              find "$srcdir" -type d | while read -r d; do
                rel=$(echo "$d" | sed "s|^$srcdir/||")
                if [ -n "$rel" ] && [ "$rel" != "$d" ] && [ "$rel" != "." ]; then
                  mkdir -p "$builddir/$component/btclasses/$rel" 2>/dev/null || true
                  mkdir -p "$builddir/$component/build/classes/$rel" 2>/dev/null || true
                fi
              done
            fi
          done
        done
      done
    done

    # Pre-create ALL package directory trees in build output for each component
    for builddir in openjdk.build-boot openjdk.build; do
      for component in langtools corba jaxp jaxws; do
        for dir in openjdk-boot openjdk; do
          if [ -d "$dir/$component" ]; then
            find "$dir/$component" -type d 2>/dev/null | while read -r d; do
              rel=$(echo "$d" | sed "s|^$dir/$component/||; s|^src/share/classes/||; s|^src/[^/]*/||")
              if [ -n "$rel" ] && [ "$rel" != "$d" ] && [ "$rel" != "." ]; then
                for outdir in classes toolclasses gensrc bootstrap/classes bootstrap/gensrc bootstrap/toolclasses; do
                  mkdir -p "$builddir/$component/build/$outdir/$rel" 2>/dev/null || true
                done
              fi
            done
          fi
        done
      done
    done
    ;;

  *)
    echo "Unknown precreate-dirs mode: $mode" >&2
    exit 1
    ;;
esac
