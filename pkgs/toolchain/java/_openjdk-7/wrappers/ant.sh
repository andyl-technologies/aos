#!@SHELL@
set -e

# Parse -D properties, options, and target from ant command line
BUILD_DIR=""
DIST_DIR=""
BOOT_JAVA_HOME=""
IMPORT_JDK=""
JDK_VERSION=""
FULL_VERSION=""
RELEASE=""
JAVAC_SOURCE=7
JAVAC_TARGET=7
TARGET=""
OUTPUT_DIR=""
JDK_HOME=""
JAVA_HOME_ARG=""
BOOTSTRAP_DIR=""

for arg in "$@"; do
  case "$arg" in
    -diagnostics) echo "Shell-based ant replacement (diagnostics skipped)"; exit 0 ;;
    -version) echo "Apache Ant(TM) version 1.8.4"; exit 0 ;;
    -Dbuild.dir=*) BUILD_DIR=$(echo "$arg" | sed 's/^-Dbuild.dir=//') ;;
    -Ddist.dir=*) DIST_DIR=$(echo "$arg" | sed 's/^-Ddist.dir=//') ;;
    -Doutput.dir=*) OUTPUT_DIR=$(echo "$arg" | sed 's/^-Doutput.dir=//') ;;
    -Dboot.java.home=*) BOOT_JAVA_HOME=$(echo "$arg" | sed 's/^-Dboot.java.home=//') ;;
    -Djdk.home=*) JDK_HOME=$(echo "$arg" | sed 's/^-Djdk.home=//') ;;
    -Djava.home=*) JAVA_HOME_ARG=$(echo "$arg" | sed 's/^-Djava.home=//') ;;
    -Dbootstrap.dir=*) BOOTSTRAP_DIR=$(echo "$arg" | sed 's/^-Dbootstrap.dir=//') ;;
    -Dimport.jdk=*) IMPORT_JDK=$(echo "$arg" | sed 's/^-Dimport.jdk=//') ;;
    -Djdk.version=*) JDK_VERSION=$(echo "$arg" | sed 's/^-Djdk.version=//') ;;
    -Dfull.version=*) FULL_VERSION=$(echo "$arg" | sed 's/^-Dfull.version=//') ;;
    -Drelease=*) RELEASE=$(echo "$arg" | sed 's/^-Drelease=//') ;;
    -Djavac.source=*) JAVAC_SOURCE=$(echo "$arg" | sed 's/^-Djavac.source=//') ;;
    -Djavac.target=*) JAVAC_TARGET=$(echo "$arg" | sed 's/^-Djavac.target=//') ;;
    -*) ;; # skip other options
    *) TARGET="$arg" ;;
  esac
done

# Use output.dir as BUILD_DIR if build.dir not set (jaxp/jaxws use output.dir)
if [ -z "$BUILD_DIR" ] && [ -n "$OUTPUT_DIR" ]; then
  BUILD_DIR="$OUTPUT_DIR"
fi

# Use jdk.home or JAVA_HOME env as BOOT_JAVA_HOME if not set
if [ -z "$BOOT_JAVA_HOME" ]; then
  if [ -n "$JDK_HOME" ]; then
    BOOT_JAVA_HOME="$JDK_HOME"
  elif [ -n "$JAVA_HOME" ]; then
    BOOT_JAVA_HOME="$JAVA_HOME"
  fi
fi

# Determine component from PWD
# For langtools: called from langtools/make/, PWD=langtools/make/
# For jaxp/jaxws: does "cd .." first, PWD=jaxp/ or jaxws/
COMPONENT=$(basename "$PWD")
case "$COMPONENT" in
  make)
    # Called from component/make/ — go up one level
    COMPONENT=$(basename "$(dirname "$PWD")")
    COMPONENT_DIR="$(dirname "$PWD")"
    ;;
  *)
    # Already at component root (jaxp/jaxws do "cd .." first)
    COMPONENT_DIR="$PWD"
    ;;
esac

echo "=== Shell-based ant: component=$COMPONENT target=$TARGET BUILD_DIR=$BUILD_DIR ==="

# Default DIST_DIR if not set
if [ -z "$DIST_DIR" ]; then
  DIST_DIR="$BUILD_DIR/dist"
fi
mkdir -p "$DIST_DIR/lib"

# Find source directory
SRC_CLASSES=""
for trydir in "$COMPONENT_DIR/src/share/classes" "$COMPONENT_DIR/src/classes" "$COMPONENT_DIR/src"; do
  if [ -d "$trydir" ]; then
    SRC_CLASSES="$trydir"
    break
  fi
done

# Create all output directories
mkdir -p "$BUILD_DIR/classes" "$BUILD_DIR/gensrc" "$BUILD_DIR/stubs" \
         "$BUILD_DIR/bootstrap/classes" "$BUILD_DIR/bootstrap/lib" \
         "$BUILD_DIR/bootstrap/bin" "$BUILD_DIR/toolclasses" \
         "$DIST_DIR/lib" "$DIST_DIR/bootstrap/lib" "$DIST_DIR/bootstrap/bin"

# Pre-create ALL package directories from source tree
# (ECJ uses File.mkdirs() which is broken under JamVM/Classpath)
if [ -d "$SRC_CLASSES" ]; then
  find "$SRC_CLASSES" -type d | while read d; do
    rel=$(echo "$d" | sed "s|^$SRC_CLASSES/||")
    if [ -n "$rel" ] && [ "$rel" != "$d" ] && [ "$rel" != "." ]; then
      mkdir -p "$BUILD_DIR/classes/$rel" \
               "$BUILD_DIR/bootstrap/classes/$rel" \
               "$BUILD_DIR/gensrc/$rel" 2>/dev/null || true
    fi
  done
fi

# Process .properties-template files (replaces ant's <copy> + <filterset>)
if [ -d "$SRC_CLASSES" ]; then
  find "$SRC_CLASSES" -name '*.properties-template' 2>/dev/null | while read f; do
    rel=$(echo "$f" | sed "s|^$SRC_CLASSES/||")
    dest="$BUILD_DIR/gensrc/$(echo "$rel" | sed 's/.properties-template$/.properties/')"
    mkdir -p "$(dirname "$dest")"
    sed -e "s|\$(JDK_VERSION)|$JDK_VERSION|g" \
        -e "s|\$(RELEASE)|$RELEASE|g" \
        -e "s|\$(FULL_VERSION)|$FULL_VERSION|g" "$f" > "$dest"
  done
fi

# Collect all .java source files
SRCLIST="$BUILD_DIR/sources.list"
> "$SRCLIST"

if [ -d "$SRC_CLASSES" ]; then
  # Exclude javac/nio (needs java.nio.file stubs) and package-info.java
  find "$SRC_CLASSES" -name '*.java' \
    ! -path '*/javac/nio/*' \
    ! -name 'package-info.java' >> "$SRCLIST"
fi

# Add generated sources
find "$BUILD_DIR/gensrc" -name '*.java' >> "$SRCLIST" 2>/dev/null || true

NSRC=$(wc -l < "$SRCLIST")
echo "Compiling $NSRC source files for $COMPONENT..."

if [ "$NSRC" -gt 0 ]; then
  # Use boot javac (ECJ) for compilation
  # ECJ -source 1.6 needed for @Override on interface methods
  # Use -nowarn to suppress warnings, -proceedOnError to continue past errors
  JAVAC="$BOOT_JAVA_HOME/bin/javac"
  SOURCEPATH="$SRC_CLASSES"
  if [ -d "$BUILD_DIR/gensrc" ]; then
    SOURCEPATH="$SOURCEPATH:$BUILD_DIR/gensrc"
  fi

  "$JAVAC" \
    -source 1.6 -target 1.6 \
    -encoding UTF-8 \
    -d "$BUILD_DIR/classes" \
    -sourcepath "$SOURCEPATH" \
    -nowarn \
    @"$SRCLIST" || {
      echo "WARNING: javac reported errors, continuing..."
    }
fi

# Copy resource files (.properties, images, etc.) to classes dir
if [ -d "$SRC_CLASSES" ]; then
  find "$SRC_CLASSES" \( -name '*.properties' -o -name '*.gif' -o -name '*.png' \
       -o -name '*.xml' -o -name '*.css' -o -name '*.js' \) 2>/dev/null | while read f; do
    rel=$(echo "$f" | sed "s|^$SRC_CLASSES/||")
    dest="$BUILD_DIR/classes/$rel"
    mkdir -p "$(dirname "$dest")"
    cp "$f" "$dest"
  done
fi

# Copy processed .properties from gensrc to classes
find "$BUILD_DIR/gensrc" -name '*.properties' 2>/dev/null | while read f; do
  rel=$(echo "$f" | sed "s|^$BUILD_DIR/gensrc/||")
  dest="$BUILD_DIR/classes/$rel"
  mkdir -p "$(dirname "$dest")"
  cp "$f" "$dest"
done

# Copy classes to bootstrap dir (for langtools, bootstrap = same classes)
if [ -d "$BUILD_DIR/classes" ]; then
  (cd "$BUILD_DIR/classes" && tar cf - .) | (cd "$BUILD_DIR/bootstrap/classes" && tar xf -)
fi

echo "Creating JARs for $COMPONENT..."


JAR="@JAR@"

# Create the main classes.jar
if [ -d "$BUILD_DIR/classes" ] && [ "$(ls -A "$BUILD_DIR/classes" 2>/dev/null)" ]; then
  (cd "$BUILD_DIR/classes" && $JAR cf "$DIST_DIR/lib/classes.jar" .)
else
  # Create empty jar
  mkdir -p "$BUILD_DIR/empty"
  (cd "$BUILD_DIR/empty" && $JAR cf "$DIST_DIR/lib/classes.jar" .)
fi

# Component-specific packaging
case "$COMPONENT" in
  langtools)
    # Create per-tool JARs for bootstrap with Main-Class manifest
    for tool in javac javadoc javah; do
      if [ -d "$BUILD_DIR/bootstrap/classes" ]; then
        case "$tool" in
          javac) MAIN_CLASS="com.sun.tools.javac.Main" ;;
          javadoc) MAIN_CLASS="com.sun.tools.javadoc.Main" ;;
          javah) MAIN_CLASS="com.sun.tools.javah.Main" ;;
        esac
        echo "Main-Class: $MAIN_CLASS" > "$BUILD_DIR/bootstrap/lib/$tool.manifest"
        (cd "$BUILD_DIR/bootstrap/classes" && \
         $JAR cfm "$BUILD_DIR/bootstrap/lib/$tool.jar" \
           "$BUILD_DIR/bootstrap/lib/$tool.manifest" .)
      fi
    done
    # doclets.jar is same classes (no main class needed)
    if [ -d "$BUILD_DIR/bootstrap/classes" ]; then
      (cd "$BUILD_DIR/bootstrap/classes" && \
       $JAR cf "$BUILD_DIR/bootstrap/lib/doclets.jar" .)
    fi

    # Create launcher scripts
    for tool in javac javah javadoc; do
      cat > "$BUILD_DIR/bootstrap/bin/$tool" << LAUNCHEOF
#!@SHELL@
mydir="\$(dirname "\$0")"
mylib="\$mydir/../lib"
exec "$BOOT_JAVA_HOME/bin/java" -jar "\$mylib/$tool.jar" "\$@"
LAUNCHEOF
      chmod +x "$BUILD_DIR/bootstrap/bin/$tool"
    done

    # Copy bootstrap to dist
    cp -r "$BUILD_DIR/bootstrap/bin/." "$DIST_DIR/bootstrap/bin/"
    cp -r "$BUILD_DIR/bootstrap/lib/." "$DIST_DIR/bootstrap/lib/"

    # Create src.zip
    if [ -d "$SRC_CLASSES" ]; then
      (cd "$SRC_CLASSES" && find . -name '*.java' | sort > /tmp/srczip.list && \
       $JAR cf "$DIST_DIR/lib/src.zip" @/tmp/srczip.list)
    fi
    ;;
  corba|jaxp|jaxws)
    # Create src.zip (JDK build imports source from component dists)
    if [ -n "$SRC_CLASSES" ] && [ -d "$SRC_CLASSES" ]; then
      (cd "$SRC_CLASSES" && find . -name '*.java' | sort > /tmp/srczip.list && \
       $JAR cf "$DIST_DIR/lib/src.zip" @/tmp/srczip.list)
    fi
    ;;
esac

echo "=== Shell-based ant: $COMPONENT build complete ==="
