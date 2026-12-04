# Post-extraction source and makefile compatibility patches for OpenJDK 7
# under modern AOS toolchains (GCC 14+/C23, glibc, 6.x+ Linux kernels,
# reproducible timestamps/ordering, and headless bootstrap builds).
# Invoked via $CONFIG_SHELL with AOS_* tool path environment variables.
set -eu

: "${AOS_BINUTILS:?}" "${AOS_COREUTILS:?}" "${AOS_CPIO:?}" "${AOS_FILE:?}"
: "${AOS_GAWK:?}" "${AOS_GREP:?}" "${AOS_SED:?}" "${AOS_UNZIP:?}"
: "${AOS_ZIP:?}" "${AOS_XORG_STUBS:?}"

# Now apply post-extraction fixes to OpenJDK source
for dir in openjdk openjdk-boot; do
  if [ -d "$dir" ]; then
    # Remove -Werror and fix ALL hardcoded tool paths in makefiles
    find "$dir" -name '*.gmk' -o -name 'Makefile' -o -name '*.make' -o -name '*.sh' 2>/dev/null | while read f; do
      sed -i \
        -e 's/-Werror//g' \
        -e "s|/bin/mkdir|$AOS_COREUTILS/bin/mkdir|g" \
        -e "s|/usr/bin/mkdir|$AOS_COREUTILS/bin/mkdir|g" \
        -e "s|/bin/cat|$AOS_COREUTILS/bin/cat|g" \
        -e "s|/bin/cp |$AOS_COREUTILS/bin/cp |g" \
        -e "s|/bin/mv |$AOS_COREUTILS/bin/mv |g" \
        -e "s|/bin/rm |$AOS_COREUTILS/bin/rm |g" \
        -e "s|/bin/ln |$AOS_COREUTILS/bin/ln |g" \
        -e "s|/bin/chmod|$AOS_COREUTILS/bin/chmod|g" \
        -e "s|/bin/ls |$AOS_COREUTILS/bin/ls |g" \
        -e "s|/bin/pwd|$AOS_COREUTILS/bin/pwd|g" \
        -e "s|/usr/bin/pwd|$AOS_COREUTILS/bin/pwd|g" \
        -e "s|/bin/date|$AOS_COREUTILS/bin/date|g" \
        -e "s|/usr/bin/tr|$AOS_COREUTILS/bin/tr|g" \
        -e "s|/bin/tr |$AOS_COREUTILS/bin/tr |g" \
        -e "s|/usr/bin/wc|$AOS_COREUTILS/bin/wc|g" \
        -e "s|/usr/bin/sort|$AOS_COREUTILS/bin/sort|g" \
        -e "s|/usr/bin/cut|$AOS_COREUTILS/bin/cut|g" \
        -e "s|/usr/bin/head|$AOS_COREUTILS/bin/head|g" \
        -e "s|/usr/bin/tail|$AOS_COREUTILS/bin/tail|g" \
        -e "s|/usr/bin/uniq|$AOS_COREUTILS/bin/uniq|g" \
        -e "s|/usr/bin/touch|$AOS_COREUTILS/bin/touch|g" \
        -e "s|/usr/bin/basename|$AOS_COREUTILS/bin/basename|g" \
        -e "s|/usr/bin/dirname|$AOS_COREUTILS/bin/dirname|g" \
        -e "s|/usr/bin/uname|$AOS_COREUTILS/bin/uname|g" \
        -e "s|/bin/echo|$AOS_COREUTILS/bin/echo|g" \
        -e "s|/usr/bin/echo|$AOS_COREUTILS/bin/echo|g" \
        -e "s|/bin/true|$AOS_COREUTILS/bin/true|g" \
        -e "s|/bin/false|$AOS_COREUTILS/bin/false|g" \
        -e "s|/usr/bin/test|$AOS_COREUTILS/bin/test|g" \
        -e "s|/usr/bin/expr|$AOS_COREUTILS/bin/expr|g" \
        -e "s|/usr/bin/env|$AOS_COREUTILS/bin/env|g" \
        -e "s|/usr/bin/id|$AOS_COREUTILS/bin/id|g" \
        -e "s|/bin/grep|$AOS_GREP/bin/grep|g" \
        -e "s|/usr/bin/grep|$AOS_GREP/bin/grep|g" \
        -e "s|/bin/egrep|$AOS_GREP/bin/egrep|g" \
        -e "s|/usr/bin/egrep|$AOS_GREP/bin/egrep|g" \
        -e "s|/bin/fgrep|$AOS_GREP/bin/fgrep|g" \
        -e "s|/usr/bin/fgrep|$AOS_GREP/bin/fgrep|g" \
        -e "s|/bin/sed|$AOS_SED/bin/sed|g" \
        -e "s|/usr/bin/sed|$AOS_SED/bin/sed|g" \
        -e "s|/usr/bin/gawk|$AOS_GAWK/bin/gawk|g" \
        -e "s|/usr/bin/awk|$AOS_GAWK/bin/gawk|g" \
        -e "s|/bin/awk|$AOS_GAWK/bin/gawk|g" \
        -e "s|/usr/bin/find|$(which find)|g" \
        -e "s|/usr/bin/xargs|$(which xargs)|g" \
        -e "s|/usr/bin/cpio|$AOS_CPIO/bin/cpio|g" \
        -e "s|/usr/bin/file|$AOS_FILE/bin/file|g" \
        -e "s|/usr/bin/readelf|$AOS_BINUTILS/bin/readelf|g" \
        -e "s|/usr/bin/zip|$AOS_ZIP/bin/zip|g" \
        -e "s|/usr/bin/unzip|$AOS_UNZIP/bin/unzip|g" \
        "$f" 2>/dev/null || true
    done
    # Fix sys/sysctl.h includes (removed in modern glibc)
    find "$dir" -name '*.c' -o -name '*.cpp' -o -name '*.h' 2>/dev/null | while read f; do
      sed -i 's|#include <sys/sysctl\.h>|/* removed: sys/sysctl.h */|g' "$f" 2>/dev/null || true
    done
    # GCC 16 defaults C sources to C23, where bool is a
    # keyword. Restrict the old Serviceability Agent C code
    # without passing a C-only option to HotSpot's C++ build.
    find "$dir" -path '*/hotspot/make/linux/makefiles/saproc.make' 2>/dev/null | while read f; do
      test "$(grep -Fc '$(QUIETLY) $(CC) -D$(BUILDARCH)' "$f")" = 1
      sed -i \
        's|$(QUIETLY) $(CC) -D$(BUILDARCH)|$(QUIETLY) $(CC) -std=gnu17 -D$(BUILDARCH)|' \
        "$f"
      test "$(grep -Fc '$(QUIETLY) $(CC) -std=gnu17 -D$(BUILDARCH)' "$f")" = 1
    done
    # Fix hardcoded /bin/echo in Defs-utils.gmk
    find "$dir" -name 'Defs-utils.gmk' 2>/dev/null | while read f; do
      sed -i \
        -e "s|ECHO           = /bin/echo|ECHO           = $AOS_COREUTILS/bin/echo|g" \
        -e "s|ECHO           = /usr/bin/echo|ECHO           = $AOS_COREUTILS/bin/echo|g" \
        "$f" 2>/dev/null || true
    done
    # Fix hardcoded NAWK = /usr/bin/gawk
    find "$dir" -name 'Defs-utils.gmk' 2>/dev/null | while read f; do
      sed -i "s|NAWK           = \$(USRBIN_PATH)gawk|NAWK           = $AOS_GAWK/bin/gawk|g" "$f" 2>/dev/null || true
    done
    # Create empty build.properties (GNU Classpath's Property class
    # throws FileNotFoundException instead of silently skipping)
    find "$dir" -path '*/langtools' -type d 2>/dev/null | while read d; do
      touch "$d/build.properties" 2>/dev/null || true
    done
    # Replace ant's <mkdir> with shell exec (GNU Classpath File.isFile()
    # bug returns true for directories, causing ant's Mkdir task to fail)
    find "$dir" -name 'build.xml' 2>/dev/null | while read f; do
      sed -i 's|<mkdir dir="\([^"]*\)"/>|<exec executable="mkdir" failonerror="false"><arg value="-p"/><arg value="\1"/></exec>|g' "$f" 2>/dev/null || true
      sed -i 's|<mkdir dir="\([^"]*\)" />|<exec executable="mkdir" failonerror="false"><arg value="-p"/><arg value="\1"/></exec>|g' "$f" 2>/dev/null || true
      # Replace the <copy> block that copies .properties-template files
      # with our helper script (GNU Classpath File.exists()/canWrite() bugs)
      sed -i '/<copy todir="@{gensrc.dir}">/,/<\/copy>/c\                <exec executable="copy-props.sh"><arg value="${src.classes.dir}"/><arg value="@{gensrc.dir}"/><arg value="@{includes}"/><arg value="${jdk.version}"/><arg value="@{release}"/><arg value="@{full.version}"/></exec>' "$f" 2>/dev/null || true
    done
    # Patch HotSpot to accept modern kernels (6.x+)
    # The SUPPORTED_OS_VERSION list only goes up to 3.x or 4.x
    find "$dir" -path '*/hotspot/make/linux/Makefile' 2>/dev/null | while read f; do
      sed -i '/SUPPORTED_OS_VERSION/s/$/ 4% 5% 6% 7%/' "$f" 2>/dev/null || true
    done
    # HotSpot otherwise expands the compiler's live date and
    # time macros into libjvm, defeating Nix --check.
    find "$dir" -path '*/hotspot/src/share/vm/runtime/vm_version.cpp' 2>/dev/null | while read f; do
      test "$(grep -Fc '" JRE (" JRE_RELEASE_VERSION "), built on " __DATE__ " " __TIME__' "$f")" = 1
      sed -i 's|" JRE (" JRE_RELEASE_VERSION "), built on " __DATE__ " " __TIME__|" JRE (" JRE_RELEASE_VERSION "), reproducibly built"|' "$f"
    done
    # Generated Java sources otherwise record the wall clock
    # in comments that are retained in the published src.zip.
    find "$dir" -path '*/corba/src/share/classes/com/sun/tools/corba/se/idl/toJavaPortable/Util.java' 2>/dev/null | while read f; do
      test "$(grep -Fc 'stream.println ("* " + formatter.format (new Date ()));' "$f")" = 1
      sed -i 's|stream.println ("\* " + formatter.format (new Date ()));|stream.println ("* Generated reproducibly by AOS");|' "$f"
    done
    find "$dir" -path '*/corba/src/share/classes/com/sun/tools/corba/se/logutil/MC.java' 2>/dev/null | while read f; do
      test "$(grep -Fc 'pw.printMsg("// Generated from input file @ on @", inFile, new Date());' "$f")" = 1
      sed -i 's|pw.printMsg("// Generated from input file @ on @", inFile, new Date());|pw.printMsg("// Generated reproducibly from input file @", inFile);|' "$f"
    done
    find "$dir" -path '*/jdk/make/tools/src/build/tools/generatecharacter/GenerateCharacter.java' 2>/dev/null | while read f; do
      timestampCount=$(grep -Fc 'new java.util.Date() + commentEnd' "$f" || true)
      test "$timestampCount" -le 1
      if [ "$timestampCount" -eq 1 ]; then
        sed -i 's|new java.util.Date() + commentEnd|"AOS reproducible build" + commentEnd|' "$f"
      fi
      ! grep -Fq 'new java.util.Date() + commentEnd' "$f"
    done
    # Native demo link order follows find(1) output unless the
    # two source inventories are sorted explicitly.
    find "$dir" -path '*/jdk/make/common/Demo.gmk' 2>/dev/null | while read f; do
      test "$(grep -Fc '| $(SED)' "$f")" = 2
      awk '
        index($0, "| $(SED)") {
          sub(/ \)$/, " | LC_ALL=C $(SORT) )")
          replacements++
        }
        { print }
        END { if (replacements != 2) exit 1 }
      ' "$f" > "$f.tmp"
      mv "$f.tmp" "$f"
    done
    # Fix GCC 14 errors in HotSpot C++ code
    find "$dir" -path '*/hotspot/make/linux/makefiles/gcc.make' 2>/dev/null | while read f; do
      # Disable -Werror
      sed -i 's/WARNINGS_ARE_ERRORS = -Werror/WARNINGS_ARE_ERRORS =/' "$f" 2>/dev/null || true
      sed -i 's/-Wpointer-arith/-Wno-error/g' "$f" 2>/dev/null || true
    done
    # Fix pointer-vs-integer comparisons (hard error in GCC 14)
    # Pattern: pointer > 0, pointer != 0, pointer == 0, etc.
    find "$dir" -path '*/hotspot/src/*.cpp' -o -path '*/hotspot/src/*.hpp' 2>/dev/null | while read f; do
      # narrow_oop_base() > 0 → narrow_oop_base() != NULL
      sed -i 's/narrow_oop_base() > 0/narrow_oop_base() != NULL/g' "$f" 2>/dev/null || true
      sed -i 's/narrow_oop_base() >= 0/narrow_oop_base() != NULL || narrow_oop_base() == NULL/g' "$f" 2>/dev/null || true
      # base() > 0 → base() != NULL
      sed -i 's/base() > 0/base() != NULL/g' "$f" 2>/dev/null || true
    done
    # Fix GCC 14: implicit function declarations are hard errors
    # Patch source files directly since the inner Makefiles use the full
    # path to aos-cc-wrapper, bypassing any gcc wrapper we create.
    find "$dir" -path '*/jdk/src/share/native/common/jni_util.c' 2>/dev/null | while read f; do
      # Add forward declaration of getLastErrorString after includes
      sed -i '/jni_util\.h/a\/* GCC 14 fix */ int getLastErrorString(char *buf, size_t len);' "$f" 2>/dev/null || true
    done
    # Fix GCC 10+/14: multiple definition of `parentPathv`
    # In childproc.c it's defined as a global; UNIXProcess_md.c also has it.
    # GCC 10+ defaults to -fno-common, making tentative definitions errors.
    find "$dir" -path '*/jdk/src/solaris/native/java/lang/childproc.c' 2>/dev/null | while read f; do
      sed -i 's/^const char \*\*parentPathv;/extern const char **parentPathv;/' "$f" 2>/dev/null || true
      sed -i 's/^char \*\*parentPathv;/extern char **parentPathv;/' "$f" 2>/dev/null || true
    done
    # Keep the legacy JDK native C sources on the pre-C23
    # language rules they were written for. OTHER_CFLAGS is
    # intentionally C-only; HotSpot's C++ flags stay intact.
    # The remaining flags tolerate known GCC 14-era sources.
    find "$dir" -path '*/jdk/make/common/Defs-linux.gmk' 2>/dev/null | while read f; do
      echo 'OTHER_CFLAGS += -std=gnu17 -fcommon -Wno-implicit-function-declaration -Wno-implicit-int -Wno-int-conversion -Wno-incompatible-pointer-types' >> "$f" 2>/dev/null || true
      # Keep the headless X11 stubs on their actual lib directory.
      # The legacy makefiles otherwise derive lib64 on x86_64.
      echo "OPENWIN_HOME = $AOS_XORG_STUBS" >> "$f" 2>/dev/null || true
      echo "override OPENWIN_LIB = $AOS_XORG_STUBS/lib" >> "$f" 2>/dev/null || true
    done
    # Fix GenerateCurrencyData: "time is more than 10 years from present"
    # The currency data has dates from 2015 which are >10 years from 2026.
    # Source: ((long) 10) * 365 ... → ((long) 50) * 365 ...
    find "$dir" -path '*/tools/generatecurrencydata/GenerateCurrencyData.java' 2>/dev/null | while read f; do
      sed -i 's/((long) 10)/((long) 50)/g' "$f" 2>/dev/null || true
      sed -i 's/more than 10 years/more than 50 years/g' "$f" 2>/dev/null || true
    done
    # Disable splashscreen and xawt builds — headless build, xorg-stubs
    # don't have real X11 function implementations or generated headers
    # (Shell.h) needed for these components
    for component in splashscreen xawt gtk jawt; do
      find "$dir" -path "*/jdk/make/sun/$component/Makefile" 2>/dev/null | while read f; do
        printf 'all:\n\t@echo "%s disabled for headless build"\nclean:\n\t@true\n' "$component" > "$f" 2>/dev/null || true
      done
    done
    # Skip ct.sym generation (CreateSymbols processor) — the JAXWS build
    # is missing internal ASM classes (MethodVisitor), causing hard errors
    # during the symbol verification step. Without ct.sym, javac falls back
    # to using rt.jar directly for symbol resolution.
    find "$dir" -path '*/jdk/make/common/Release.gmk' 2>/dev/null | while read f; do
      awk '
        /XDprocess.packages/ && /proc:only/ { skip=1; print "\t@echo \"ct.sym generation skipped (bootstrap)\""; next }
        skip && /\\$/ { next }
        skip && !/\\$/ { skip=0; next }
        { print }
      ' "$f" > "$f.tmp" && mv "$f.tmp" "$f"

      # Info-ZIP's recursive wildcard walk can emit a source
      # entry with an unfinished CRC even after the serial JDK
      # build completes. Feed it a stable sorted file list so
      # every entry is read and finalized exactly once.
      awk -v zip="$AOS_ZIP/bin/zip" '
        index($0, "$(CD) $(JDK_IMAGE_DIR)/src && $(ZIPEXE) -qr ../src.zip *") {
          print "\t$(CD) $(JDK_IMAGE_DIR)/src && $(FIND) . -type f -print | LC_ALL=C $(SORT) | " zip " -X -q ../src.zip -@"
          replacements++
          next
        }
        { print }
        END { if (replacements != 1) exit 1 }
      ' "$f" > "$f.tmp" && mv "$f.tmp" "$f"
    done
    # Skip ant -diagnostics in langtools (JamVM is too slow for this)
    find "$dir" -path '*/langtools/make/Makefile' 2>/dev/null | while read f; do
      sed -i 's|$(ANT_JAVA_HOME) $(ANT_OPTS) $(ANT) -diagnostics > $@ ;|mkdir -p $(OUTPUTDIR)/build \&\& echo "diagnostics skipped" > $@ ;|' "$f" 2>/dev/null || true
      sed -i 's|$(ANT_JAVA_HOME) $(ANT_OPTS) $(ANT) -version >> $@|echo "ant version skipped" >> $@|' "$f" 2>/dev/null || true
    done
  fi
done
