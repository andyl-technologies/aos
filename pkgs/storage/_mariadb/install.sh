# Install and post-install feature verification phase for MariaDB.
# Invoked via $CONFIG_SHELL from the unpacked MariaDB source root.
set -eu

: "${AOS_IS_DARWIN:?}" "${AOS_IS_LINUX_CROSS:?}" "${AOS_BASH:?}" "${AOS_CONTROL:?}"

cd build
make install

if [ "$AOS_IS_DARWIN" = "1" ]; then
  # These native test-suite helpers are installed below the usual
  # bin/sbin/libexec roots, so the generic fixup does not discover
  # them as executables. Strip their Mach-O symbols explicitly via
  # the Darwin wrapper to remove build-tree N_OSO string-table data.
  for helper in my_safe_process wsrep_check_version; do
    "$STRIP" --strip-unneeded \
      "$out/mariadb-test/lib/My/SafeProcess/$helper"
  done

  test -f "$out/lib/plugin/ha_rocksdb.so"
  "$OBJDUMP" --macho --dylibs-used \
    "$out/lib/plugin/ha_rocksdb.so" > rocksdb-needed.txt
  for library in libbz2 liblz4 libsnappy libzstd; do
    grep "$library" rocksdb-needed.txt
  done

  test -f "$out/lib/plugin/ha_mroonga.so"
  # Groonga gates its libevent consumers on a combined suggestion
  # feature set. Darwin's linker dead-strips libevent from targets
  # which do not call it, so prove provider detection in the cache
  # instead of requiring every Mroonga module to retain the dylib.
  grep '^HAVE_LIBEVENT:INTERNAL=1$' CMakeCache.txt
  grep '^#define GRN_WITH_MESSAGE_PACK$' \
    storage/mroonga/vendor/groonga/config.h
  grep '^MESSAGE_PACK_FOUND:INTERNAL=1$' CMakeCache.txt
  grep '^MESSAGE_PACK_LIBRARIES:INTERNAL=msgpackc$' CMakeCache.txt
  test -f "$out/lib/plugin/auth_pam.so"
  "$OBJDUMP" --macho --dylibs-used \
    "$out/lib/plugin/auth_pam.so" | grep libpam

  mkdir -p "$out/share/aos-build-features"
  grep -E \
    '^(BUILD_CONFIG|FEATURE_SET|WITH_SSL|WITH_ZLIB|WITH_ZSTD|WITH_PCRE|GRN_WITH_LIBEVENT|GRN_WITH_MESSAGE_PACK|WITH_JEMALLOC|WITH_NUMA|WITH_ROCKSDB_BZip2|WITH_ROCKSDB_LZ4|WITH_ROCKSDB_Snappy|WITH_ROCKSDB_ZSTD|WITH_SYSTEMD|WITH_UNIT_TESTS|PLUGIN_COLUMNSTORE|AWS_SDK_EXTERNAL_PROJECT|PLUGIN_AUTH_PAM):' \
    CMakeCache.txt > "$out/share/aos-build-features/mariadb-cmake-cache.txt"
else
  # Prove the requested features reached built artifacts, not merely
  # the CMake cache. MariaRocks vendors its matched RocksDB source but
  # must link every distributable compression and I/O provider from
  # AOS packages; Mroonga is the sole libevent consumer.
  test -f "$out/lib/plugin/ha_rocksdb.so"
  readelf -d "$out/lib/plugin/ha_rocksdb.so" > rocksdb-needed.txt
  for library in libbz2 liblz4 libsnappy liburing libzstd; do
    grep "$library" rocksdb-needed.txt
  done
  test -f "$out/lib/plugin/ha_mroonga.so"
  readelf -d "$out/lib/plugin/ha_mroonga.so" | grep libevent
  grep '^#define GRN_WITH_MESSAGE_PACK$' \
    storage/mroonga/vendor/groonga/config.h
  grep '^MESSAGE_PACK_FOUND:INTERNAL=1$' CMakeCache.txt
  grep '^MESSAGE_PACK_LIBRARIES:INTERNAL=msgpackc$' CMakeCache.txt

  mkdir -p "$out/share/aos-build-features"
  grep -E \
    '^(BUILD_CONFIG|FEATURE_SET|WITH_SSL|WITH_ZLIB|WITH_ZSTD|WITH_PCRE|GRN_WITH_LIBEVENT|GRN_WITH_MESSAGE_PACK|WITH_JEMALLOC|WITH_NUMA|WITH_LIBURING|WITH_ROCKSDB_BZip2|WITH_ROCKSDB_LZ4|WITH_ROCKSDB_Snappy|WITH_ROCKSDB_ZSTD|WITH_SYSTEMD|WITH_UNIT_TESTS|PLUGIN_COLUMNSTORE|AWS_SDK_EXTERNAL_PROJECT):' \
    CMakeCache.txt > "$out/share/aos-build-features/mariadb-cmake-cache.txt"
fi

install -m 0755 "$out/scripts/mariadb-install-db" "$out/bin/mariadb-install-db"
sed -i "1c#!${AOS_BASH}/bin/bash" "$out/bin/mariadb-install-db"
ln -s "${AOS_CONTROL}/bin/mariadb-control" "$out/bin/mariadb-control"
test -x "$out/bin/mariadb-install-db"
test -x "$out/bin/mariadb-control"

if [ "$AOS_IS_LINUX_CROSS" = "1" ]; then
  : "${AOS_STDENVC_CC:?}"
  # These installed test helpers sit outside the usual binary
  # directories. Drop compiler paths retained in their DWARF data.
  for helper in my_safe_process wsrep_check_version; do
    "${AOS_STDENVC_CC}/bin/strip" --strip-debug "$out/mariadb-test/lib/My/SafeProcess/$helper"
  done
fi
