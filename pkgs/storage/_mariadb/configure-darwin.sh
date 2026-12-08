# CMake configure phase for MariaDB targeting Darwin.
# Invoked via $CONFIG_SHELL from the unpacked MariaDB source root.
set -eu

: "${AOS_FMT:?}" "${AOS_LIBEVENT:?}" "${AOS_MESSAGE_PACK:?}" "${AOS_NCURSES:?}" \
  "${AOS_LZ4:?}" "${AOS_BZIP2:?}" "${AOS_SNAPPY:?}" "${AOS_ZSTD:?}" \
  "${AOS_BOOST_DEV:?}" "${AOS_NATIVE_GENERATORS:?}"

mkdir build
cd build
# shellcheck disable=SC2086
cmake .. \
  ${cmakeFlags:-} \
  -DCMAKE_INSTALL_PREFIX="$out" \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=EXECUTABLE \
  -DINSTALL_SYSCONFDIR="$out/etc" \
  -DINSTALL_SYSCONF2DIR="$out/etc/my.cnf.d" \
  -DMYSQL_DATADIR=/var/lib/mysql \
  -DMYSQL_UNIX_ADDR=/run/mysqld/mysqld.sock \
  -DBUILD_CONFIG=mysql_release \
  -DFEATURE_SET=community \
  -DWITH_SSL=system \
  -DWITH_ZLIB=system \
  -DWITH_ZSTD=system \
  -DWITH_PCRE=system \
  -DWITH_LIBFMT=system \
  -DHAVE_SYSTEM_LIBFMT:BOOL=ON \
  -DLIBFMT_INCLUDE_DIR="${AOS_FMT}/include" \
  -DLibfmt_core_h="${AOS_FMT}/include/fmt/core.h" \
  -DGRN_WITH_LIBEVENT:STRING="${AOS_LIBEVENT}" \
  -DGRN_WITH_MESSAGE_PACK:STRING="${AOS_MESSAGE_PACK}" \
  -DCURSES_LIBRARY="${AOS_NCURSES}/lib/libncursesw.dylib" \
  -DCURSES_INCLUDE_PATH="${AOS_NCURSES}/include" \
  -DLZ4_LIBRARIES="${AOS_LZ4}/lib/liblz4.dylib" \
  -DLZ4_INCLUDE_DIRS="${AOS_LZ4}/include" \
  -DBZIP2_LIBRARIES="${AOS_BZIP2}/lib/libbz2.dylib" \
  -DBZIP2_INCLUDE_DIR="${AOS_BZIP2}/include" \
  -DSNAPPY_LIBRARIES="${AOS_SNAPPY}/lib/libsnappy.dylib" \
  -DSNAPPY_INCLUDE_DIRS="${AOS_SNAPPY}/include" \
  -DSnappy_LIBRARIES="${AOS_SNAPPY}/lib/libsnappy.dylib" \
  -DSnappy_INCLUDE_DIRS="${AOS_SNAPPY}/include" \
  -DZSTD_LIBRARIES="${AOS_ZSTD}/lib/libzstd.dylib" \
  -DZSTD_INCLUDE_DIRS="${AOS_ZSTD}/include" \
  -DWITH_JEMALLOC:STRING=yes \
  -DWITH_NUMA:BOOL=OFF \
  -DWITH_ROCKSDB_BZip2:STRING=ON \
  -DWITH_ROCKSDB_LZ4:STRING=ON \
  -DWITH_ROCKSDB_Snappy:STRING=ON \
  -DWITH_ROCKSDB_ZSTD:STRING=ON \
  -DWITH_SYSTEMD:STRING=no \
  -DWITH_UNIT_TESTS:BOOL=ON \
  -DPLUGIN_COLUMNSTORE:STRING=NO \
  -DAWS_SDK_EXTERNAL_PROJECT:BOOL=OFF \
  -DHAVE_ACCEPT4:INTERNAL=0 \
  -DHAVE_AUXV_GETAUXVAL:INTERNAL=0 \
  -DHAVE_BFILL:INTERNAL=0 \
  -DHAVE_GETPASSPHRASE:INTERNAL=0 \
  -DHAVE_MALLOC_USABLE_SIZE:INTERNAL=0 \
  -DHAVE_NETDB_H:INTERNAL=1 \
  -DHAVE_PAM_SYSLOG:INTERNAL=0 \
  -DHAVE_SCHED_GETCPU:INTERNAL=0 \
  -DHAVE_SIGWAITINFO:INTERNAL=0 \
  -DHAVE__STRTOUI64:INTERNAL=0 \
  -DBOOST_ROOT="${AOS_BOOST_DEV}" \
  -DIMPORT_EXECUTABLES="${AOS_NATIVE_GENERATORS}/import_executables.cmake"

# Linux-only acceleration is replaced by the upstream Darwin
# thread-pool and libc interfaces; all portable community plugins,
# compression providers, PAM, TLS, and allocators remain enabled.
for setting in \
  'BUILD_CONFIG:.*=mysql_release' \
  'FEATURE_SET:.*=community' \
  'WITH_SSL:.*=system' \
  'WITH_ZLIB:.*=system' \
  'WITH_ZSTD:.*=system' \
  'WITH_PCRE:.*=system' \
  "GRN_WITH_LIBEVENT:STRING=${AOS_LIBEVENT}" \
  "GRN_WITH_MESSAGE_PACK:STRING=${AOS_MESSAGE_PACK}" \
  'WITH_JEMALLOC:STRING=yes' \
  'WITH_NUMA:BOOL=OFF' \
  'WITH_ROCKSDB_BZip2:STRING=ON' \
  'WITH_ROCKSDB_LZ4:STRING=ON' \
  'WITH_ROCKSDB_Snappy:STRING=ON' \
  'WITH_ROCKSDB_ZSTD:STRING=ON' \
  'WITH_SYSTEMD:STRING=no' \
  'WITH_UNIT_TESTS:BOOL=ON' \
  'PLUGIN_COLUMNSTORE:STRING=NO' \
  'AWS_SDK_EXTERNAL_PROJECT:BOOL=OFF'; do
  grep "^$setting$" CMakeCache.txt
done

grep '^#define HAVE_SYSTEMD 1$' include/my_config.h && {
  echo "ERROR: MariaDB unexpectedly enabled systemd on Darwin" >&2
  exit 1
}

for unavailable in \
  HAVE_ACCEPT4 HAVE_AUXV_GETAUXVAL HAVE_BFILL \
  HAVE_GETPASSPHRASE HAVE_MALLOC_USABLE_SIZE HAVE_PAM_SYSLOG \
  HAVE_SCHED_GETCPU HAVE_SIGWAITINFO HAVE__STRTOUI64; do
  grep "^#define $unavailable 1$" include/my_config.h && {
    echo "ERROR: MariaDB detected unavailable Darwin libc API $unavailable" >&2
    exit 1
  }
done

grep '^PLUGIN_AUTH_PAM:BOOL=YES$' CMakeCache.txt
