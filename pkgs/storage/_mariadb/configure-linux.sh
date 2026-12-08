# CMake configure phase for MariaDB targeting Linux.
# Invoked via $CONFIG_SHELL from the unpacked MariaDB source root.
set -eu

: "${AOS_IS_LINUX_CROSS:?}" "${AOS_FMT:?}" "${AOS_LIBEVENT:?}" \
  "${AOS_MESSAGE_PACK:?}" "${AOS_NCURSES:?}" "${AOS_LZ4:?}" "${AOS_BZIP2:?}" \
  "${AOS_SNAPPY:?}" "${AOS_ZSTD:?}" "${AOS_LIBAIO:?}" "${AOS_LIBURING:?}" \
  "${AOS_BOOST_DEV:?}"

mkdir build
cd build

extra_cmake_args=()
if [ "$AOS_IS_LINUX_CROSS" = "1" ]; then
  : "${AOS_LINUX_SYSTEM_PROCESSOR:?}"
  # MariaDB's CPU-specific sources recognize aarch64 rather than arm64.
  # Keep the cross toolchain and execution wrapper while using that spelling.
  # shellcheck disable=SC2206
  extra_cmake_args=(${cmakeFlags:-} "-DCMAKE_SYSTEM_PROCESSOR=${AOS_LINUX_SYSTEM_PROCESSOR}")
fi

cmake .. \
  "${extra_cmake_args[@]}" \
  -DCMAKE_INSTALL_PREFIX="$out" \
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
  -DCURSES_LIBRARY="${AOS_NCURSES}/lib/libncursesw.so" \
  -DCURSES_INCLUDE_PATH="${AOS_NCURSES}/include" \
  -DLZ4_LIBRARIES="${AOS_LZ4}/lib/liblz4.so" \
  -DLZ4_INCLUDE_DIRS="${AOS_LZ4}/include" \
  -DBZIP2_LIBRARIES="${AOS_BZIP2}/lib/libbz2.so" \
  -DBZIP2_INCLUDE_DIR="${AOS_BZIP2}/include" \
  -DSNAPPY_LIBRARIES="${AOS_SNAPPY}/lib/libsnappy.so" \
  -DSNAPPY_INCLUDE_DIRS="${AOS_SNAPPY}/include" \
  -DSnappy_LIBRARIES="${AOS_SNAPPY}/lib/libsnappy.so" \
  -DSnappy_INCLUDE_DIRS="${AOS_SNAPPY}/include" \
  -DZSTD_LIBRARIES="${AOS_ZSTD}/lib/libzstd.so" \
  -DZSTD_INCLUDE_DIRS="${AOS_ZSTD}/include" \
  -DLIBAIO_LIBRARIES="${AOS_LIBAIO}/lib/libaio.so" \
  -DLIBAIO_INCLUDE_DIRS="${AOS_LIBAIO}/include" \
  -DURING_LIBRARIES="${AOS_LIBURING}/lib/liburing.so" \
  -DURING_INCLUDE_DIRS="${AOS_LIBURING}/include" \
  -DWITH_JEMALLOC:STRING=yes \
  -DWITH_NUMA:BOOL=ON \
  -DWITH_LIBURING:BOOL=ON \
  -DWITH_ROCKSDB_BZip2:STRING=ON \
  -DWITH_ROCKSDB_LZ4:STRING=ON \
  -DWITH_ROCKSDB_Snappy:STRING=ON \
  -DWITH_ROCKSDB_ZSTD:STRING=ON \
  -DWITH_SYSTEMD:STRING=yes \
  -DWITH_UNIT_TESTS:BOOL=ON \
  -DPLUGIN_COLUMNSTORE:STRING=NO \
  -DAWS_SDK_EXTERNAL_PROJECT:BOOL=OFF \
  -DBOOST_ROOT="${AOS_BOOST_DEV}"

# mysql_release's documented `community` set is upstream's complete
# GPLv2 community feature set (currently xlarge). The AWS KMS plugin
# is deliberately outside that distributable set: upstream requires
# NOT_FOR_DISTRIBUTION because the Apache-2.0 AWS SDK is incompatible
# with MariaDB's GPLv2-only server. OFF forbids CMake's network-only
# ExternalProject fallback; it does not reduce the distributable
# community feature set.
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
  'WITH_NUMA:BOOL=ON' \
  'WITH_LIBURING:BOOL=ON' \
  'WITH_ROCKSDB_BZip2:STRING=ON' \
  'WITH_ROCKSDB_LZ4:STRING=ON' \
  'WITH_ROCKSDB_Snappy:STRING=ON' \
  'WITH_ROCKSDB_ZSTD:STRING=ON' \
  'WITH_SYSTEMD:STRING=yes' \
  'WITH_UNIT_TESTS:BOOL=ON' \
  'PLUGIN_COLUMNSTORE:STRING=NO' \
  'AWS_SDK_EXTERNAL_PROJECT:BOOL=OFF'; do
  grep "^$setting$" CMakeCache.txt
done

grep '^#define HAVE_SYSTEMD 1$' include/my_config.h
