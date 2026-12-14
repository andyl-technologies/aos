# shellcheck shell=bash
# C toolchain, dsymutil DWARF resolution, preprocessing, and BSD/libSystem
# command-line SDK smoke checks.

mkdir -p "$c/bin" "$c/lib" "$cxx/bin"

printf '%s\n' \
  'extern int puts(const char *);' \
  'int main(void) { return puts("aos Darwin C smoke") < 0; }' \
  > smoke.c
"$CC" smoke.c -o "$c/bin/aos-darwin-c-smoke"

# Ruby rejects a successful configure link if dsymutil emits a
# missing-object diagnostic. Resolve normalized N_OSO paths while
# retaining actual debug information for both Darwin targets.
NIX_LDFLAGS="" "$CC" -g smoke.c -o debug-smoke 2> debug-smoke.err
test ! -s debug-smoke.err
test -s debug-smoke.dSYM/Contents/Resources/DWARF/debug-smoke
dwarfdump --verify debug-smoke.dSYM

# Dependency-only preprocessing must not receive Darwin linker
# flags; configure probes commonly combine this mode with -Werror.
"$CC" -Werror -MM smoke.c > smoke.d
grep -Fq 'smoke.o: smoke.c' smoke.d

# LLVM's dsymutil reads property lists through CoreFoundation
# streams. Exercise the exact public declarations and ABI exports
# directly so every supported target proves that link surface.
printf '%s\n' \
  '#include <CoreFoundation/CoreFoundation.h>' \
  'int main(void) {' \
  '  CFURLRef fileURL = CFURLCreateWithFileSystemPath(kCFAllocatorDefault, CFSTR("aos.plist"), kCFURLPOSIXPathStyle, false);' \
  '  CFReadStreamRef stream = CFReadStreamCreateWithFile(kCFAllocatorDefault, fileURL);' \
  '  Boolean opened = CFReadStreamOpen(stream);' \
  '  CFPropertyListFormat format = kCFPropertyListXMLFormat_v1_0;' \
  '  CFErrorRef error = NULL;' \
  '  CFPropertyListRef propertyList = CFPropertyListCreateWithStream(kCFAllocatorDefault, stream, 0, kCFPropertyListImmutable, &format, &error);' \
  '  CFReadStreamClose(stream);' \
  '  if (propertyList != NULL) CFRelease(propertyList);' \
  '  if (error != NULL) CFRelease(error);' \
  '  if (stream != NULL) CFRelease(stream);' \
  '  if (fileURL != NULL) CFRelease(fileURL);' \
  '  return opened && propertyList == NULL;' \
  '}' \
  > corefoundation-stream-smoke.c
"$CC" corefoundation-stream-smoke.c \
  -framework CoreFoundation \
  -o "$c/bin/aos-darwin-corefoundation-stream-smoke"

printf '%s\n' \
  '#include <netinet/ip_icmp.h>' \
  '#include <netinet/icmp6.h>' \
  '#include <net/if_arp.h>' \
  'int main(void) {' \
  '  struct icmp echo4 = { 0 };' \
  '  echo4.icmp_type = ICMP_ECHO;' \
  '  echo4.icmp_code = 0;' \
  '  echo4.icmp_id = 1;' \
  '  echo4.icmp_seq = 2;' \
  '  echo4.icmp_data[0] = 3;' \
  '  struct icmp6_hdr echo6 = { 0 };' \
  '  echo6.icmp6_type = ICMP6_ECHO_REQUEST;' \
  '  echo6.icmp6_code = 0;' \
  '  echo6.icmp6_id = 4;' \
  '  echo6.icmp6_seq = 5;' \
  '  struct arphdr arp = { 0 };' \
  '  return sizeof(echo4) < ICMP_ADVLENMIN || sizeof(echo6) != 8 || echo4.icmp_type == ICMP_ECHOREPLY || echo6.icmp6_type == ICMP6_ECHO_REPLY || arp.ar_hrd != 0;' \
  '}' \
  > icmp-smoke.c
"$CC" icmp-smoke.c -o "$c/bin/aos-darwin-icmp-smoke"

printf '%s\n' \
  '#include <arpa/nameser.h>' \
  '#include <dns.h>' \
  '#include <resolv.h>' \
  '#include <tzfile.h>' \
  'int main(void) {' \
  '  unsigned char answer[NS_PACKETSZ];' \
  '  char expanded[NS_MAXDNAME];' \
  '  struct __res_state state = { 0 };' \
  '  union res_sockaddr_union servers[1];' \
  '  int initialized = res_ninit(&state);' \
  '  int serverCount = res_getservers(&state, servers, 1);' \
  '  res_ndestroy(&state);' \
  '  int query = res_query("localhost", ns_c_in, ns_t_a, answer, sizeof(answer));' \
  '  int expansion = dn_expand(answer, answer + sizeof(answer), answer, expanded, sizeof(expanded));' \
  '  return initialized < -1 || serverCount < 0 || query < -1 || expansion < -1 || sizeof(struct tzhead) != 44;' \
  '}' \
  > resolver-smoke.c
"$CC" resolver-smoke.c -o "$c/bin/aos-darwin-resolver-smoke"

printf '%s\n' \
  '#include <rpcsvc/yp_prot.h>' \
  '#include <rpcsvc/ypclnt.h>' \
  'int main(void) {' \
  '  char *domain = 0;' \
  '  char *value = 0;' \
  '  int valueLength = 0;' \
  '  int domainStatus = yp_get_default_domain(&domain);' \
  '  int matchStatus = yp_match("aos", "aos", "aos", 3, &value, &valueLength);' \
  '  return domainStatus < 0 || matchStatus < 0 || valueLength < 0;' \
  '}' \
  > nis-smoke.c
"$CC" nis-smoke.c -o "$c/bin/aos-darwin-nis-smoke"

printf '%s\n' \
  '#include <iconv.h>' \
  'int main(void) {' \
  '  iconv_t converter = iconv_open("UTF-8", "UTF-8");' \
  '  if (converter != (iconv_t)-1) iconv_close(converter);' \
  '  return converter == (iconv_t)0;' \
  '}' \
  > iconv-smoke.c
"$CC" iconv-smoke.c -liconv \
  -o "$c/bin/aos-darwin-iconv-smoke"

printf '%s\n' \
  '#include <mach/mach.h>' \
  '#include <mach/mach_vm.h>' \
  '#include <membership.h>' \
  '#include <notify.h>' \
  '#include <os/log.h>' \
  '#include <readpassphrase.h>' \
  '#include <fstab.h>' \
  '#include <hfs/hfs_mount.h>' \
  '#include <servers/bootstrap.h>' \
  '#include <sys/socket.h>' \
  '#include <utmp.h>' \
  '#include <util.h>' \
  'static const void *const aos_darwin_symbols[] = {' \
  '  (const void *)&mach_vm_read_overwrite,' \
  '  (const void *)&mach_vm_region,' \
  '  (const void *)&openpty,' \
  '  (const void *)&login_tty,' \
  '  (const void *)&login,' \
  '  (const void *)&logout,' \
  '  (const void *)&forkpty,' \
  '  (const void *)&sendfile,' \
  '  (const void *)&readpassphrase,' \
  '  (const void *)&getfsent,' \
  '  (const void *)&getfsspec,' \
  '  (const void *)&getfsfile,' \
  '  (const void *)&setfsent,' \
  '  (const void *)&endfsent,' \
  '  (const void *)&bootstrap_look_up,' \
  '  (const void *)&bootstrap_check_in,' \
  '  (const void *)&bootstrap_status,' \
  '  (const void *)&mbr_uuid_to_id,' \
  '  (const void *)&mbr_uid_to_uuid,' \
  '  (const void *)&mbr_gid_to_uuid,' \
  '};' \
  'int main(void) {' \
  '  int notify_fd = -1;' \
  '  int notify_token = NOTIFY_TOKEN_INVALID;' \
  '  uint32_t notify_status = notify_register_file_descriptor("aos.cares.config", &notify_fd, 0, &notify_token);' \
  '  if (notify_status == NOTIFY_STATUS_OK) notify_cancel(notify_token);' \
  '  os_log(OS_LOG_DEFAULT, "aos Darwin command-line SDK smoke");' \
  '  return sizeof(struct utmp) == 0 || UNKNOWNUID != 99 || NOTIFY_STATUS_OK != 0 || aos_darwin_symbols[0] == 0;' \
  '}' \
  > command-line-sdk-smoke.c
"$CC" command-line-sdk-smoke.c \
  -o "$c/bin/aos-darwin-command-line-sdk-smoke"

printf '%s\n' \
  '#include <sandbox.h>' \
  'extern int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[], char **errorbuf);' \
  'int main(void) {' \
  '  char *error = 0;' \
  '  const char *const parameters[] = { 0 };' \
  '  int named = sandbox_init(kSBXProfilePureComputation, SANDBOX_NAMED, &error);' \
  '  int parameterized = sandbox_init_with_parameters("(version 1) (allow default)", 0, parameters, &error);' \
  '  sandbox_free_error(error);' \
  '  return named == parameterized && SANDBOX_NAMED_EXTERNAL == 0;' \
  '}' \
  > sandbox-smoke.c
"$CC" sandbox-smoke.c -lsandbox \
  -o "$c/bin/aos-darwin-sandbox-smoke"
