# shellcheck shell=bash
# CoreFoundation, CoreServices, Hypervisor, IOKit, Security, and umbrella
# reexport smoke checks.

printf '%s\n' \
  '#include <ApplicationServices/ApplicationServices.h>' \
  '#include <CoreFoundation/CoreFoundation.h>' \
  '#include <CoreServices/CoreServices.h>' \
  '#include <sys/ioctl.h>' \
  '#include <net/bpf.h>' \
  '#include <net/ethernet.h>' \
  '#include <net/if_media.h>' \
  '#include <netinet/in_var.h>' \
  '#include <netinet/tcp_fsm.h>' \
  '#include <netinet/tcp_timer.h>' \
  '#include <rpc/pmap_prot.h>' \
  '#include <rpc/rpc.h>' \
  '#include <sys/ptrace.h>' \
  '#include <sys/syscall.h>' \
  '#include <sys/ttydev.h>' \
  '#include <sys/xattr.h>' \
  '#include <sys/vnode.h>' \
  '#include <SystemConfiguration/SCNetworkConfiguration.h>' \
  '#include <SystemConfiguration/SystemConfiguration.h>' \
  '_Static_assert(kSCNetworkFlagsReachable == (1u << 1), "legacy reachability flag");' \
  '_Static_assert(kSCNetworkReachabilityFlagsConnectionOnTraffic == (1u << 3), "on-traffic reachability flag");' \
  '_Static_assert(BPF_MAJOR_VERSION == 1, "BPF ABI major version");' \
  '_Static_assert(BPF_MINOR_VERSION == 1, "BPF ABI minor version");' \
  '_Static_assert(PT_CONTINUE == 7, "ptrace continue request");' \
  '_Static_assert(PT_ATTACH == 10, "ptrace attach request");' \
  '_Static_assert(PT_DETACH == 11, "ptrace detach request");' \
  '_Static_assert(VT_HFS == 16, "HFS filesystem tag ABI");' \
  '_Static_assert(sizeof(((struct in6_ifreq *)0)->ifr_name) == IFNAMSIZ, "IPv6 interface name ABI");' \
  '_Static_assert(SIOCGIFNETMASK_IN6 == _IOWR('"'"'i'"'"', 37, struct in6_ifreq), "IPv6 netmask ioctl ABI");' \
  'int main(void) {' \
  '  int (*ptraceFunction)(int, pid_t, caddr_t, int) = ptrace;' \
  '  struct in6_ifreq ipv6Interface = { 0 };' \
  '  ipv6Interface.ifr_ifru.ifru_addr.sin6_family = AF_INET6;' \
  '  CFStringRef label = CFSTR("aos Darwin SDK");' \
  '  CFStringRef canonicalLanguage = CFLocaleCreateCanonicalLanguageIdentifierFromString(kCFAllocatorDefault, label);' \
  '  CFIndex maximum = CFStringGetMaximumSizeForEncoding(CFStringGetLength(label), kCFStringEncodingUTF8);' \
  '  UInt8 stringBuffer[32];' \
  '  CFIndex usedStringBytes = 0;' \
  '  CFIndex convertedCharacters = CFStringGetBytes(label, CFRangeMake(0, CFStringGetLength(label)), kCFStringEncodingUTF8, 0, false, stringBuffer, sizeof(stringBuffer), &usedStringBytes);' \
  '  CFTimeZoneRef zone = CFTimeZoneCopyDefault();' \
  '  CFTimeZoneRef systemZone = CFTimeZoneCopySystem();' \
  '  CFTimeZoneResetSystem();' \
  '  CFStringRef zoneName = zone == NULL ? NULL : CFTimeZoneGetName(zone);' \
  '  CFStringRef path = CFStringCreateWithCString(kCFAllocatorDefault, ".", kCFStringEncodingUTF8);' \
  '  CFStringRef pathCopy = path == NULL ? NULL : CFStringCreateCopy(kCFAllocatorDefault, path);' \
  '  CFMutableStringRef mutablePath = path == NULL ? NULL : CFStringCreateMutableCopy(kCFAllocatorDefault, 0, path);' \
  '  if (mutablePath != NULL) CFStringNormalize(mutablePath, kCFStringNormalizationFormC);' \
  '  const UniChar noCopyCharacters[] = { 65, 79, 83 };' \
  '  CFStringRef noCopyString = CFStringCreateWithCharactersNoCopy(kCFAllocatorMalloc, noCopyCharacters, 3, kCFAllocatorMalloc);' \
  '  int numberValue = 1;' \
  '  CFNumberRef number = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &numberValue);' \
  '  Boolean numberIsFloat = CFNumberIsFloatType(number);' \
  '  CFTypeRef collectable = CFMakeCollectable(noCopyString);' \
  '  CFComparisonResult pathComparison = pathCopy == NULL ? kCFCompareLessThan : CFStringCompare(pathCopy, path, 0);' \
  '  Boolean pathHasPrefix = pathCopy != NULL && CFStringHasPrefix(pathCopy, CFSTR("."));' \
  '  CFURLRef pathURL = path == NULL ? NULL : CFURLCreateWithFileSystemPath(kCFAllocatorDefault, path, kCFURLPOSIXPathStyle, true);' \
  '  UInt8 pathBuffer[32];' \
  '  Boolean represented = pathURL != NULL && CFURLGetFileSystemRepresentation(pathURL, true, pathBuffer, sizeof(pathBuffer));' \
  '  CFURLRef url = CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault, (const UInt8 *)".", 1, false);' \
  '  Boolean (*copyResource)(CFAllocatorRef, CFURLRef, CFDataRef *, CFDictionaryRef *, CFArrayRef, SInt32 *) = CFURLCreateDataAndPropertiesFromResource;' \
  '  const CFDictionaryKeyCallBacks *copyStringCallbacks = &kCFCopyStringDictionaryKeyCallBacks;' \
  '  CFBundleRef bundle = url == NULL ? NULL : CFBundleCreate(kCFAllocatorDefault, url);' \
  '  CFURLRef executable = bundle == NULL ? NULL : CFBundleCopyExecutableURL(bundle);' \
  '  CFStringRef identifier = bundle == NULL ? NULL : CFBundleGetIdentifier(bundle);' \
  '  CFTypeRef value = bundle == NULL ? NULL : CFBundleGetValueForInfoDictionaryKey(bundle, CFSTR("CFBundleIdentifier"));' \
  '  CFUUIDRef uuid = CFUUIDCreate(kCFAllocatorDefault);' \
  '  CFStringRef uuidString = uuid == NULL ? NULL : CFUUIDCreateString(kCFAllocatorDefault, uuid);' \
  '  CFStringRef typeDescription = CFCopyTypeIDDescription(CFStringGetTypeID());' \
  '  CFDictionaryRef proxies = SCDynamicStoreCopyProxies(NULL);' \
  '  OSStatus launchStatus = LSOpenCFURLRef(url, NULL);' \
  '  char attributes[32];' \
  '  ssize_t attributeSize = getxattr(".", "com.andyl.aos.smoke", attributes, sizeof(attributes), 0, XATTR_NOFOLLOW);' \
  '  ssize_t attributeListSize = listxattr(".", attributes, sizeof(attributes), XATTR_NOFOLLOW);' \
  '  int attributeSetStatus = setxattr(".", "com.andyl.aos.smoke", "aos", 3, 0, XATTR_CREATE);' \
  '  int attributeRemoveStatus = removexattr(".", "com.andyl.aos.smoke", XATTR_NOFOLLOW);' \
  '  if (proxies != NULL) CFRelease(proxies);' \
  '  if (typeDescription != NULL) CFRelease(typeDescription);' \
  '  if (uuidString != NULL) CFRelease(uuidString);' \
  '  if (uuid != NULL) CFRelease(uuid);' \
  '  if (executable != NULL) CFRelease(executable);' \
  '  if (bundle != NULL) CFRelease(bundle);' \
  '  if (url != NULL) CFRelease(url);' \
  '  if (pathURL != NULL) CFRelease(pathURL);' \
  '  if (pathCopy != NULL) CFRelease(pathCopy);' \
  '  if (mutablePath != NULL) CFRelease(mutablePath);' \
  '  if (number != NULL) CFRelease(number);' \
  '  if (path != NULL) CFRelease(path);' \
  '  if (systemZone != NULL) CFRelease(systemZone);' \
  '  if (zone != NULL) CFRelease(zone);' \
  '  if (canonicalLanguage != NULL) CFRelease(canonicalLanguage);' \
  '  struct ether_addr address = { { 0 } };' \
  '  struct bpf_hdr bpfHeader = { 0 };' \
  '  return ptraceFunction == NULL || ipv6Interface.ifr_ifru.ifru_addr.sin6_family != AF_INET6 || label == NULL || canonicalLanguage == NULL || maximum < 0 || convertedCharacters < 0 || usedStringBytes < 0 || zoneName == NULL || systemZone == NULL || pathComparison != kCFCompareEqualTo || !pathHasPrefix || mutablePath == NULL || noCopyString == NULL || collectable == NULL || numberIsFloat || copyResource == NULL || copyStringCallbacks == NULL || identifier == value || !represented || launchStatus == -1 || attributeSize < -1 || attributeListSize < -1 || attributeSetStatus < -1 || attributeRemoveStatus < -1 || address.octet[0] != 0 || bpfHeader.bh_hdrlen != 0 || ETHER_ADDR_LEN != 6 || XATTR_CREATE != 0x0002 || XATTR_REPLACE != 0x0004;' \
  '}' \
  > framework-smoke.c
"$CC" framework-smoke.c \
  -framework CoreFoundation \
  -framework CoreServices \
  -framework SystemConfiguration \
  -lobjc \
  -o "$c/bin/aos-darwin-framework-smoke"

printf '%s\n' \
  '#include <Hypervisor/Hypervisor.h>' \
  '#if defined(__aarch64__) || defined(__arm64__)' \
  'int main(void) {' \
  '  uint32_t ipaSize = 0;' \
  '  uint64_t feature = 0;' \
  '  hv_vm_config_t vmConfig = hv_vm_config_create();' \
  '  hv_vcpu_config_t vcpuConfig = hv_vcpu_config_create();' \
  '  hv_return_t result = hv_vm_config_get_default_ipa_size(&ipaSize);' \
  '  result |= hv_vm_config_get_max_ipa_size(&ipaSize);' \
  '  result |= hv_vm_config_set_ipa_size(vmConfig, ipaSize);' \
  '  result |= hv_vcpu_config_get_feature_reg(vcpuConfig, HV_FEATURE_REG_ID_AA64DFR0_EL1, &feature);' \
  '  result |= hv_vm_create(vmConfig);' \
  '  os_release(vcpuConfig);' \
  '  os_release(vmConfig);' \
  '  return result == HV_SUCCESS && feature == 0;' \
  '}' \
  '#else' \
  '#include <Hypervisor/hv_vmx.h>' \
  '_Static_assert(CPU_BASED_TSC_OFFSET == (1u << 3), "primary TSC-offset capability");' \
  '_Static_assert(CPU_BASED2_RDTSCP == (1u << 3), "secondary RDTSCP capability");' \
  '_Static_assert(CPU_BASED2_INVPCID == (1u << 12), "secondary INVPCID capability");' \
  '_Static_assert(CPU_BASED2_XSAVES_XRSTORS == (1u << 20), "secondary XSAVES capability");' \
  '_Static_assert(VMX_REASON_VMCALL == 18, "VMCALL exit reason");' \
  'int main(void) {' \
  '  uint64_t capability = 0;' \
  '  hv_vcpuid_t vcpu = 0;' \
  '  hv_return_t result = hv_vm_create(HV_VM_DEFAULT);' \
  '  result |= hv_vcpu_create(&vcpu, HV_VCPU_DEFAULT);' \
  '  result |= hv_vmx_read_capability(HV_VMX_CAP_PROCBASED, &capability);' \
  '  return result == HV_SUCCESS && capability == 0;' \
  '}' \
  '#endif' \
  > hypervisor-smoke.c
"$CC" hypervisor-smoke.c -framework Hypervisor \
  -o "$c/bin/aos-darwin-hypervisor-smoke"

printf '%s\n' \
  '#include <CoreFoundation/CoreFoundation.h>' \
  '#include <CoreServices/CoreServices.h>' \
  'static void aos_fsevent_callback(ConstFSEventStreamRef stream, void *info, size_t count, void *paths, const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]) { (void)stream; (void)info; (void)count; (void)paths; (void)flags; (void)ids; }' \
  'int main(void) {' \
  '  const UInt8 textBytes[] = { 97, 111, 115 };' \
  '  CFStringRef text = CFStringCreateWithBytes(kCFAllocatorDefault, textBytes, 3, kCFStringEncodingUTF8, false);' \
  '  const UInt8 *dataBytes = CFDataGetBytePtr(NULL);' \
  '  const void *values[] = { text };' \
  '  CFArrayRef immutable = CFArrayCreate(kCFAllocatorDefault, values, 1, &kCFTypeArrayCallBacks);' \
  '  CFMutableArrayRef mutable = CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks);' \
  '  CFArrayAppendValue(mutable, values[0]);' \
  '  CFArrayInsertValueAtIndex(mutable, 0, values[0]);' \
  '  CFURLRef base = CFURLCreateWithFileSystemPath(kCFAllocatorDefault, CFSTR("."), kCFURLPOSIXPathStyle, true);' \
  '  CFURLRef child = CFURLCreateCopyAppendingPathComponent(kCFAllocatorDefault, base, CFSTR("aos"), false);' \
  '  CFURLRef parent = CFURLCreateCopyDeletingLastPathComponent(kCFAllocatorDefault, child);' \
  '  CFURLRef absolute = CFURLCopyAbsoluteURL(parent);' \
  '  CFStringRef path = CFURLCopyFileSystemPath(absolute, kCFURLPOSIXPathStyle);' \
  '  CFStringRef last = CFURLCopyLastPathComponent(child);' \
  '  CFURLRef reference = CFURLCreateFileReferenceURL(kCFAllocatorDefault, child, NULL);' \
  '  CFURLRef filePath = CFURLCreateFilePathURL(kCFAllocatorDefault, reference, NULL);' \
  '  Boolean reachable = CFURLResourceIsReachable(filePath, NULL);' \
  '  Boolean propertySet = CFURLSetResourcePropertyForKey(filePath, CFSTR("aos"), kCFBooleanTrue, NULL);' \
  '  LangCode language = 0;' \
  '  RegionCode region = 0;' \
  '  OSStatus localeStatus = LocaleStringToLangAndRegionCodes("en_US", &language, &region);' \
  '  FSEventStreamContext context = { 0, NULL, NULL, NULL, NULL };' \
  '  FSEventStreamRef stream = FSEventStreamCreate(kCFAllocatorDefault, aos_fsevent_callback, &context, immutable, kFSEventStreamEventIdSinceNow, 0.1, kFSEventStreamCreateFlagFileEvents);' \
  '  CFRunLoopRef runLoop = CFRunLoopGetCurrent();' \
  '  Boolean waiting = CFRunLoopIsWaiting(runLoop);' \
  '  FSEventStreamScheduleWithRunLoop(stream, runLoop, kCFRunLoopDefaultMode);' \
  '  FSEventStreamSetDispatchQueue(stream, NULL);' \
  '  Boolean started = FSEventStreamStart(stream);' \
  '  dev_t device = FSEventStreamGetDeviceBeingWatched(stream);' \
  '  FSEventStreamEventId current = FSEventsGetCurrentEventId();' \
  '  Boolean purged = FSEventsPurgeEventsForDeviceUpToEventId(device, current);' \
  '  FSEventStreamStop(stream);' \
  '  FSEventStreamInvalidate(stream);' \
  '  FSEventStreamRelease(stream);' \
  '  if (filePath != NULL) CFRelease(filePath);' \
  '  if (reference != NULL) CFRelease(reference);' \
  '  if (last != NULL) CFRelease(last);' \
  '  if (path != NULL) CFRelease(path);' \
  '  if (absolute != NULL) CFRelease(absolute);' \
  '  if (parent != NULL) CFRelease(parent);' \
  '  if (child != NULL) CFRelease(child);' \
  '  if (base != NULL) CFRelease(base);' \
  '  if (mutable != NULL) CFRelease(mutable);' \
  '  if (immutable != NULL) CFRelease(immutable);' \
  '  if (text != NULL) CFRelease(text);' \
  '  return reachable && propertySet && started && purged && waiting && localeStatus == kLocalesTableFormatErr && language == 0 && region == 0 && current == 0 && dataBytes == NULL;' \
  '}' \
  > coreservices-smoke.c
# CoreServices is an umbrella and must carry its CoreFoundation
# reexport without consumers repeating the underlying framework.
"$CC" coreservices-smoke.c -framework CoreServices \
  -o "$c/bin/aos-darwin-coreservices-smoke"

# OpenJDK's libnet links the documented CoreServices umbrella,
# whose CFNetwork import must also carry the framework reexport.
"$CC" "$CFNETWORK_SMOKE_SRC" \
  -framework CoreFoundation \
  -framework CoreServices \
  -o "$c/bin/aos-darwin-coreservices-cfnetwork-smoke"

# OpenJDK's libnio likewise relies on CoreServices to carry the
# canonical nested LaunchServices framework for legacy UTI APIs.
"$CC" "$LAUNCHSERVICES_SMOKE_SRC" \
  -framework CoreFoundation \
  -framework CoreServices \
  -o "$c/bin/aos-darwin-coreservices-launchservices-smoke"

# OpenJDK links this public umbrella without repeating its
# documented CoreText and CoreServices/CarbonCore dependencies.
"$CC" "$APPLICATIONSERVICES_SMOKE_SRC" \
  -framework ApplicationServices \
  -o "$c/bin/aos-darwin-applicationservices-reexports-smoke"

# The Java sound implementation is C++ but consumes these APIs
# through their canonical C linkage.
"$CXX" "$AUDIO_CXX_SMOKE_SRC" \
  -framework AudioToolbox \
  -framework AudioUnit \
  -framework CoreAudio \
  -o "$cxx/bin/aos-darwin-audio-cxx-smoke"

"$CC" "$QUARTZCORE_SMOKE_SRC" \
  -framework QuartzCore \
  -o "$c/bin/aos-darwin-quartzcore-corevideo-smoke"

# Match Clang's plugin topology: a dylib records the versioned
# CoreServices install name, then a flat-namespace bundle links
# that dylib and makes ld64 follow the transitive framework edge.
printf '%s\n' \
  '#include <CoreFoundation/CoreFoundation.h>' \
  '#include <CoreServices/CoreServices.h>' \
  'int aos_core_services_reexport(void) {' \
  '  const UInt8 textBytes[] = { 97, 111, 115 };' \
  '  CFStringRef text = CFStringCreateWithBytes(kCFAllocatorDefault, textBytes, 3, kCFStringEncodingUTF8, false);' \
  '  if (text != NULL) CFRelease(text);' \
  '  return text == NULL;' \
  '}' \
  > coreservices-reexport.c
"$CC" -dynamiclib coreservices-reexport.c -framework CoreServices \
  -Wl,-install_name,"$c/lib/libaos-darwin-coreservices-reexport.dylib" \
  -o "$c/lib/libaos-darwin-coreservices-reexport.dylib"
# The generic fixup phase uses the GNU --strip-unneeded spelling.
# Darwin's wrapper must translate it to a supported Mach-O
# operation and remove dead N_OSO/string-table build paths.
"$STRIP" --strip-unneeded \
  "$c/lib/libaos-darwin-coreservices-reexport.dylib"
printf '%s\n' \
  'extern int aos_core_services_reexport(void);' \
  'int aos_core_services_plugin(void) { return aos_core_services_reexport(); }' \
  > coreservices-plugin.c
"$CC" -bundle coreservices-plugin.c \
  -Wl,-flat_namespace -Wl,-undefined -Wl,dynamic_lookup \
  "$c/lib/libaos-darwin-coreservices-reexport.dylib" \
  -o "$c/lib/aos-darwin-coreservices-plugin.bundle"

printf '%s\n' \
  '#include <IOKit/IOKitLib.h>' \
  '#include <IOKit/storage/IOBlockStorageDevice.h>' \
  '#include <IOKit/storage/IOCDMedia.h>' \
  '#include <IOKit/storage/IODVDMedia.h>' \
  '#include <IOKit/storage/IOMediaBSDClient.h>' \
  '#include <IOKit/storage/ata/ATASMARTLib.h>' \
  '#include <IOKit/usb/IOUSBHostFamilyDefinitions.h>' \
  '#include <IOKit/usb/IOUSBLib.h>' \
  '#include <Security/Security.h>' \
  'int main(void) {' \
  '  SecTaskRef task = SecTaskCreateFromSelf(kCFAllocatorDefault);' \
  '  if (task != NULL) CFRelease(task);' \
  '  CFMutableDictionaryRef matching = IOServiceMatching(kIOUSBDeviceClassName);' \
  '  CFDictionaryAddValue(matching, CFSTR("AOSKey"), CFSTR("AOSValue"));' \
  '  io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, matching);' \
  '  CFTypeRef property = IORegistryEntrySearchCFProperty(service, kIOServicePlane, CFSTR("IOClass"), kCFAllocatorDefault, 0);' \
  '  if (property != NULL) CFRelease(property);' \
  '  if (service != IO_OBJECT_NULL) IOObjectRelease(service);' \
  '  CFMutableDictionaryRef idMatching = IORegistryEntryIDMatching(0);' \
  '  if (idMatching != NULL) CFRelease(idMatching);' \
  '  host_basic_info_data_t hostInfo = { 0 };' \
  '  mach_msg_type_number_t hostInfoCount = HOST_BASIC_INFO_COUNT;' \
  '  kern_return_t hostStatus = host_info(mach_host_self(), HOST_BASIC_INFO, (host_info_t)&hostInfo, &hostInfoCount);' \
  '  unsigned long mediaIoctls[] = { DKIOCGETBLOCKSIZE, DKIOCGETBLOCKCOUNT };' \
  '  return kIOCDMediaClass[0] != 73 || kIODVDMediaClass[0] != 73 || mediaIoctls[0] == mediaIoctls[1] || (hostStatus != KERN_SUCCESS && hostStatus != KERN_FAILURE);' \
  '}' \
  > iokit-smoke.c
"$CC" iokit-smoke.c \
  -framework IOKit \
  -framework CoreFoundation \
  -framework Security \
  -o "$c/bin/aos-darwin-iokit-smoke"

printf '%s\n' \
  '#include <Security/AuthSession.h>' \
  '#include <Security/SecImportExport.h>' \
  '#include <Security/Security.h>' \
  '#if defined(__arm64__)' \
  '_Static_assert(sizeof(SSLCipherSuite) == 2, "arm64 SecureTransport cipher ABI");' \
  '#else' \
  '_Static_assert(sizeof(SSLCipherSuite) == 4, "x86_64 SecureTransport cipher ABI");' \
  '#endif' \
  'static OSStatus aos_ssl_read(SSLConnectionRef connection, void *data, size_t *length) { (void)connection; (void)data; (void)length; return errSSLClosedGraceful; }' \
  'static OSStatus aos_ssl_write(SSLConnectionRef connection, const void *data, size_t *length) { (void)connection; (void)data; (void)length; return errSSLClosedGraceful; }' \
  'int main(void) {' \
  '  SecuritySessionId session = 0;' \
  '  SessionAttributeBits attributes = 0;' \
  '  OSStatus sessionStatus = SessionGetInfo(callerSecuritySession, &session, &attributes);' \
  '  SecKeyImportExportParameters importParameters = {' \
  '    .version = SEC_KEY_IMPORT_EXPORT_PARAMS_VERSION,' \
  '    .flags = 0,' \
  '    .keyUsage = CSSM_KEYUSE_ANY,' \
  '    .keyAttributes = CSSM_KEYATTR_RETURN_DEFAULT' \
  '  };' \
  '  SecExternalFormat externalFormat = kSecFormatWrappedPKCS8;' \
  '  SecExternalItemType externalType = kSecItemTypePrivateKey;' \
  '  CFDataRef exportedData = NULL;' \
  '  CFArrayRef importedItems = NULL;' \
  '  OSStatus exportStatus = SecKeychainItemExport(NULL, kSecFormatPKCS12, kSecItemPemArmour, &importParameters, &exportedData);' \
  '  OSStatus importStatus = SecKeychainItemImport(NULL, NULL, &externalFormat, &externalType, 0, &importParameters, NULL, &importedItems);' \
  '  SSLContextRef context = SSLCreateContext(kCFAllocatorDefault, kSSLClientSide, kSSLStreamType);' \
  '  SSLSetIOFuncs(context, aos_ssl_read, aos_ssl_write);' \
  '  SSLSetConnection(context, NULL);' \
  '  SSLSetSessionOption(context, kSSLSessionOptionBreakOnServerAuth, true);' \
  '  SSLSetProtocolVersionMin(context, kTLSProtocol1);' \
  '  SSLSetProtocolVersionMax(context, kTLSProtocol12);' \
  '  SSLSetPeerDomainName(context, "localhost", 9);' \
  '  SSLCipherSuite ciphers[1] = { TLS_RSA_WITH_AES_128_CBC_SHA };' \
  '  size_t cipherCount = 1;' \
  '  OSStatus countedCiphers = SSLGetNumberSupportedCiphers(context, &cipherCount);' \
  '  OSStatus copiedCiphers = SSLGetSupportedCiphers(context, ciphers, &cipherCount);' \
  '  OSStatus enabledCiphers = SSLSetEnabledCiphers(context, ciphers, cipherCount);' \
  '  OSStatus setCertificate = SSLSetCertificate(context, NULL);' \
  '  OSStatus setPeer = SSLSetPeerID(context, "aos", 3);' \
  '  OSStatus gotCipher = SSLGetNegotiatedCipher(context, ciphers);' \
  '  SSLProtocol negotiatedProtocol = kSSLProtocolUnknown;' \
  '  OSStatus gotProtocol = SSLGetNegotiatedProtocolVersion(context, &negotiatedProtocol);' \
  '  OSStatus setAlpn = SSLSetALPNProtocols(context, NULL);' \
  '  CFArrayRef alpn = NULL;' \
  '  OSStatus copiedAlpn = SSLCopyALPNProtocols(context, &alpn);' \
  '  size_t buffered = 0;' \
  '  OSStatus gotBuffered = SSLGetBufferedReadSize(context, &buffered);' \
  '  OSStatus handshake = SSLHandshake(context);' \
  '  SecTrustRef trust = NULL;' \
  '  SSLCopyPeerTrust(context, &trust);' \
  '  SecTrustResultType trustResult = kSecTrustResultInvalid;' \
  '  if (trust != NULL) SecTrustEvaluate(trust, &trustResult);' \
  '  SecCertificateRef certificate = trust == NULL ? NULL : SecTrustGetCertificateAtIndex(trust, 0);' \
  '  CFDataRef certificateData = certificate == NULL ? NULL : SecCertificateCopyData(certificate);' \
  '  SecCertificateRef createdCertificate = SecCertificateCreateWithData(kCFAllocatorDefault, certificateData);' \
  '  CFStringRef subjectSummary = SecCertificateCopySubjectSummary(certificate);' \
  '  CFStringRef commonName = NULL;' \
  '  OSStatus copiedCommonName = SecCertificateCopyCommonName(certificate, &commonName);' \
  '  CFStringRef longDescription = SecCertificateCopyLongDescription(kCFAllocatorDefault, certificate, NULL);' \
  '  SecPolicyRef policy = SecPolicyCreateSSL(false, NULL);' \
  '  CFDictionaryRef policyProperties = policy == NULL ? NULL : SecPolicyCopyProperties(policy);' \
  '  bool policyScoped = policyProperties != NULL && CFDictionaryContainsKey(policyProperties, kSecPolicyOid);' \
  '  bool sslPolicy = CFEqual(kSecPolicyAppleSSL, kSecPolicyAppleSSL);' \
  '  CFMutableArrayRef subjectCertificates = CFArrayCreateMutable(NULL, 1, &kCFTypeArrayCallBacks);' \
  '  CFArraySetValueAtIndex(subjectCertificates, 0, certificate);' \
  '  SecTrustRef certificateTrust = NULL;' \
  '  OSStatus createdTrust = SecTrustCreateWithCertificates(subjectCertificates, policy, &certificateTrust);' \
  '  bool trusted = certificateTrust != NULL && SecTrustEvaluateWithError(certificateTrust, NULL);' \
  '  const UInt8 securityTextBytes[] = { 97, 111, 115 };' \
  '  CFStringRef noCopyText = CFStringCreateWithBytesNoCopy(kCFAllocatorDefault, securityTextBytes, 3, kCFStringEncodingUTF8, false, kCFAllocatorNull);' \
  '  CFArrayRef trustSettings = NULL;' \
  '  OSStatus copiedTrustSettings = SecTrustSettingsCopyTrustSettings(certificate, kSecTrustSettingsDomainUser, &trustSettings);' \
  '  CFArrayRef trustCertificates = NULL;' \
  '  OSStatus copiedTrustCertificates = SecTrustSettingsCopyCertificates(kSecTrustSettingsDomainUser, &trustCertificates);' \
  '  OSStatus anchorsOnly = SecTrustSetAnchorCertificatesOnly(certificateTrust, true);' \
  '  SecKeyRef publicKey = SecTrustCopyPublicKey(certificateTrust);' \
  '  CFIndex trustCertificateCount = SecTrustGetCertificateCount(certificateTrust);' \
  '  CFDataRef publicKeyData = SecKeyCopyExternalRepresentation(publicKey, NULL);' \
  '  SecIdentityRef identity = NULL;' \
  '  OSStatus createdIdentity = SecIdentityCreateWithCertificate(NULL, certificate, &identity);' \
  '  SecItemImportExportKeyParameters itemImportParameters = { .version = SEC_KEY_IMPORT_EXPORT_PARAMS_VERSION, .flags = 0 };' \
  '  CFArrayRef itemImports = NULL;' \
  '  OSStatus importedItem = SecItemImport(NULL, NULL, &externalFormat, &externalType, 0, &itemImportParameters, NULL, &itemImports);' \
  '  const void *policyConstants[] = { kSecPolicyAppleSSL, kSecPolicyOid };' \
  '  const void *trustSettingKeys[] = { kSecTrustSettingsApplication, kSecTrustSettingsPolicy, kSecTrustSettingsPolicyString, kSecTrustSettingsResult };' \
  '  const void *queryKeys[] = { kSecClass, kSecMatchLimit, kSecReturnRef };' \
  '  const void *queryValues[] = { kSecClassCertificate, kSecMatchLimitAll, kCFBooleanTrue };' \
  '  const void *curlSecurityData[] = { kSecClassIdentity, kSecAttrLabel, kSecMatchPolicy, kSecImportItemIdentity };' \
  '  CFDictionaryRef query = CFDictionaryCreate(kCFAllocatorDefault, queryKeys, queryValues, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);' \
  '  CFTypeRef queryResult = NULL;' \
  '  OSStatus copiedItems = SecItemCopyMatching(query, &queryResult);' \
  '  SecKeychainRef keychain = NULL;' \
  '  SecKeychainItemRef item = NULL;' \
  '  UInt32 passwordLength = 0;' \
  '  void *passwordData = NULL;' \
  '  OSStatus copiedKeychain = SecKeychainCopyDefault(&keychain);' \
  '  OSStatus addedPassword = SecKeychainAddGenericPassword(keychain, 3, "aos", 4, "user", 4, "pass", &item);' \
  '  OSStatus foundPassword = SecKeychainFindGenericPassword(keychain, 3, "aos", 4, "user", &passwordLength, &passwordData, &item);' \
  '  OSStatus modifiedPassword = SecKeychainItemModifyAttributesAndData(item, NULL, 4, "next");' \
  '  OSStatus freedPassword = SecKeychainItemFreeContent(NULL, passwordData);' \
  '  OSStatus deletedPassword = SecKeychainItemDelete(item);' \
  '  CFStringRef error = SecCopyErrorMessageString(handshake, NULL);' \
  '  size_t processed = 0;' \
  '  SSLWrite(context, "aos", 3, &processed);' \
  '  SSLRead(context, NULL, 0, &processed);' \
  '  SSLClose(context);' \
  '  if (itemImports != NULL) CFRelease(itemImports);' \
  '  if (identity != NULL) CFRelease(identity);' \
  '  if (publicKeyData != NULL) CFRelease(publicKeyData);' \
  '  if (publicKey != NULL) CFRelease(publicKey);' \
  '  if (longDescription != NULL) CFRelease(longDescription);' \
  '  if (commonName != NULL) CFRelease(commonName);' \
  '  if (subjectSummary != NULL) CFRelease(subjectSummary);' \
  '  if (createdCertificate != NULL) CFRelease(createdCertificate);' \
  '  if (alpn != NULL) CFRelease(alpn);' \
  '  if (queryResult != NULL) CFRelease(queryResult);' \
  '  if (query != NULL) CFRelease(query);' \
  '  if (trustCertificates != NULL) CFRelease(trustCertificates);' \
  '  if (trustSettings != NULL) CFRelease(trustSettings);' \
  '  if (noCopyText != NULL) CFRelease(noCopyText);' \
  '  if (certificateTrust != NULL) CFRelease(certificateTrust);' \
  '  if (subjectCertificates != NULL) CFRelease(subjectCertificates);' \
  '  if (policyProperties != NULL) CFRelease(policyProperties);' \
  '  if (policy != NULL) CFRelease(policy);' \
  '  if (error != NULL) CFRelease(error);' \
  '  if (certificateData != NULL) CFRelease(certificateData);' \
  '  if (trust != NULL) CFRelease(trust);' \
  '  if (context != NULL) CFRelease(context);' \
  '  return trustResult == kSecTrustResultOtherError && processed == (size_t)-1 && sessionStatus == errSecItemNotFound && exportStatus == errSecItemNotFound && importStatus == errSecItemNotFound && externalFormat == kSecFormatX509Cert && externalType == kSecItemTypeCertificate && exportedData == NULL && importedItems == NULL && session == callerSecuritySession && attributes == sessionHasGraphicAccess && createdTrust == copiedTrustSettings && copiedTrustCertificates == errSecItemNotFound && noCopyText == NULL && copiedItems == errSecItemNotFound && policyConstants[0] == NULL && trustSettingKeys[0] == NULL && curlSecurityData[0] == NULL && policyScoped && sslPolicy && trusted && kSecTrustSettingsResultTrustRoot != 1 && kSecTrustSettingsResultTrustAsRoot != 2 && kSecTrustSettingsResultDeny != 3 && kSecTrustSettingsDomainAdmin != 1 && copiedKeychain == addedPassword && foundPassword == modifiedPassword && freedPassword == deletedPassword && countedCiphers == copiedCiphers && enabledCiphers == setCertificate && setPeer == gotCipher && gotProtocol == setAlpn && copiedAlpn == gotBuffered && copiedCommonName == anchorsOnly && createdIdentity == importedItem && trustCertificateCount == -1 && errSecAllocate == errSecAuthFailed && errSSLProtocol == errSSLClientHelloReceived;' \
  '}' \
  > security-smoke.c
"$CC" security-smoke.c \
  -framework CoreFoundation \
  -framework Security \
  -o "$c/bin/aos-darwin-security-smoke"

printf '%s\n' \
  '#include <Security/Security.h>' \
  'int main(void) {' \
  '  SecIdentityRef identity = NULL;' \
  '  SecCertificateRef certificate = NULL;' \
  '  SecKeyRef privateKey = NULL;' \
  '  SecIdentitySearchRef identitySearch = NULL;' \
  '  SecPolicySearchRef policySearch = NULL;' \
  '  SecPolicyRef policy = NULL;' \
  '  SecTrustRef trust = NULL;' \
  '  SecKeychainSearchRef keychainSearch = NULL;' \
  '  SecKeychainItemRef item = NULL;' \
  '  SecKeychainAttribute attribute = { kSecLabelItemAttr, 0, NULL };' \
  '  SecKeychainAttributeList attributes = { 1, &attribute };' \
  '  CSSM_DATA certificateData = { 0, NULL };' \
  '  CSSM_TP_APPLE_EVIDENCE_INFO *evidence = NULL;' \
  '  CFArrayRef anchors = NULL;' \
  '  CFArrayRef chain = NULL;' \
  '  SecTrustResultType result = kSecTrustResultInvalid;' \
  '  OSStatus status = SecIdentityCopyCertificate(identity, &certificate);' \
  '  status += SecIdentityCopyPrivateKey(identity, &privateKey);' \
  '  status += SecIdentitySearchCreate(NULL, CSSM_KEYUSE_ANY, &identitySearch);' \
  '  status += SecIdentitySearchCopyNext(identitySearch, &identity);' \
  '  status += SecPolicySearchCreate(CSSM_CERT_X_509v3, &CSSMOID_APPLE_X509_BASIC, NULL, &policySearch);' \
  '  status += SecPolicySearchCopyNext(policySearch, &policy);' \
  '  status += SecCertificateGetData(certificate, &certificateData);' \
  '  CFTypeID typeID = SecCertificateGetTypeID();' \
  '  status += SecKeychainItemCopyContent(item, NULL, &attributes, NULL, NULL);' \
  '  status += SecKeychainItemModifyContent(item, &attributes, 0, NULL);' \
  '  status += SecKeychainSearchCreateFromAttributes(NULL, kSecCertificateItemClass, &attributes, &keychainSearch);' \
  '  status += SecKeychainSearchCopyNext(keychainSearch, &item);' \
  '  status += SecTrustCopyAnchorCertificates(&anchors);' \
  '  status += SecTrustSetAnchorCertificates(trust, anchors);' \
  '  status += SecTrustGetResult(trust, &result, &chain, &evidence);' \
  '  cssmPerror("aos", status);' \
  '  return status == 0 || typeID == 0 || attribute.tag == kSecModDateItemAttr;' \
  '}' \
  > security-jdk-smoke.c
"$CC" security-jdk-smoke.c \
  -framework CoreFoundation \
  -framework Security \
  -o "$c/bin/aos-darwin-security-jdk-smoke"
