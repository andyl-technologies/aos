# shellcheck shell=bash
# IOKit and Security (SecureTransport, Keychain, JDK Security) framework smoke checks.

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
