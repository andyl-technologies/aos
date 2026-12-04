#ifndef _SECURITY_SECTRUSTSETTINGS_H_
#define _SECURITY_SECTRUSTSETTINGS_H_
#include <Security/SecBase.h>

#define kSecTrustSettingsPolicy CFSTR("kSecTrustSettingsPolicy")
#define kSecTrustSettingsApplication CFSTR("kSecTrustSettingsApplication")
#define kSecTrustSettingsPolicyString CFSTR("kSecTrustSettingsPolicyString")
#define kSecTrustSettingsResult CFSTR("kSecTrustSettingsResult")

typedef CF_ENUM(uint32_t, SecTrustSettingsResult) {
  kSecTrustSettingsResultInvalid = 0,
  kSecTrustSettingsResultTrustRoot = 1,
  kSecTrustSettingsResultTrustAsRoot = 2,
  kSecTrustSettingsResultDeny = 3,
  kSecTrustSettingsResultUnspecified = 4
};

typedef CF_ENUM(uint32_t, SecTrustSettingsDomain) {
  kSecTrustSettingsDomainUser = 0,
  kSecTrustSettingsDomainAdmin = 1,
  kSecTrustSettingsDomainSystem = 2
};

__BEGIN_DECLS
OSStatus SecTrustSettingsCopyTrustSettings(
  SecCertificateRef certificate,
  SecTrustSettingsDomain domain,
  CFArrayRef *trustSettings
);
OSStatus SecTrustSettingsCopyCertificates(
  SecTrustSettingsDomain domain,
  CFArrayRef * __nullable CF_RETURNS_RETAINED certArray
);
__END_DECLS
#endif
