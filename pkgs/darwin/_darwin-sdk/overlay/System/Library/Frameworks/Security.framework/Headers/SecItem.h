#ifndef _SECURITY_SECITEM_H_
#define _SECURITY_SECITEM_H_
#include <Security/SecBase.h>
__BEGIN_DECLS
extern const CFStringRef kSecClass;
extern const CFStringRef kSecClassCertificate;
extern const CFStringRef kSecClassIdentity;
extern const CFStringRef kSecAttrLabel;
extern const CFStringRef kSecMatchLimit;
extern const CFStringRef kSecMatchLimitAll;
extern const CFStringRef kSecMatchSearchList;
extern const CFStringRef kSecMatchPolicy;
extern const CFStringRef kSecReturnRef;
OSStatus SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result);
__END_DECLS
#endif
