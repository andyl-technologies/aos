#ifndef _SECURITY_SECPOLICY_H_
#define _SECURITY_SECPOLICY_H_
#include <Security/SecBase.h>
__BEGIN_DECLS
extern const CFStringRef kSecPolicyAppleSSL;
extern const CFStringRef kSecPolicyOid;
CFDictionaryRef SecPolicyCopyProperties(SecPolicyRef policy);
SecPolicyRef SecPolicyCreateSSL(Boolean server, CFStringRef hostname);
__END_DECLS
#endif
