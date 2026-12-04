#ifndef _SECURITY_SECTASK_H_
#define _SECURITY_SECTASK_H_
#include <CoreFoundation/CoreFoundation.h>
#include <mach/message.h>
#include <sys/cdefs.h>
__BEGIN_DECLS
typedef struct __SecTask *SecTaskRef;
CFTypeID SecTaskGetTypeID(void);
SecTaskRef SecTaskCreateWithAuditToken(CFAllocatorRef allocator, audit_token_t token);
SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator);
CFTypeRef SecTaskCopyValueForEntitlement(
  SecTaskRef task,
  CFStringRef entitlement,
  CFErrorRef *error
);
CFDictionaryRef SecTaskCopyValuesForEntitlements(
  SecTaskRef task,
  CFArrayRef entitlements,
  CFErrorRef *error
);
CFStringRef SecTaskCopySigningIdentifier(SecTaskRef task, CFErrorRef *error);
__END_DECLS
#endif
