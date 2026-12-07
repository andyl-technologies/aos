#ifndef _SECURITY_SECCERTIFICATE_H_
#define _SECURITY_SECCERTIFICATE_H_
#include <Security/SecBase.h>
#include <Security/cssmtype.h>
__BEGIN_DECLS
SecCertificateRef SecCertificateCreateWithData(CFAllocatorRef allocator, CFDataRef data);
CFDataRef SecCertificateCopyData(SecCertificateRef certificate);
CFStringRef SecCertificateCopySubjectSummary(SecCertificateRef certificate);
OSStatus SecCertificateCopyCommonName(SecCertificateRef certificate, CFStringRef *commonName);
CFStringRef SecCertificateCopyLongDescription(
  CFAllocatorRef allocator,
  SecCertificateRef certificate,
  CFErrorRef *error
);
OSStatus SecCertificateGetData(SecCertificateRef certificate, CSSM_DATA *data);
CFTypeID SecCertificateGetTypeID(void);
__END_DECLS
#endif
