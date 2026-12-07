#ifndef _SECURITY_SECTRUST_H_
#define _SECURITY_SECTRUST_H_
#include <Security/SecBase.h>
#include <Security/cssmapple.h>
__BEGIN_DECLS
typedef enum {
  kSecTrustResultInvalid = 0,
  kSecTrustResultProceed = 1,
  kSecTrustResultConfirm = 2,
  kSecTrustResultDeny = 3,
  kSecTrustResultUnspecified = 4,
  kSecTrustResultRecoverableTrustFailure = 5,
  kSecTrustResultFatalTrustFailure = 6,
  kSecTrustResultOtherError = 7
} SecTrustResultType;
OSStatus SecTrustCreateWithCertificates(
  CFTypeRef certificates,
  CFTypeRef policies,
  SecTrustRef *trust
);
OSStatus SecTrustEvaluate(SecTrustRef trust, SecTrustResultType *result);
OSStatus SecTrustCopyAnchorCertificates(CFArrayRef *anchors);
OSStatus SecTrustSetAnchorCertificates(SecTrustRef trust, CFArrayRef anchors);
OSStatus SecTrustSetAnchorCertificatesOnly(SecTrustRef trust, Boolean anchorCertificatesOnly);
SecKeyRef SecTrustCopyPublicKey(SecTrustRef trust);
CFIndex SecTrustGetCertificateCount(SecTrustRef trust);
OSStatus SecTrustGetResult(
  SecTrustRef trust,
  SecTrustResultType *result,
  CFArrayRef *certChain,
  CSSM_TP_APPLE_EVIDENCE_INFO **evidenceInfo
);
bool SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error);
SecCertificateRef SecTrustGetCertificateAtIndex(SecTrustRef trust, CFIndex index);
OSStatus SecTrustSetOCSPResponse(SecTrustRef trust, CFTypeRef responseData);
OSStatus SecTrustSetVerifyDate(SecTrustRef trust, CFDateRef verifyDate);
__END_DECLS
#endif
