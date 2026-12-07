#ifndef _AOS_COREGRAPHICS_CGCOLORSPACE_H_
#define _AOS_COREGRAPHICS_CGCOLORSPACE_H_
#include <CoreFoundation/CoreFoundation.h>
typedef struct CGColorSpace *CGColorSpaceRef;
extern const CFStringRef kCGColorSpaceGenericGray;
extern const CFStringRef kCGColorSpaceGenericRGB;
extern const CFStringRef kCGColorSpaceSRGB;
CGColorSpaceRef CGColorSpaceCreateDeviceRGB(void);
CGColorSpaceRef CGColorSpaceCreateWithName(CFStringRef name);
void CGColorSpaceRelease(CGColorSpaceRef space);
#endif
