#ifndef _AOS_COREGRAPHICS_CGCOLOR_H_
#define _AOS_COREGRAPHICS_CGCOLOR_H_
#include <CoreGraphics/CGColorSpace.h>
typedef struct CGColor *CGColorRef;
CGColorRef CGColorCreate(CGColorSpaceRef space, const CGFloat components[]);
void CGColorRelease(CGColorRef color);
#endif
