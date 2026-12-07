#ifndef _AOS_COREGRAPHICS_CGBITMAPCONTEXT_H_
#define _AOS_COREGRAPHICS_CGBITMAPCONTEXT_H_
#include <CoreGraphics/CGContext.h>
CGContextRef CGBitmapContextCreate(void *data, size_t width, size_t height,
  size_t bitsPerComponent, size_t bytesPerRow, CGColorSpaceRef space,
  CGBitmapInfo bitmapInfo);
#endif
