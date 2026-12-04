#ifndef _AOS_COREGRAPHICS_CGIMAGE_H_
#define _AOS_COREGRAPHICS_CGIMAGE_H_
#include <CoreGraphics/CGColorSpace.h>
#include <CoreGraphics/CGDataProvider.h>
#include <CoreGraphics/CGGeometry.h>
#include <stddef.h>
#include <stdint.h>

typedef struct CGImage *CGImageRef;
typedef uint32_t CGBitmapInfo;
typedef enum CGImageAlphaInfo {
  kCGImageAlphaNone = 0,
  kCGImageAlphaPremultipliedFirst = 2,
  kCGImageAlphaFirst = 4,
  kCGImageAlphaNoneSkipFirst = 6
} CGImageAlphaInfo;
typedef int32_t CGColorRenderingIntent;
enum {
  kCGBitmapAlphaInfoMask = 0x1f,
  kCGBitmapByteOrder16Little = 1 << 12,
  kCGBitmapByteOrder32Little = 2 << 12,
  kCGRenderingIntentDefault = 0
};
#define kCGBitmapByteOrder16Host kCGBitmapByteOrder16Little
#define kCGBitmapByteOrder32Host kCGBitmapByteOrder32Little

CGImageRef CGImageCreate(
  size_t width,
  size_t height,
  size_t bitsPerComponent,
  size_t bitsPerPixel,
  size_t bytesPerRow,
  CGColorSpaceRef space,
  CGBitmapInfo bitmapInfo,
  CGDataProviderRef provider,
  const CGFloat *decode,
  bool shouldInterpolate,
  CGColorRenderingIntent intent
);
CGImageRef CGImageCreateWithImageInRect(CGImageRef image, CGRect rect);
void CGImageRelease(CGImageRef image);
#endif
