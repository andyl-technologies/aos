#ifndef _AOS_COREGRAPHICS_CGPATH_H_
#define _AOS_COREGRAPHICS_CGPATH_H_
#include <CoreGraphics/CGGeometry.h>
#include <stdint.h>
typedef const struct CGPath *CGPathRef;
typedef uint32_t CGPathElementType;
enum {
  kCGPathElementMoveToPoint = 0,
  kCGPathElementAddLineToPoint = 1,
  kCGPathElementAddQuadCurveToPoint = 2,
  kCGPathElementAddCurveToPoint = 3,
  kCGPathElementCloseSubpath = 4
};
typedef struct CGPathElement {
  CGPathElementType type;
  CGPoint *points;
} CGPathElement;
typedef void (*CGPathApplierFunction)(void *info, const CGPathElement *element);
void CGPathApply(CGPathRef path, void *info, CGPathApplierFunction function);
void CGPathRelease(CGPathRef path);
#endif
