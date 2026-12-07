#ifndef _AOS_COREGRAPHICS_CGGEOMETRY_H_
#define _AOS_COREGRAPHICS_CGGEOMETRY_H_
#include <CoreFoundation/CoreFoundation.h>

#define CG_EXTERN extern

typedef double CGFloat;
typedef struct CGPoint { CGFloat x; CGFloat y; } CGPoint;
typedef struct CGSize { CGFloat width; CGFloat height; } CGSize;
typedef struct CGRect { CGPoint origin; CGSize size; } CGRect;
typedef struct CGAffineTransform {
  CGFloat a, b, c, d;
  CGFloat tx, ty;
} CGAffineTransform;
extern const CGAffineTransform CGAffineTransformIdentity;
extern const CGRect CGRectZero;

static inline CGPoint CGPointMake(CGFloat x, CGFloat y) {
  CGPoint point = { x, y };
  return point;
}

static inline CGSize CGSizeMake(CGFloat width, CGFloat height) {
  CGSize size = { width, height };
  return size;
}

static inline CGRect CGRectMake(CGFloat x, CGFloat y, CGFloat width, CGFloat height) {
  CGRect rect = { { x, y }, { width, height } };
  return rect;
}

static inline CGAffineTransform CGAffineTransformMake(
  CGFloat a, CGFloat b, CGFloat c, CGFloat d, CGFloat tx, CGFloat ty
) {
  CGAffineTransform transform = { a, b, c, d, tx, ty };
  return transform;
}

static inline CGPoint CGPointApplyAffineTransform(
  CGPoint point, CGAffineTransform transform
) {
  return CGPointMake(
    point.x * transform.a + point.y * transform.c + transform.tx,
    point.x * transform.b + point.y * transform.d + transform.ty
  );
}

static inline CGSize CGSizeApplyAffineTransform(
  CGSize size, CGAffineTransform transform
) {
  return CGSizeMake(
    size.width * transform.a + size.height * transform.c,
    size.width * transform.b + size.height * transform.d
  );
}
CGAffineTransform CGAffineTransformInvert(CGAffineTransform transform);

#endif
