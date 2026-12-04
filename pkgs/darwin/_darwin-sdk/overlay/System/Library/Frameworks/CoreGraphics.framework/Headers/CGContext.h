#ifndef _AOS_COREGRAPHICS_CGCONTEXT_H_
#define _AOS_COREGRAPHICS_CGCONTEXT_H_
#include <CoreGraphics/CGColor.h>
#include <CoreGraphics/CGFont.h>
#include <CoreGraphics/CGPath.h>
#include <CoreGraphics/CGWindow.h>
#include <CoreGraphics/CGImage.h>
#include <stdint.h>
typedef struct CGContext *CGContextRef;
typedef enum CGInterpolationQuality {
  kCGInterpolationDefault = 0,
  kCGInterpolationNone = 1,
  kCGInterpolationLow = 2,
  kCGInterpolationHigh = 3,
  kCGInterpolationMedium = 4
} CGInterpolationQuality;
typedef enum CGBlendMode { kCGBlendModeCopy = 17 } CGBlendMode;
typedef enum CGLineCap {
  kCGLineCapButt = 0,
  kCGLineCapRound = 1,
  kCGLineCapSquare = 2
} CGLineCap;
typedef enum CGLineJoin {
  kCGLineJoinMiter = 0,
  kCGLineJoinRound = 1,
  kCGLineJoinBevel = 2
} CGLineJoin;
void CGContextAddCurveToPoint(CGContextRef context, CGFloat cp1x, CGFloat cp1y, CGFloat cp2x, CGFloat cp2y, CGFloat x, CGFloat y);
void CGContextAddLineToPoint(CGContextRef context, CGFloat x, CGFloat y);
void CGContextAddRect(CGContextRef context, CGRect rect);
void CGContextDrawImage(CGContextRef context, CGRect rect, CGImageRef image);
void CGContextFillRect(CGContextRef context, CGRect rect);
CGAffineTransform CGContextGetTextMatrix(CGContextRef context);
void CGContextMoveToPoint(CGContextRef context, CGFloat x, CGFloat y);
void CGContextRelease(CGContextRef context);
void CGContextRestoreGState(CGContextRef context);
void CGContextSaveGState(CGContextRef context);
void CGContextScaleCTM(CGContextRef context, CGFloat sx, CGFloat sy);
void CGContextSetFillColorWithColor(CGContextRef context, CGColorRef color);
void CGContextSetFont(CGContextRef context, CGFontRef font);
void CGContextSetInterpolationQuality(CGContextRef context, CGInterpolationQuality quality);
void CGContextSetRGBFillColor(CGContextRef context, CGFloat red, CGFloat green, CGFloat blue, CGFloat alpha);
void CGContextSetShouldAntialias(CGContextRef context, bool shouldAntialias);
void CGContextSetStrokeColorWithColor(CGContextRef context, CGColorRef color);
void CGContextSetTextMatrix(CGContextRef context, CGAffineTransform transform);
void CGContextShowGlyphsAtPoint(CGContextRef context, CGFloat x, CGFloat y, const CGGlyph glyphs[], size_t count);
void CGContextStrokeLineSegments(CGContextRef context, const CGPoint points[], size_t count);
void CGContextStrokeRect(CGContextRef context, CGRect rect);
#endif
