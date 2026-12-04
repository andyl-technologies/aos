#ifndef _AOS_QUARTZCORE_CALAYER_H_
#define _AOS_QUARTZCORE_CALAYER_H_

#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>

typedef NSUInteger CAAutoresizingMask;
typedef NSString *CALayerContentsGravity;
extern CALayerContentsGravity const kCAGravityTopLeft;
enum {
  kCALayerMinXMargin = 1U << 0,
  kCALayerWidthSizable = 1U << 1,
  kCALayerMaxXMargin = 1U << 2,
  kCALayerMinYMargin = 1U << 3,
  kCALayerHeightSizable = 1U << 4,
  kCALayerMaxYMargin = 1U << 5
};

@protocol CAMediaTiming
@end

@interface CALayer : NSObject <NSCoding, CAMediaTiming>
+ (instancetype)layer;
@property(getter=isOpaque) BOOL opaque;
@property CGPoint anchorPoint;
@property CAAutoresizingMask autoresizingMask;
@property CGPoint position;
@property(getter=isHidden) BOOL hidden;
@property CGRect bounds;
@property CGRect frame;
@property(copy) NSArray *sublayers;
@property(retain) id contents;
@property CGFloat contentsScale;
@property(copy) CALayerContentsGravity contentsGravity;
@property(copy) NSDictionary *actions;
- (void)addSublayer:(CALayer *)layer;
- (void)removeFromSuperlayer;
- (void)setNeedsDisplay;
@end

@interface CATransaction : NSObject
+ (void)begin;
+ (void)commit;
+ (void)setDisableActions:(BOOL)flag;
@end

#endif
