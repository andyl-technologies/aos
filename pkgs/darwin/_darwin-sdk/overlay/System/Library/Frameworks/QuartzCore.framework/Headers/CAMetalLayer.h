#ifndef _AOS_QUARTZCORE_CAMETALLAYER_H_
#define _AOS_QUARTZCORE_CAMETALLAYER_H_

#import <QuartzCore/CALayer.h>
#import <Metal/Metal.h>

@protocol CAMetalDrawable <MTLDrawable>
@property(readonly) id<MTLTexture> texture;
@end

@interface CAMetalLayer : CALayer
@property CGSize drawableSize;
@property BOOL framebufferOnly;
@property(retain) id<MTLDevice> device;
@property MTLPixelFormat pixelFormat;
@property BOOL displaySyncEnabled;
- (id<CAMetalDrawable>)nextDrawable;
@end

#endif
