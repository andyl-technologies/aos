#ifndef _METAL_AOS_ADDITIONAL_TYPES_H_
#define _METAL_AOS_ADDITIONAL_TYPES_H_

#import <Metal/MTLCommandEncoder.h>
#import <Metal/MTLDevice.h>
#import <Metal/MTLPixelFormat.h>
#import <Metal/MTLTexture.h>

typedef NS_OPTIONS(NSUInteger, MTLBlitOption) {
  MTLBlitOptionNone = 0,
  MTLBlitOptionDepthFromDepthStencil = 1 << 0,
  MTLBlitOptionStencilFromDepthStencil = 1 << 1,
};

typedef NS_ENUM(NSUInteger, MTLCompareFunction) {
  MTLCompareFunctionNever = 0,
  MTLCompareFunctionLess = 1,
  MTLCompareFunctionEqual = 2,
  MTLCompareFunctionLessEqual = 3,
  MTLCompareFunctionGreater = 4,
  MTLCompareFunctionNotEqual = 5,
  MTLCompareFunctionGreaterEqual = 6,
  MTLCompareFunctionAlways = 7,
};

typedef NS_ENUM(NSUInteger, MTLStencilOperation) {
  MTLStencilOperationKeep = 0,
  MTLStencilOperationZero = 1,
  MTLStencilOperationReplace = 2,
  MTLStencilOperationIncrementClamp = 3,
  MTLStencilOperationDecrementClamp = 4,
  MTLStencilOperationInvert = 5,
  MTLStencilOperationIncrementWrap = 6,
  MTLStencilOperationDecrementWrap = 7,
};

typedef NS_ENUM(NSUInteger, MTLSamplerMinMagFilter) {
  MTLSamplerMinMagFilterNearest = 0,
  MTLSamplerMinMagFilterLinear = 1,
};

typedef NS_ENUM(NSUInteger, MTLSamplerMipFilter) {
  MTLSamplerMipFilterNotMipmapped = 0,
  MTLSamplerMipFilterNearest = 1,
  MTLSamplerMipFilterLinear = 2,
};

typedef NS_ENUM(NSUInteger, MTLSamplerAddressMode) {
  MTLSamplerAddressModeClampToEdge = 0,
  MTLSamplerAddressModeMirrorClampToEdge = 1,
  MTLSamplerAddressModeRepeat = 2,
  MTLSamplerAddressModeMirrorRepeat = 3,
  MTLSamplerAddressModeClampToZero = 4,
  MTLSamplerAddressModeClampToBorderColor = 5,
};

typedef NS_ENUM(NSUInteger, MTLVertexFormat) {
  MTLVertexFormatInvalid = 0,
  MTLVertexFormatUChar2 = 1,
  MTLVertexFormatUChar3 = 2,
  MTLVertexFormatUChar4 = 3,
  MTLVertexFormatChar2 = 4,
  MTLVertexFormatChar3 = 5,
  MTLVertexFormatChar4 = 6,
  MTLVertexFormatUChar2Normalized = 7,
  MTLVertexFormatUChar3Normalized = 8,
  MTLVertexFormatUChar4Normalized = 9,
  MTLVertexFormatChar2Normalized = 10,
  MTLVertexFormatChar3Normalized = 11,
  MTLVertexFormatChar4Normalized = 12,
  MTLVertexFormatUShort2 = 13,
  MTLVertexFormatUShort3 = 14,
  MTLVertexFormatUShort4 = 15,
  MTLVertexFormatShort2 = 16,
  MTLVertexFormatShort3 = 17,
  MTLVertexFormatShort4 = 18,
  MTLVertexFormatUShort2Normalized = 19,
  MTLVertexFormatUShort3Normalized = 20,
  MTLVertexFormatUShort4Normalized = 21,
  MTLVertexFormatShort2Normalized = 22,
  MTLVertexFormatShort3Normalized = 23,
  MTLVertexFormatShort4Normalized = 24,
  MTLVertexFormatHalf2 = 25,
  MTLVertexFormatHalf3 = 26,
  MTLVertexFormatHalf4 = 27,
  MTLVertexFormatFloat = 28,
  MTLVertexFormatFloat2 = 29,
  MTLVertexFormatFloat3 = 30,
  MTLVertexFormatFloat4 = 31,
  MTLVertexFormatInt = 32,
  MTLVertexFormatInt2 = 33,
  MTLVertexFormatInt3 = 34,
  MTLVertexFormatInt4 = 35,
  MTLVertexFormatUInt = 36,
  MTLVertexFormatUInt2 = 37,
  MTLVertexFormatUInt3 = 38,
  MTLVertexFormatUInt4 = 39,
  MTLVertexFormatInt1010102Normalized = 40,
  MTLVertexFormatUInt1010102Normalized = 41,
};

typedef NS_ENUM(NSUInteger, MTLVertexStepFunction) {
  MTLVertexStepFunctionConstant = 0,
  MTLVertexStepFunctionPerVertex = 1,
  MTLVertexStepFunctionPerInstance = 2,
  MTLVertexStepFunctionPerPatch = 3,
  MTLVertexStepFunctionPerPatchControlPoint = 4,
};

typedef NS_ENUM(NSUInteger, MTLDepthClipMode) {
  MTLDepthClipModeClip = 0,
  MTLDepthClipModeClamp = 1,
};

typedef NS_ENUM(NSUInteger, MTLVisibilityResultMode) {
  MTLVisibilityResultModeDisabled = 0,
  MTLVisibilityResultModeBoolean = 1,
  MTLVisibilityResultModeCounting = 2,
};

typedef NS_ENUM(NSUInteger, MTLLibraryError) {
  MTLLibraryErrorUnsupported = 1,
  MTLLibraryErrorInternal = 2,
  MTLLibraryErrorCompileFailure = 3,
  MTLLibraryErrorCompileWarning = 4,
  MTLLibraryErrorFunctionNotFound = 5,
  MTLLibraryErrorFileNotFound = 6,
};

@protocol MTLBlitCommandEncoder <MTLCommandEncoder>
@end

@protocol MTLDepthStencilState <NSObject>
@end

@protocol MTLSamplerState <NSObject>
@end

@protocol MTLSharedEvent <NSObject>
@end

@interface MTLTextureDescriptor (AOSDawn)
+ (MTLTextureDescriptor *)texture2DDescriptorWithPixelFormat:(MTLPixelFormat)pixelFormat
                                                       width:(NSUInteger)width
                                                      height:(NSUInteger)height
                                                   mipmapped:(BOOL)mipmapped;
@property MTLTextureType textureType;
@property MTLPixelFormat pixelFormat;
@property NSUInteger width;
@property NSUInteger height;
@property NSUInteger depth;
@property NSUInteger mipmapLevelCount;
@property NSUInteger sampleCount;
@property NSUInteger arrayLength;
@property MTLResourceOptions resourceOptions;
@property MTLCPUCacheMode cpuCacheMode;
@property MTLStorageMode storageMode;
@property MTLHazardTrackingMode hazardTrackingMode;
@property MTLTextureUsage usage;
@end

@interface MTLSamplerDescriptor (AOSDawn)
@property MTLSamplerMinMagFilter minFilter;
@property MTLSamplerMinMagFilter magFilter;
@property MTLSamplerMipFilter mipFilter;
@property NSUInteger maxAnisotropy;
@property MTLSamplerAddressMode sAddressMode;
@property MTLSamplerAddressMode tAddressMode;
@property MTLSamplerAddressMode rAddressMode;
@property BOOL normalizedCoordinates;
@property float lodMinClamp;
@property float lodMaxClamp;
@property MTLCompareFunction compareFunction;
@property(copy) NSString *label;
@end

@interface MTLStencilDescriptor (AOSDawn)
@property MTLCompareFunction stencilCompareFunction;
@property MTLStencilOperation stencilFailureOperation;
@property MTLStencilOperation depthFailureOperation;
@property MTLStencilOperation depthStencilPassOperation;
@property uint32_t readMask;
@property uint32_t writeMask;
@end

@interface MTLDepthStencilDescriptor (AOSDawn)
@property MTLCompareFunction depthCompareFunction;
@property(getter=isDepthWriteEnabled) BOOL depthWriteEnabled;
@property(copy) MTLStencilDescriptor *frontFaceStencil;
@property(copy) MTLStencilDescriptor *backFaceStencil;
@property(copy) NSString *label;
@end

@interface MTLCompileOptions (AOSDawn)
@property BOOL fastMathEnabled;
@property BOOL preserveInvariance;
@end

@interface MTLVertexBufferLayoutDescriptor : NSObject <NSCopying>
@property NSUInteger stride;
@property MTLVertexStepFunction stepFunction;
@property NSUInteger stepRate;
@end

@interface MTLVertexBufferLayoutDescriptorArray : NSObject
- (MTLVertexBufferLayoutDescriptor *)objectAtIndexedSubscript:(NSUInteger)index;
- (void)setObject:(MTLVertexBufferLayoutDescriptor *)descriptor
      atIndexedSubscript:(NSUInteger)index;
@end

@interface MTLVertexAttributeDescriptor : NSObject <NSCopying>
@property MTLVertexFormat format;
@property NSUInteger offset;
@property NSUInteger bufferIndex;
@end

@interface MTLVertexAttributeDescriptorArray : NSObject
- (MTLVertexAttributeDescriptor *)objectAtIndexedSubscript:(NSUInteger)index;
- (void)setObject:(MTLVertexAttributeDescriptor *)descriptor
      atIndexedSubscript:(NSUInteger)index;
@end

@interface MTLVertexDescriptor (AOSDawn)
+ (MTLVertexDescriptor *)vertexDescriptor;
@property(readonly) MTLVertexBufferLayoutDescriptorArray *layouts;
@property(readonly) MTLVertexAttributeDescriptorArray *attributes;
- (void)reset;
@end

@interface MTLRenderPassSampleBufferAttachmentDescriptor : NSObject <NSCopying>
@property(retain) id<MTLCounterSampleBuffer> sampleBuffer;
@property NSUInteger startOfVertexSampleIndex;
@property NSUInteger endOfVertexSampleIndex;
@property NSUInteger startOfFragmentSampleIndex;
@property NSUInteger endOfFragmentSampleIndex;
@end

@interface MTLRenderPassSampleBufferAttachmentDescriptorArray : NSObject
- (MTLRenderPassSampleBufferAttachmentDescriptor *)objectAtIndexedSubscript:(NSUInteger)index;
- (void)setObject:(MTLRenderPassSampleBufferAttachmentDescriptor *)descriptor
      atIndexedSubscript:(NSUInteger)index;
@end

@interface MTLBlitPassSampleBufferAttachmentDescriptor : NSObject <NSCopying>
@property(retain) id<MTLCounterSampleBuffer> sampleBuffer;
@property NSUInteger startOfEncoderSampleIndex;
@property NSUInteger endOfEncoderSampleIndex;
@end

@interface MTLBlitPassSampleBufferAttachmentDescriptorArray : NSObject
- (MTLBlitPassSampleBufferAttachmentDescriptor *)objectAtIndexedSubscript:(NSUInteger)index;
- (void)setObject:(MTLBlitPassSampleBufferAttachmentDescriptor *)descriptor
      atIndexedSubscript:(NSUInteger)index;
@end

@interface MTLBlitPassDescriptor : NSObject <NSCopying>
+ (MTLBlitPassDescriptor *)blitPassDescriptor;
@property(readonly) MTLBlitPassSampleBufferAttachmentDescriptorArray *sampleBufferAttachments;
@end

#endif
