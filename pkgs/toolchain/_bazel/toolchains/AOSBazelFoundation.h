#import <Foundation/Foundation.h>

enum { NSNumericSearch = 64 };
#define CFBridgingRelease(value) (__bridge_transfer id)(value)

@interface NSString (AOSBazelXcodeLocator)
- (NSArray<NSString *> *)componentsSeparatedByString:(NSString *)separator;
- (NSComparisonResult)compare:(NSString *)string options:(NSUInteger)options;
@end

@interface NSArray (AOSBazelXcodeLocator)
- (NSString *)componentsJoinedByString:(NSString *)separator;
@end

@interface NSFileManager (AOSBazelXcodeLocator)
- (NSArray<NSURL *> *)contentsOfDirectoryAtURL:(NSURL *)url
                    includingPropertiesForKeys:(NSArray<NSString *> *)keys
                                       options:(NSUInteger)mask
                                         error:(NSError **)error;
@end

@interface NSBundle (AOSBazelXcodeLocator)
@property(readonly, copy) NSDictionary *infoDictionary;
@end

@interface NSURL (AOSBazelXcodeLocator)
- (NSURL *)URLByAppendingPathComponent:(NSString *)pathComponent;
@property(readonly) const char *fileSystemRepresentation;
@end

@interface NSDictionary (AOSBazelXcodeLocator)
- (instancetype)initWithContentsOfURL:(NSURL *)url;
@end

@interface NSMutableDictionary (AOSBazelXcodeLocator)
- (void)enumerateKeysAndObjectsUsingBlock:(void (^)(id key, id object, BOOL *stop))block;
@end

@interface NSMutableSet<ObjectType> (AOSBazelXcodeLocator)
- (NSArray<ObjectType> *)allObjects;
@end
