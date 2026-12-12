# shellcheck shell=bash
# Cocoa, Carbon, AppKit, and Metal Objective-C framework smoke checks.

printf '%s\n' \
  '#import <Cocoa/Cocoa.h>' \
  '@interface AosNotificationDelegate : NSObject<NSUserNotificationCenterDelegate> @end' \
  '@implementation AosNotificationDelegate @end' \
  'int main(void) {' \
  '  NSString *text = [[NSString alloc] initWithUTF8String:"aos"];' \
  '  NSMutableDictionary *info = [NSMutableDictionary new];' \
  '  info[@"aos"] = text;' \
  '  NSImage *image = [[NSImage alloc] initByReferencingFile:text];' \
  '  NSUserNotification *notification = [NSUserNotification new];' \
  '  notification.title = text;' \
  '  notification.informativeText = text;' \
  '  notification.identifier = text;' \
  '  notification.contentImage = image;' \
  '  notification.userInfo = info;' \
  '  AosNotificationDelegate *delegate = [AosNotificationDelegate new];' \
  '  NSUserNotificationCenter *center = [NSUserNotificationCenter defaultUserNotificationCenter];' \
  '  center.delegate = delegate;' \
  '  [center deliverNotification:notification];' \
  '  NSBundle *bundle = [NSBundle mainBundle];' \
  '  return bundle.bundleIdentifier == nil || notification.activationType < NSUserNotificationActivationTypeNone;' \
  '}' \
  > cocoa-smoke.m
"$CC" cocoa-smoke.m \
  -framework Cocoa \
  -framework CoreFoundation \
  -lobjc \
  -o "$c/bin/aos-darwin-cocoa-smoke"

# QEMU's Cocoa frontend includes Carbon only for HIToolbox's
# stable virtual-key constants. Compile representatives from each
# key family it consumes so a missing umbrella cannot pass SDK
# validation; QEMU itself compiles the complete table.
printf '%s\n' \
  '#include <Carbon/Carbon.h>' \
  '_Static_assert(kVK_ANSI_A == 0x00, "ANSI key ABI");' \
  '_Static_assert(kVK_ANSI_Keypad9 == 0x5c, "keypad ABI");' \
  '_Static_assert(kVK_RightCommand == 0x36, "modifier ABI");' \
  '_Static_assert(kVK_UpArrow == 0x7e, "navigation ABI");' \
  '_Static_assert(kVK_JIS_Kana == 0x68, "JIS key ABI");' \
  'int main(void) {' \
  '  int ansi = kVK_ANSI_A + kVK_ANSI_0 + kVK_ANSI_Grave + kVK_ANSI_Keypad9;' \
  '  int controls = kVK_Return + kVK_RightCommand + kVK_F1 + kVK_F15 + kVK_UpArrow;' \
  '  int jis = kVK_JIS_Yen + kVK_JIS_Underscore + kVK_JIS_KeypadComma + kVK_JIS_Eisu + kVK_JIS_Kana;' \
  '  AEDesc desc = { typeNull, NULL };' \
  '  char bytes[8] = { 0 };' \
  '  Size descSize = AEGetDescDataSize(&desc);' \
  '  OSErr descStatus = AEGetDescData(&desc, bytes, sizeof(bytes));' \
  '  FSRef ref = { { 0 } };' \
  '  LongDateTime longTime = 0;' \
  '  CFAbsoluteTime absoluteTime = 0;' \
  '  OSStatus folderStatus = FSFindFolder(0, kTemporaryFolderType, false, &ref);' \
  '  OSStatus pathStatus = FSRefMakePath(&ref, (UInt8 *)bytes, sizeof(bytes));' \
  '  OSStatus toLong = UCConvertCFAbsoluteTimeToLongDateTime(absoluteTime, &longTime);' \
  '  OSStatus toAbsolute = UCConvertLongDateTimeToCFAbsoluteTime(longTime, &absoluteTime);' \
  '  OSType constants = typeAEList + typeAERecord + typeBoolean + typeSInt64 + typeUnicodeText + typeUTF8Text + typeTIFF + typeJPEG + typeGIF + typePict + typeIconFamily + typeLongDateTime + typeKernelProcessID + keyASUserRecordFields + keyASSubroutineName + keyDirectObject + kASAppleScriptSuite + kASSubroutineEvent + kChewableItemsFolderType;' \
  '  return ansi + controls + jis == 0 || descSize < 0 || descStatus == -1 || folderStatus == pathStatus || toLong == toAbsolute || constants == 0 || kAutoGenerateReturnID != -1 || kAnyTransactionID != 0;' \
  '}' \
  > carbon-smoke.c
"$CC" carbon-smoke.c -framework Carbon -o "$c/bin/aos-darwin-carbon-smoke"

# QEMU's Cocoa UI combines AppKit objects with CoreGraphics
# scanout/event APIs, CoreVideo display timing, QuartzCore layers,
# and the surviving Carbon process transform. Compile and link
# those framework boundaries directly so an umbrella-only header
# stub or an incomplete TAPI export cannot pass this smoke.
printf '%s\n' \
  '#import <Cocoa/Cocoa.h>' \
  '#import <Carbon/Carbon.h>' \
  '#import <CoreVideo/CoreVideo.h>' \
  '#import <QuartzCore/QuartzCore.h>' \
  'static CGEventRef aos_event_tap(CGEventTapProxy proxy, CGEventType type, CGEventRef event, void *info) {' \
  '  return proxy == NULL || info == NULL || type == kCGEventKeyDown ? event : event;' \
  '}' \
  '@interface AosCocoaView : NSView @end' \
  '@implementation AosCocoaView @end' \
  '@interface AosCocoaApplication : NSApplication<NSApplicationDelegate, NSWindowDelegate, NSPasteboardTypeOwner> @end' \
  '@implementation AosCocoaApplication @end' \
  'int main(void) {' \
  '  NSRect frame = NSMakeRect(0, 0, 64, 64);' \
  '  CGRect scanout = NSRectToCGRect(frame);' \
  '  AosCocoaView *view = [[AosCocoaView alloc] initWithFrame:frame];' \
  '  [view setWantsLayer:YES];' \
  '  [view addTrackingArea:[[NSTrackingArea alloc] initWithRect:frame options:NSTrackingMouseEnteredAndExited | NSTrackingMouseMoved | NSTrackingActiveInKeyWindow | NSTrackingInVisibleRect owner:view userInfo:nil]];' \
  '  CALayer *layer = [CALayer layer];' \
  '  layer.anchorPoint = CGPointMake(0, 0);' \
  '  layer.autoresizingMask = kCALayerMaxXMargin | kCALayerMinYMargin;' \
  '  layer.bounds = scanout;' \
  '  [CATransaction begin];' \
  '  [CATransaction setDisableActions:YES];' \
  '  [CATransaction commit];' \
  '  NSWindow *window = [[NSWindow alloc] initWithContentRect:frame styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable backing:NSBackingStoreBuffered defer:NO];' \
  '  window.collectionBehavior = NSWindowCollectionBehaviorFullScreenPrimary;' \
  '  window.contentView = view;' \
  '  [window makeKeyAndOrderFront:nil];' \
  '  NSTextField *field = [[NSTextField alloc] initWithFrame:frame];' \
  '  field.stringValue = [NSString stringWithCString:"aos" encoding:NSASCIIStringEncoding];' \
  '  [field sizeToFit];' \
  '  NSMutableAttributedString *title = [[NSMutableAttributedString alloc] initWithString:field.stringValue];' \
  '  [title addAttribute:NSFontAttributeName value:[NSFont fontWithName:@"Menlo" size:12] range:NSMakeRange(0, title.description.length)];' \
  '  [title addAttribute:NSForegroundColorAttributeName value:[NSColor whiteColor] range:NSMakeRange(0, 0)];' \
  '  [title addAttribute:NSUnderlineStyleAttributeName value:[NSNumber numberWithInt:1] range:NSMakeRange(0, 0)];' \
  '  NSMenu *menu = [[NSMenu alloc] initWithTitle:@"AOS"];' \
  '  NSMenuItem *item = [menu addItemWithTitle:@"Open" action:NULL keyEquivalent:@"o"];' \
  '  item.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;' \
  '  item.attributedTitle = title;' \
  '  NSFont *panelFont = [[NSFontManager sharedFontManager] fontWithFamily:@"Helvetica" traits:NSBoldFontMask | NSItalicFontMask weight:0 size:14];' \
  '  NSAlert *alert = [NSAlert new];' \
  '  alert.messageText = @"AOS";' \
  '  [alert addButtonWithTitle:@"OK"];' \
  '  NSOpenPanel *panel = [NSOpenPanel openPanel];' \
  '  panel.canChooseFiles = YES;' \
  '  NSPasteboard *pasteboard = [NSPasteboard generalPasteboard];' \
  '  [pasteboard declareTypes:@[ NSPasteboardTypeString ] owner:nil];' \
  '  [pasteboard setData:[[NSData alloc] initWithBytes:"aos" length:3] forType:NSPasteboardTypeString];' \
  '  [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:@"/" isDirectory:YES]];' \
  '  NSEvent *event = [NSEvent eventWithCGEvent:NULL];' \
  '  NSEventModifierFlags modifiers = event.modifierFlags | NSEventModifierFlagCapsLock | NSEventModifierFlagControl | NSEventModifierFlagOption;' \
  '  CGColorSpaceRef colorSpace = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);' \
  '  CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, "aos", 3, NULL);' \
  '  CGImageRef image = CGImageCreate(1, 1, 8, 32, 4, colorSpace, kCGImageAlphaFirst | kCGBitmapByteOrder32Little, provider, NULL, false, kCGRenderingIntentDefault);' \
  '  CGImageRef cropped = CGImageCreateWithImageInRect(image, scanout);' \
  '  CGContextRef context = [NSGraphicsContext currentContext].CGContext;' \
  '  CGContextSetInterpolationQuality(context, kCGInterpolationNone);' \
  '  CGContextSetShouldAntialias(context, false);' \
  '  CGContextSetRGBFillColor(context, 0, 0, 0, 1);' \
  '  CGContextFillRect(context, scanout);' \
  '  CGContextDrawImage(context, scanout, image);' \
  '  CFMachPortRef tap = CGEventTapCreate(kCGHIDEventTap, kCGHeadInsertEventTap, kCGEventTapOptionDefault, CGEventMaskBit(kCGEventKeyDown) | CGEventMaskBit(kCGEventKeyUp) | CGEventMaskBit(kCGEventFlagsChanged), aos_event_tap, view);' \
  '  CFRunLoopSourceRef tapSource = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0);' \
  '  CGAssociateMouseAndMouseCursorPosition(true);' \
  '  CGSize screenSize = CGDisplayScreenSize(0);' \
  '  CVDisplayLinkRef displayLink = NULL;' \
  '  CVDisplayLinkCreateWithCGDisplay(0, &displayLink);' \
  '  CVTime refresh = CVDisplayLinkGetNominalOutputVideoRefreshPeriod(displayLink);' \
  '  if (displayLink != NULL) CVDisplayLinkRelease(displayLink);' \
  '  if (cropped != NULL) CGImageRelease(cropped);' \
  '  if (image != NULL) CGImageRelease(image);' \
  '  if (provider != NULL) CGDataProviderRelease(provider);' \
  '  if (colorSpace != NULL) CGColorSpaceRelease(colorSpace);' \
  '  ProcessSerialNumber process = { 0, kCurrentProcess };' \
  '  OSStatus transform = TransformProcessType(&process, kProcessTransformToForegroundApplication);' \
  '  NSDictionary *about = @{ NSAboutPanelOptionApplicationIcon: [NSImage new], NSAboutPanelOptionApplicationVersion: @"1" };' \
  '  [[NSApplication sharedApplication] orderFrontStandardAboutPanelWithOptions:about];' \
  '  [[NSApplication sharedApplication] sendEvent:event];' \
  '  NSBeep();' \
  '  return tap == NULL || tapSource == NULL || refresh.flags == kCVTimeIsIndefinite || screenSize.width < 0 || modifiers == 0 || panelFont == nil || [alert runModal] == NSAlertSecondButtonReturn || [panel runModal] != NSModalResponseOK || transform == -1;' \
  '}' \
  > qemu-cocoa-sdk-smoke.m
"$CC" qemu-cocoa-sdk-smoke.m \
  -framework Cocoa \
  -framework CoreVideo \
  -framework QuartzCore \
  -o "$c/bin/aos-darwin-qemu-cocoa-sdk-smoke"

printf '%s\n' \
  '#import <ApplicationServices/ApplicationServices.h>' \
  '#import <CoreServices/CoreServices.h>' \
  '#import <Foundation/Foundation.h>' \
  '#import <AppKit/AppKit.h>' \
  '@interface AOSFoundationSmokeException : NSException' \
  '@end' \
  '@implementation AOSFoundationSmokeException' \
  '@end' \
  '@interface AOSFoundationSmokeBlockOperation : NSBlockOperation' \
  '@end' \
  '@implementation AOSFoundationSmokeBlockOperation' \
  '@end' \
  'int main(void) {' \
  '  const unichar characters[] = { 0x41, 0x4f, 0x53 };' \
  '  NSString *characterString = [NSString stringWithCharacters:characters length:3];' \
  '  @try {' \
  '    NSLog(@"%@", characterString);' \
  '  } @catch (NSException *exception) {' \
  '    NSLog(@"%@", exception.callStackSymbols);' \
  '  } @finally {' \
  '    NSLog(@"Objective-C exception cleanup complete");' \
  '  }' \
  '  NSSearchPathDirectory mediaDirectories[] = { NSMoviesDirectory, NSMusicDirectory, NSPicturesDirectory, NSSharedPublicDirectory };' \
  '  NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, true);' \
  '  NSString *path = paths.firstObject;' \
  '  NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];' \
  '  NSBlockOperation *operation = [NSBlockOperation blockOperationWithBlock:(void (^)(void))nil];' \
  '  [operation start];' \
  '  NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];' \
  '  [defaults setObject:path forKey:@"aos"];' \
  '  id defaultValue = [defaults objectForKey:@"aos"];' \
  '  [defaults removeObjectForKey:@"aos"];' \
  '  BOOL synchronized = [defaults synchronize];' \
  '  NSData *pathData = [path dataUsingEncoding:NSUTF8StringEncoding];' \
  '  NSString *decodedPath = [[NSString alloc] initWithData:pathData encoding:NSUTF8StringEncoding];' \
  '  NSNumber *number = [NSNumber numberWithUnsignedLongLong:42];' \
  '  NSMutableArray *values = [NSMutableArray arrayWithCapacity:2];' \
  '  [values addObject:number];' \
  '  NSMutableDictionary *dictionary = [NSMutableDictionary dictionaryWithCapacity:1];' \
  '  [dictionary setObject:number forKey:@"aos"];' \
  '  NSEnumerator *enumerator = [dictionary objectEnumerator];' \
  '  id enumeratedValue = [enumerator nextObject];' \
  '  NSImage *image = [[NSImage alloc] initByReferencingFile:path];' \
  '  NSURL *url = [NSURL fileURLWithPath:path];' \
  '  NSBundle *bundle = [NSBundle bundleWithURL:url];' \
  '  const char *bundlePath = [bundle.bundlePath cStringUsingEncoding:NSUTF8StringEncoding];' \
  '  CFArrayRef handlers = LSCopyAllHandlersForURLScheme(CFSTR("aos"));' \
  '  CFArrayRef roleHandlers = LSCopyAllRoleHandlersForContentType(CFSTR("public.data"), kLSRolesAll);' \
  '  CFURLRef application = LSCopyDefaultApplicationURLForContentType(CFSTR("public.data"), kLSRolesAll, NULL);' \
  '  CFStringRef roleHandler = LSCopyDefaultRoleHandlerForContentType(CFSTR("public.data"), kLSRolesAll);' \
  '  CFStringRef schemeHandler = LSCopyDefaultHandlerForURLScheme(CFSTR("aos"));' \
  '  CFStringRef uti = UTTypeCreatePreferredIdentifierForTag(kUTTagClassMIMEType, CFSTR("application/xml"), kUTTypeXML);' \
  '  CFStringRef tag = UTTypeCopyPreferredTagWithClass(uti, kUTTagClassFilenameExtension);' \
  '  CFStringRef utiDescription = UTTypeCopyDescription(kUTTypeApplication);' \
  '  Boolean utiMatches = UTTypeEqual(kUTTypeFolder, kUTTypeVolume);' \
  '  Boolean utiConforms = UTTypeConformsTo(uti, kUTTypeXML);' \
  '  CFArrayRef applications = LSCopyApplicationURLsForBundleIdentifier(CFSTR("com.andyl.aos"), NULL);' \
  '  LSLaunchURLSpec spec = { application, applications, NULL, kLSLaunchDefaults, NULL };' \
  '  OSStatus launchStatus = LSOpenFromURLSpec(&spec, NULL);' \
  '  FSRef legacyApplication;' \
  '  OSStatus findStatus = LSFindApplicationForInfo(kLSUnknownCreator, CFSTR("com.andyl.aos"), NULL, &legacyApplication, NULL);' \
  '  [pool drain];' \
  '  return characterString == nil || operation == nil || image == nil || defaultValue == nil || !synchronized || decodedPath == nil || number.unsignedLongLongValue != 42 || enumeratedValue == nil || path.UTF8String == NULL || bundlePath == NULL || mediaDirectories[0] == 0 || handlers == NULL || roleHandlers == NULL || roleHandler == NULL || schemeHandler == NULL || uti == NULL || tag == NULL || utiDescription == NULL || utiMatches || !utiConforms || launchStatus == -1 || findStatus < kLSApplicationNotFoundErr;' \
  '}' \
  > foundation-appkit-smoke.m
"$CC" -fblocks foundation-appkit-smoke.m \
  -framework Foundation \
  -framework AppKit \
  -lobjc \
  -o "$c/bin/aos-darwin-foundation-appkit-smoke"

cat > appkit-NSRunningApplication-smoke.m <<'EOF'
#import <AppKit/NSRunningApplication.h>
#import <AppKit/AppKit.h>
int main(void) {
  NSStringEncoding encoding = [NSString defaultCStringEncoding];
  NSProcessInfo *processInfo = [NSProcessInfo processInfo];
  NSString *processName = [processInfo processName];
  unsigned long long physicalMemory = [processInfo physicalMemory];
  NSDictionary *infoDictionary = [[NSBundle mainBundle] infoDictionary];
  for (id key in infoDictionary) { (void)key; }
  return [NSRunningApplication currentApplication] == nil &&
    encoding == 0 && processName == nil && physicalMemory == 0;
}
EOF
"$CC" appkit-NSRunningApplication-smoke.m \
  -framework AppKit \
  -lobjc \
  -o "$c/bin/aos-darwin-appkit-NSRunningApplication-smoke"

printf '%s\n' \
  '#import <Foundation/NSObject.h>' \
  '#import <Foundation/NSProcessInfo.h>' \
  '#import <CoreVideo/CVPixelBuffer.h>' \
  '#import <IOSurface/IOSurfaceRef.h>' \
  '#import <Metal/Metal.h>' \
  '#import <QuartzCore/CAMetalLayer.h>' \
  'int main(void) {' \
  '  id<MTLDevice> device = MTLCreateSystemDefaultDevice();' \
  '  NSArray<id<MTLDevice>> *devices = MTLCopyAllDevices();' \
  '  MTLTextureDescriptor *descriptor = [MTLTextureDescriptor new];' \
  '  descriptor.textureType = MTLTextureType2D;' \
  '  descriptor.width = 1;' \
  '  descriptor.height = 1;' \
  '  descriptor.usage = MTLTextureUsageShaderRead;' \
  '  MTLSamplerDescriptor *sampler = [MTLSamplerDescriptor new];' \
  '  sampler.minFilter = MTLSamplerMinMagFilterLinear;' \
  '  sampler.compareFunction = MTLCompareFunctionAlways;' \
  '  MTLVertexDescriptor *vertex = [MTLVertexDescriptor vertexDescriptor];' \
  '  MTLVertexBufferLayoutDescriptor *vertexLayout = [MTLVertexBufferLayoutDescriptor new];' \
  '  MTLVertexAttributeDescriptor *vertexAttribute = [MTLVertexAttributeDescriptor new];' \
  '  vertex.attributes[0].format = MTLVertexFormatFloat4;' \
  '  vertex.layouts[0].stepFunction = MTLVertexStepFunctionPerVertex;' \
  '  MTLCounterSampleBufferDescriptor *counter = [MTLCounterSampleBufferDescriptor new];' \
  '  counter.storageMode = MTLStorageModeShared;' \
  '  MTLBlitPassDescriptor *blitDescriptor = [MTLBlitPassDescriptor new];' \
  '  id<MTLBlitCommandEncoder> blitEncoder = nil;' \
  '  id<MTLSharedEvent> sharedEvent = nil;' \
  '  NSProcessInfo *processInfo = [NSProcessInfo processInfo];' \
  '  NSOperatingSystemVersion version = processInfo.operatingSystemVersion;' \
  '  OSType pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;' \
  '  IOSurfaceRef surface = IOSurfaceCreate(NULL);' \
  '  size_t rowBytes = IOSurfaceAlignProperty(kIOSurfacePlaneBytesPerRow, 64);' \
  '  CAMetalLayer *layer = [CAMetalLayer layer];' \
  '  CGSize drawableSize = { 1.0, 1.0 };' \
  '  NSRange range = NSMakeRange(0, 1);' \
  '  layer.drawableSize = drawableSize;' \
  '  layer.device = device;' \
  '  MTLTimestamp timestamp = 0;' \
  '  MTLCommonCounterSet counterSet = MTLCommonCounterSetTimestamp;' \
  '  MTLCommonCounter counterName = MTLCommonCounterTimestamp;' \
  '  MTLColorWriteMask writeMask = MTLColorWriteMaskRed | MTLColorWriteMaskGreen;' \
  '  BOOL unified = device.hasUnifiedMemory;' \
  '  uint64_t workingSet = device.recommendedMaxWorkingSetSize;' \
  '  NSComparisonResult comparison = [counterName caseInsensitiveCompare:counterSet];' \
  '  return device == nil || devices == nil || descriptor == nil || sampler == nil || vertex == nil || vertexLayout == nil || vertexAttribute == nil || counter == nil || blitDescriptor == nil || blitEncoder != nil || sharedEvent != nil || processInfo == nil || version.majorVersion < 0 || pixelFormat == 0 || surface == NULL || rowBytes == 0 || layer == nil || range.length != 1 || timestamp != 0 || counterSet == nil || counterName == nil || writeMask == MTLColorWriteMaskNone || unified > 1 || workingSet == UINT64_MAX || comparison < NSOrderedAscending;' \
  '}' \
  > metal-smoke.m
"$CC" metal-smoke.m \
  -framework Foundation \
  -framework CoreVideo \
  -framework IOSurface \
  -framework Metal \
  -framework QuartzCore \
  -lobjc \
  -o "$c/bin/aos-darwin-metal-smoke"
