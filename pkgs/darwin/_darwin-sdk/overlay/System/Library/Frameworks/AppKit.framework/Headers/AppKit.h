#ifndef _AOS_APPKIT_H_
#define _AOS_APPKIT_H_

#import <Foundation/Foundation.h>
#import <CoreVideo/CoreVideo.h>
#import <QuartzCore/QuartzCore.h>

#define IBAction void

typedef CGPoint NSPoint;
typedef CGSize NSSize;
typedef CGRect NSRect;
typedef struct NSEdgeInsets {
  CGFloat top;
  CGFloat left;
  CGFloat bottom;
  CGFloat right;
} NSEdgeInsets;
NS_INLINE NSPoint NSMakePoint(CGFloat x, CGFloat y) { return CGPointMake(x, y); }
NS_INLINE NSSize NSMakeSize(CGFloat width, CGFloat height) {
  NSSize size = { width, height };
  return size;
}
NS_INLINE NSRect NSMakeRect(CGFloat x, CGFloat y, CGFloat width, CGFloat height) {
  NSRect rect = { { x, y }, { width, height } };
  return rect;
}
NS_INLINE CGRect NSRectToCGRect(NSRect rect) { return rect; }

typedef NSUInteger NSWindowStyleMask;
enum {
  NSWindowStyleMaskTitled = 1U << 0,
  NSWindowStyleMaskClosable = 1U << 1,
  NSWindowStyleMaskMiniaturizable = 1U << 2,
  NSWindowStyleMaskResizable = 1U << 3,
  NSWindowStyleMaskFullScreen = 1U << 14
};
typedef NSUInteger NSWindowCollectionBehavior;
enum {
  NSWindowCollectionBehaviorFullScreenPrimary = 1U << 7,
  NSWindowCollectionBehaviorFullScreenAuxiliary = 1ULL << 8
};
typedef NSUInteger NSBackingStoreType;
enum { NSBackingStoreBuffered = 2 };
typedef NSUInteger NSTrackingAreaOptions;
enum {
  NSTrackingMouseEnteredAndExited = 1U << 0,
  NSTrackingMouseMoved = 1U << 1,
  NSTrackingActiveInKeyWindow = 1U << 5,
  NSTrackingInVisibleRect = 1U << 9
};
typedef NSUInteger NSEventModifierFlags;
enum {
  NSEventModifierFlagCapsLock = 1U << 16,
  NSEventModifierFlagShift = 1U << 17,
  NSEventModifierFlagControl = 1U << 18,
  NSEventModifierFlagOption = 1U << 19,
  NSEventModifierFlagCommand = 1U << 20
};
typedef NSUInteger NSEventType;
enum {
  NSEventTypeKeyDown = 10,
  NSEventTypeKeyUp = 11,
  NSEventTypeFlagsChanged = 12,
  NSEventTypeScrollWheel = 22
};
typedef NSUInteger NSApplicationPresentationOptions;
enum {
  NSApplicationPresentationAutoHideDock = 1U << 0,
  NSApplicationPresentationHideDock = 1U << 1,
  NSApplicationPresentationAutoHideMenuBar = 1U << 2,
  NSApplicationPresentationHideMenuBar = 1U << 3
};
typedef NSUInteger NSApplicationTerminateReply;
typedef NSUInteger NSApplicationPrintReply;
typedef NSInteger NSModalResponse;
enum {
  NSPrintingCancelled = 0,
  NSPrintingSuccess = 1,
  NSPrintingReplyLater = 2,
  NSPrintingFailure = 3,
  NSTerminateCancel = 0,
  NSTerminateNow = 1,
  NSTerminateLater = 2,
  NSModalResponseOK = 1,
  NSAlertSecondButtonReturn = 1001,
  NSControlStateValueOff = 0,
  NSControlStateValueOn = 1,
  NSItalicFontMask = 1U << 0,
  NSBoldFontMask = 1U << 1
};

typedef NSString *NSPasteboardType;
extern NSPasteboardType const NSPasteboardTypeString;
extern NSString *const NSAboutPanelOptionApplicationIcon;
extern NSString *const NSAboutPanelOptionApplicationVersion;
extern NSString *const NSFontAttributeName;
extern NSString *const NSForegroundColorAttributeName;
extern NSString *const NSScreenNumber;
extern NSString *const NSUnderlineStyleAttributeName;

@class NSApplication;
@class NSEvent;
@class NSMenu;
@class NSMenuItem;
@class NSNotification;
@class NSPasteboard;
@class NSView;
@class NSWindow;

@protocol NSApplicationDelegate <NSObject>
@optional
- (void)applicationDidFinishLaunching:(NSNotification *)notification;
- (void)application:(NSApplication *)sender openFiles:(NSArray<NSString *> *)filenames;
- (NSApplicationPrintReply)application:(NSApplication *)application
                            printFiles:(NSArray<NSString *> *)fileNames
                          withSettings:(NSDictionary *)printSettings
                       showPrintPanels:(BOOL)showPrintPanels;
- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender
                    hasVisibleWindows:(BOOL)flag;
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender;
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender;
- (NSMenu *)applicationDockMenu:(NSApplication *)sender;
@end

@protocol NSWindowDelegate <NSObject>
@optional
- (void)windowDidResize:(NSNotification *)notification;
- (void)windowDidEnterFullScreen:(NSNotification *)notification;
- (void)windowDidExitFullScreen:(NSNotification *)notification;
- (BOOL)windowShouldClose:(id)sender;
- (BOOL)windowShouldZoom:(NSWindow *)window toFrame:(NSRect)newFrame;
@end

@protocol NSPasteboardTypeOwner <NSObject>
@optional
- (void)pasteboard:(NSPasteboard *)sender provideDataForType:(NSPasteboardType)type;
@end

@interface NSResponder : NSObject
- (void)mouseDown:(NSEvent *)event;
- (void)mouseUp:(NSEvent *)event;
- (void)mouseMoved:(NSEvent *)event;
- (void)mouseDragged:(NSEvent *)event;
- (void)rightMouseDown:(NSEvent *)event;
- (void)rightMouseUp:(NSEvent *)event;
- (void)rightMouseDragged:(NSEvent *)event;
- (void)otherMouseDown:(NSEvent *)event;
- (void)otherMouseUp:(NSEvent *)event;
- (void)otherMouseDragged:(NSEvent *)event;
- (void)scrollWheel:(NSEvent *)event;
- (void)keyDown:(NSEvent *)event;
- (void)keyUp:(NSEvent *)event;
- (void)flagsChanged:(NSEvent *)event;
@end

@interface NSTrackingArea : NSObject
- (instancetype)initWithRect:(NSRect)rect
                     options:(NSTrackingAreaOptions)options
                       owner:(id)owner
                    userInfo:(NSDictionary *)userInfo;
@end

@interface NSView : NSResponder
- (instancetype)initWithFrame:(NSRect)frameRect;
@property NSRect frame;
@property NSSize boundsSize;
@property(getter=wantsLayer) BOOL wantsLayer;
@property(getter=isHidden) BOOL hidden;
@property(readonly, retain) CALayer *layer;
@property(readonly, assign) NSWindow *window;
- (void)addSubview:(NSView *)view;
- (void)removeFromSuperview;
- (void)addTrackingArea:(NSTrackingArea *)trackingArea;
- (void)setClipsToBounds:(BOOL)clipsToBounds;
- (void)getRectsBeingDrawn:(const NSRect **)rects count:(NSInteger *)count;
- (void)setNeedsDisplayInRect:(NSRect)invalidRect;
@end

@interface NSScreen : NSObject
@property(readonly) NSRect frame;
@property(readonly) NSEdgeInsets safeAreaInsets;
@property(readonly, copy) NSDictionary *deviceDescription;
@end

@interface NSWindow : NSResponder
- (instancetype)initWithContentRect:(NSRect)contentRect
                          styleMask:(NSWindowStyleMask)style
                            backing:(NSBackingStoreType)backingStoreType
                              defer:(BOOL)flag;
@property(copy) NSString *title;
@property(strong, nullable) __kindof NSView *contentView;
@property(assign) id<NSWindowDelegate> delegate;
@property NSWindowStyleMask styleMask;
@property NSWindowCollectionBehavior collectionBehavior;
@property BOOL acceptsMouseMovedEvents;
@property NSSize contentAspectRatio;
@property NSSize contentMinSize;
@property(readonly, retain) NSScreen *screen;
- (void)makeKeyAndOrderFront:(id)sender;
- (void)orderFront:(id)sender;
- (void)center;
- (void)setContentSize:(NSSize)size;
- (void)toggleFullScreen:(id)sender;
@end

@interface NSEvent : NSObject
+ (NSEvent *)eventWithCGEvent:(CGEventRef)cgEvent;
@property(readonly) NSEventType type;
@property(readonly) unsigned short keyCode;
@property(readonly) NSEventModifierFlags modifierFlags;
@property(readonly, copy) NSString *characters;
@property(readonly, copy) NSString *charactersIgnoringModifiers;
@property(readonly) CGFloat deltaX;
@property(readonly) CGFloat deltaY;
@property(readonly) NSPoint locationInWindow;
@end

@interface NSApplication : NSResponder
+ (NSApplication *)sharedApplication;
@property(assign) id<NSApplicationDelegate> delegate;
@property(retain) NSMenu *mainMenu;
@property(retain) NSMenu *servicesMenu;
@property(retain) NSMenu *windowsMenu;
@property NSApplicationPresentationOptions presentationOptions;
- (void)run;
- (void)sendEvent:(NSEvent *)event;
- (void)terminate:(id)sender;
- (void)orderFrontStandardAboutPanelWithOptions:(NSDictionary *)optionsDictionary;
@end
extern NSApplication *NSApp;

@interface NSImage : NSObject
- (instancetype)initByReferencingFile:(NSString *)fileName;
- (instancetype)initWithContentsOfFile:(NSString *)fileName;
@end

@interface NSAlert : NSObject
@property(copy) NSString *messageText;
- (void)addButtonWithTitle:(NSString *)title;
- (NSModalResponse)runModal;
@end

@protocol NSOpenSavePanelDelegate <NSObject>
@optional
- (BOOL)panel:(id)sender shouldEnableURL:(NSURL *)url;
@end

@interface NSPanel : NSWindow
@end

@interface NSSavePanel : NSPanel
+ (NSSavePanel *)savePanel;
- (void)setAllowsOtherFileTypes:(BOOL)flag;
- (void)setTitle:(NSString *)title;
- (void)setTreatsFilePackagesAsDirectories:(BOOL)flag;
- (void)setCanCreateDirectories:(BOOL)flag;
- (void)setDelegate:(id<NSOpenSavePanelDelegate>)delegate;
- (NSInteger)runModalForDirectory:(NSString *)path file:(NSString *)name;
- (NSURL *)URL;
@end

@interface NSOpenPanel : NSSavePanel
+ (NSOpenPanel *)openPanel;
@property BOOL canChooseFiles;
@property BOOL canChooseDirectories;
@property BOOL allowsMultipleSelection;
@property(readonly, copy) NSArray<NSURL *> *URLs;
- (NSModalResponse)runModal;
@end

@interface NSMenu : NSObject
- (instancetype)initWithTitle:(NSString *)title;
@property(copy) NSString *title;
@property BOOL autoenablesItems;
@property(readonly, copy) NSArray<NSMenuItem *> *itemArray;
- (void)addItem:(NSMenuItem *)newItem;
- (NSMenuItem *)addItemWithTitle:(NSString *)string action:(SEL)selector keyEquivalent:(NSString *)charCode;
- (NSMenuItem *)itemWithTitle:(NSString *)title;
@end

@interface NSMenuItem : NSObject
+ (NSMenuItem *)separatorItem;
- (instancetype)initWithTitle:(NSString *)string action:(SEL)selector keyEquivalent:(NSString *)charCode;
@property(retain) NSMenu *submenu;
@property NSEventModifierFlags keyEquivalentModifierMask;
@property(getter=isEnabled) BOOL enabled;
@property NSInteger state;
@property NSInteger tag;
@property(readonly, assign) NSMenu *menu;
@property(retain) id representedObject;
@property(copy) NSMutableAttributedString *attributedTitle;
@end

@interface NSColor : NSObject
+ (NSColor *)whiteColor;
+ (NSColor *)blackColor;
@end

@interface NSFont : NSObject
+ (NSFont *)fontWithName:(NSString *)fontName size:(CGFloat)fontSize;
@end

@interface NSFontManager : NSObject
+ (NSFontManager *)sharedFontManager;
- (NSFont *)convertFont:(NSFont *)font toHaveTrait:(NSUInteger)trait;
- (NSFont *)fontWithFamily:(NSString *)family
                    traits:(NSUInteger)traits
                    weight:(NSInteger)weight
                      size:(CGFloat)size;
@end

@interface NSTextField : NSView
@property(copy) NSString *stringValue;
@property(copy) NSMutableAttributedString *attributedStringValue;
@property BOOL editable;
@property BOOL selectable;
@property BOOL bezeled;
@property BOOL drawsBackground;
@property(retain) NSColor *textColor;
@property(retain) NSColor *backgroundColor;
@property(retain) NSFont *font;
- (void)sizeToFit;
@end

@interface NSGraphicsContext : NSObject
+ (NSGraphicsContext *)currentContext;
@property(readonly) CGContextRef CGContext;
@end

@interface NSCursor : NSObject
+ (void)hide;
+ (void)unhide;
@end

@interface NSPasteboard : NSObject
+ (NSPasteboard *)generalPasteboard;
@property(readonly) NSInteger changeCount;
- (NSInteger)declareTypes:(NSArray<NSPasteboardType> *)newTypes owner:(id)newOwner;
- (BOOL)setData:(NSData *)data forType:(NSPasteboardType)dataType;
- (NSData *)dataForType:(NSPasteboardType)dataType;
- (NSPasteboardType)availableTypeFromArray:(NSArray<NSPasteboardType> *)types;
@end

@interface NSWorkspace : NSObject
+ (NSWorkspace *)sharedWorkspace;
- (BOOL)openURL:(NSURL *)url;
@end

void NSBeep(void);

typedef NSInteger NSUserNotificationActivationType;
enum {
  NSUserNotificationActivationTypeNone = 0,
  NSUserNotificationActivationTypeContentsClicked = 1,
  NSUserNotificationActivationTypeActionButtonClicked = 2,
  NSUserNotificationActivationTypeReplied = 3,
  NSUserNotificationActivationTypeAdditionalActionClicked = 4
};

@interface NSUserNotification : NSObject
@property(copy) NSString *title;
@property(copy) NSString *informativeText;
@property(copy) NSString *identifier;
@property(retain) NSImage *contentImage;
@property(copy) NSString *actionButtonTitle;
@property(copy) NSDictionary *userInfo;
@property(readonly) NSUserNotificationActivationType activationType;
@end

@class NSUserNotificationCenter;
@protocol NSUserNotificationCenterDelegate <NSObject>
@optional
- (void)userNotificationCenter:(NSUserNotificationCenter *)center
       didActivateNotification:(NSUserNotification *)notification;
@end

@interface NSUserNotificationCenter : NSObject
+ (NSUserNotificationCenter *)defaultUserNotificationCenter;
@property(assign) id<NSUserNotificationCenterDelegate> delegate;
@property(readonly, copy) NSArray<NSUserNotification *> *deliveredNotifications;
- (void)deliverNotification:(NSUserNotification *)notification;
- (void)removeDeliveredNotification:(NSUserNotification *)notification;
@end

#import <AppKit/NSOpenGL.h>
#import <AppKit/NSAccessibility.h>
#import <AppKit/NSJDKSurface.h>
#import <AppKit/NSJDK25Surface.h>

#endif
