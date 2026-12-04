#ifndef _AOS_COREGRAPHICS_CGDIRECTDISPLAY_H_
#define _AOS_COREGRAPHICS_CGDIRECTDISPLAY_H_
#include <CoreGraphics/CGGeometry.h>
#include <stdint.h>
typedef int32_t CGError;
typedef uint32_t CGDirectDisplayID;
typedef uint32_t CGDisplayCount;
typedef struct _CGDisplayConfigRef *CGDisplayConfigRef;
typedef uint32_t CGConfigureOption;
typedef struct CGDisplayMode *CGDisplayModeRef;
enum {
  kCGErrorSuccess = 0,
  kCGNullDirectDisplay = 0,
  kCGConfigureForAppOnly = 0
};
CGError CGBeginDisplayConfiguration(CGDisplayConfigRef *config);
CGError CGCompleteDisplayConfiguration(CGDisplayConfigRef config, CGConfigureOption option);
CGError CGConfigureDisplayWithDisplayMode(CGDisplayConfigRef config,
  CGDirectDisplayID display, CGDisplayModeRef mode, CFDictionaryRef options);
CGRect CGDisplayBounds(CGDirectDisplayID display);
CFArrayRef CGDisplayCopyAllDisplayModes(CGDirectDisplayID display, CFDictionaryRef options);
CGDisplayModeRef CGDisplayCopyDisplayMode(CGDirectDisplayID display);
CGDirectDisplayID CGDisplayMirrorsDisplay(CGDirectDisplayID display);
CFStringRef CGDisplayModeCopyPixelEncoding(CGDisplayModeRef mode);
size_t CGDisplayModeGetHeight(CGDisplayModeRef mode);
double CGDisplayModeGetRefreshRate(CGDisplayModeRef mode);
size_t CGDisplayModeGetWidth(CGDisplayModeRef mode);
void CGDisplayModeRelease(CGDisplayModeRef mode);
CGDisplayModeRef CGDisplayModeRetain(CGDisplayModeRef mode);
CGSize CGDisplayScreenSize(CGDirectDisplayID display);
CGError CGGetActiveDisplayList(CGDisplayCount maxDisplays,
  CGDirectDisplayID *activeDisplays, CGDisplayCount *displayCount);
CGError CGGetOnlineDisplayList(uint32_t maxDisplays,
  CGDirectDisplayID *onlineDisplays, uint32_t *displayCount);
#endif
