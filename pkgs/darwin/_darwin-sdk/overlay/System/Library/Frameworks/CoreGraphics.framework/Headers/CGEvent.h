#ifndef _AOS_COREGRAPHICS_CGEVENT_H_
#define _AOS_COREGRAPHICS_CGEVENT_H_
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CGGeometry.h>
#include <stdint.h>
typedef struct __CFMachPort *CFMachPortRef;
typedef struct __CGEvent *CGEventRef;
typedef struct __CGEventSource *CGEventSourceRef;
typedef void *CGEventTapProxy;
typedef uint32_t CGEventType;
typedef uint64_t CGEventMask;
typedef uint32_t CGEventTapLocation;
typedef uint32_t CGEventTapPlacement;
typedef uint32_t CGEventTapOptions;
typedef uint16_t CGKeyCode;
typedef uint32_t CGMouseButton;
typedef CGEventRef (*CGEventTapCallBack)(
  CGEventTapProxy proxy,
  CGEventType type,
  CGEventRef event,
  void *userInfo
);
enum {
  kCGEventMouseMoved = 5,
  kCGEventKeyDown = 10,
  kCGEventKeyUp = 11,
  kCGEventFlagsChanged = 12,
  kCGHIDEventTap = 0,
  kCGHeadInsertEventTap = 0,
  kCGEventTapOptionDefault = 0,
  kCGMouseButtonLeft = 0
};
#define CGEventMaskBit(eventType) ((CGEventMask)1 << (eventType))
CFMachPortRef CGEventTapCreate(
  CGEventTapLocation tap,
  CGEventTapPlacement place,
  CGEventTapOptions options,
  CGEventMask eventsOfInterest,
  CGEventTapCallBack callback,
  void *userInfo
);
CGEventRef CGEventCreate(CGEventSourceRef source);
CGEventRef CGEventCreateKeyboardEvent(
  CGEventSourceRef source, CGKeyCode virtualKey, bool keyDown);
CGPoint CGEventGetLocation(CGEventRef event);
#endif
