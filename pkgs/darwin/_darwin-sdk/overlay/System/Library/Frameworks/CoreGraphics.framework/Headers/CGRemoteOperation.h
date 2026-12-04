#ifndef _AOS_COREGRAPHICS_CGREMOTEOPERATION_H_
#define _AOS_COREGRAPHICS_CGREMOTEOPERATION_H_
#include <CoreFoundation/CoreFoundation.h>
#include <mach/boolean.h>
#include <stdint.h>
typedef int32_t CGError;
typedef uint32_t CGEventFilterMask;
typedef uint32_t CGEventSuppressionState;
enum {
  kCGEventFilterMaskPermitLocalMouseEvents = 1,
  kCGEventFilterMaskPermitLocalKeyboardEvents = 2,
  kCGEventFilterMaskPermitSystemDefinedEvents = 4,
  kCGEventSuppressionStateSuppressionInterval = 0,
  kCGEventSuppressionStateRemoteMouseDrag = 1
};
#define kCGEventFilterMaskPermitAllEvents \
  (kCGEventFilterMaskPermitLocalMouseEvents | \
   kCGEventFilterMaskPermitLocalKeyboardEvents | \
   kCGEventFilterMaskPermitSystemDefinedEvents)
#define kCGEventSupressionStateSupressionInterval \
  kCGEventSuppressionStateSuppressionInterval
#define kCGEventSupressionStateRemoteMouseDrag \
  kCGEventSuppressionStateRemoteMouseDrag
#define CGEventSupressionState CGEventSuppressionState
#define CGSetLocalEventsFilterDuringSupressionState(filter, state) \
  CGSetLocalEventsFilterDuringSuppressionState((filter), (state))
CGError CGAssociateMouseAndMouseCursorPosition(bool connected);
CGError CGEnableEventStateCombining(boolean_t combineState);
CGError CGSetLocalEventsFilterDuringSuppressionState(
  CGEventFilterMask filter, CGEventSuppressionState state);
CGError CGSetLocalEventsSuppressionInterval(CFTimeInterval seconds);
#endif
