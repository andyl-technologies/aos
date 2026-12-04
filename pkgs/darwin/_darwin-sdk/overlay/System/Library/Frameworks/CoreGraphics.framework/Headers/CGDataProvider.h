#ifndef _AOS_COREGRAPHICS_CGDATAPROVIDER_H_
#define _AOS_COREGRAPHICS_CGDATAPROVIDER_H_
#include <stddef.h>
typedef struct CGDataProvider *CGDataProviderRef;
typedef void (*CGDataProviderReleaseDataCallback)(void *info, const void *data, size_t size);
CGDataProviderRef CGDataProviderCreateWithData(
  void *info,
  const void *data,
  size_t size,
  CGDataProviderReleaseDataCallback releaseData
);
void CGDataProviderRelease(CGDataProviderRef provider);
#endif
