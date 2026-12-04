#ifndef _AOS_COREGRAPHICS_CGFONT_H_
#define _AOS_COREGRAPHICS_CGFONT_H_
#include <stdint.h>
typedef struct CGFont *CGFontRef;
typedef uint16_t CGGlyph;
void CGFontRelease(CGFontRef font);
#endif
