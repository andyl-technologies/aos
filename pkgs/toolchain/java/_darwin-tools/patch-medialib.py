"""Cast MediaLib indirect function-table call sites to their upstream prototypes.

MediaLib stores four distinct typed functions in one table. Modern Clang
requires each indirect call site to use the matching function-pointer type.
"""

from pathlib import Path
import sys


def main():
    path = Path(sys.argv[1])
    source = path.read_text()
    include = '#include "awt_ImagingLib.h"\n'
    if source.count(include) != 1:
        raise SystemExit("unexpected MediaLib header layout")
    source = source.replace(include, include + '#include "mlib_image_proto.h"\n')

    signatures = {
        "MLIB_CONVKERNCVT": "ImageConvKernelConvert",
        "MLIB_CONVMxN": "ImageConvMxN",
        "MLIB_AFFINE": "ImageAffine",
        "MLIB_LOOKUP": "ImageLookUp",
    }
    for slot, function in signatures.items():
        old = f"(*sMlibFns[{slot}].fptr)"
        new = f"((__typeof__(&__mlib_{function}))sMlibFns[{slot}].fptr)"
        if source.count(old) != 2:
            raise SystemExit(f"unexpected MediaLib calls for {slot}")
        source = source.replace(old, new)

    path.write_text(source)


if __name__ == "__main__":
    main()
