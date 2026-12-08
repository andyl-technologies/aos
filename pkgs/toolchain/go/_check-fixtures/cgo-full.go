package main

/*
#include <zlib.h>
#include <stdlib.h>
#include <string.h>

int do_compress(const char *src, int srcLen, char *dst, int *dstLen) {
    uLong dl = (uLong)*dstLen;
    int ret = compress((Bytef *)dst, &dl, (const Bytef *)src, (uLong)srcLen);
    *dstLen = (int)dl;
    return ret;
}

int do_uncompress(const char *src, int srcLen, char *dst, int *dstLen) {
    uLong dl = (uLong)*dstLen;
    int ret = uncompress((Bytef *)dst, &dl, (const Bytef *)src, (uLong)srcLen);
    *dstLen = (int)dl;
    return ret;
}
*/
import "C"
import (
	"fmt"
	"unsafe"
)

func main() {
	src := "Hello from Go CGO with zlib compression!"
	srcC := C.CString(src)
	defer C.free(unsafe.Pointer(srcC))

	// Compress
	dstLen := C.int(256)
	dst := (*C.char)(C.malloc(256))
	defer C.free(unsafe.Pointer(dst))

	ret := C.do_compress(srcC, C.int(len(src)), dst, &dstLen)
	if ret != 0 {
		panic(fmt.Sprintf("compress failed: %d", ret))
	}
	fmt.Printf("Compressed %d -> %d bytes\n", len(src), dstLen)

	// Uncompress
	outLen := C.int(256)
	out := (*C.char)(C.malloc(256))
	defer C.free(unsafe.Pointer(out))

	ret = C.do_uncompress(dst, dstLen, out, &outLen)
	if ret != 0 {
		panic(fmt.Sprintf("uncompress failed: %d", ret))
	}

	result := C.GoStringN(out, outLen)
	if result != src {
		panic(fmt.Sprintf("round-trip mismatch: got %q", result))
	}
	fmt.Printf("Round-trip OK: %q\n", result)
	fmt.Println("Go CGO full: PASS")
}
