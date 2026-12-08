package main

/*
#include <zlib.h>
#include <stdlib.h>
#include <string.h>

int z_roundtrip(const char *src, int srcLen) {
    unsigned long packedLen = compressBound((unsigned long)srcLen);
    unsigned char *packed = (unsigned char *)malloc(packedLen);
    unsigned char unpacked[128];
    unsigned long unpackedLen = sizeof(unpacked);
    int ret;

    if (packed == NULL) {
        return -100;
    }

    ret = compress(packed, &packedLen, (const unsigned char *)src, (unsigned long)srcLen);
    if (ret != Z_OK) {
        free(packed);
        return ret;
    }

    ret = uncompress(unpacked, &unpackedLen, packed, packedLen);
    free(packed);
    if (ret != Z_OK) {
        return ret;
    }
    if (unpackedLen != (unsigned long)srcLen) {
        return -101;
    }
    return memcmp(src, unpacked, (size_t)srcLen);
}
*/
import "C"
import "fmt"

func main() {
	input := "go cgo compiler integration"
	if rc := C.z_roundtrip(C.CString(input), C.int(len(input))); rc != 0 {
		panic(fmt.Sprintf("zlib roundtrip failed: %d", int(rc)))
	}
	fmt.Println("go-cgo-compiler-ok")
}
