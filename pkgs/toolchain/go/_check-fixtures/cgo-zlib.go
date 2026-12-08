package main

/*
#include <zlib.h>
*/
import "C"
import "fmt"

func main() {
	ver := C.GoString(C.zlibVersion())
	fmt.Printf("go-zlib: %s\n", ver)
}
