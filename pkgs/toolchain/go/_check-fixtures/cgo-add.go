package main

/*
#include <stdlib.h>

static int c_add(int a, int b) {
    return a + b;
}
*/
import "C"
import "fmt"

func main() {
	result := C.c_add(C.int(17), C.int(25))
	fmt.Printf("cgo-result=%d\n", int(result))
}
