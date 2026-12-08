package main

/*
#include <openssl/crypto.h>
*/
import "C"
import "fmt"

func main() {
	ver := C.GoString(C.OpenSSL_version(C.OPENSSL_VERSION))
	fmt.Printf("go-openssl: %s\n", ver)
}
