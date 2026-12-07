package main

import (
	"fmt"
	"runtime"
)

func main() {
	fmt.Printf("Hello from Go %s on %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	// Test basic computation
	result := fibonacci(10)
	if result != 55 {
		panic("fibonacci(10) != 55")
	}
	fmt.Printf("fibonacci(10) = %d\n", result)
}

func fibonacci(n int) int {
	if n <= 1 {
		return n
	}
	return fibonacci(n-1) + fibonacci(n-2)
}
