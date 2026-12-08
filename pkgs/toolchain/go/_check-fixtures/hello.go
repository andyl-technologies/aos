package main

import (
	"fmt"
	"sort"
	"strings"
)

func main() {
	words := []string{"gamma", "alpha", "beta"}
	sort.Strings(words)
	fmt.Println(strings.Join(words, ","))
}
