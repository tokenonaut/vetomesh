//go:build !linux

package main

import (
	"fmt"
	"io"
)

func runNodeRuntime(_ []string, out io.Writer) int {
	fmt.Fprintln(out, "node runtime requires Linux")
	return 1
}
