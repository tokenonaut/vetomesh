//go:build unix

package main

import "syscall"

// A path replaced with a FIFO between Stat and Open must not block Open.
const exportOpenFlags = syscall.O_NONBLOCK
