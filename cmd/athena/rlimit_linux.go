//go:build linux

package main

import "syscall"

// disableCoreDumps sets RLIMIT_CORE to 0 so a crash cannot write secrets to disk.
func disableCoreDumps() error {
	return syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
}
