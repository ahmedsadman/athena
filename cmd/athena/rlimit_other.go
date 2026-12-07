//go:build !linux

package main

func disableCoreDumps() error { return nil }
