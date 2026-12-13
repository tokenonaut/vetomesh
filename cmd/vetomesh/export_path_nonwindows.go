//go:build !windows

package main

func exportFilePath(path string) (string, error) { return path, nil }
