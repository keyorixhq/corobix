//go:build linux

package boundary

import "syscall"

const mapFlags = syscall.MAP_ANON | syscall.MAP_PRIVATE | syscall.MAP_NORESERVE
