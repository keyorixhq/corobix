//go:build !linux && !darwin

package rss

func osSample() (rss int64, threads, fds int) { return 0, 0, 0 }
