//go:build !linux

package main

import "runtime"

func unlockAllCPUs() (online, maxProcs int, unlocked bool) {
	online = runtime.NumCPU()
	maxProcs = applyGOMAXPROCS(online)
	return online, maxProcs, false
}
