//go:build !unix

package usbstore

import "os"

func sameDevice(a, b os.FileInfo) (same bool, known bool) {
	return false, false
}
