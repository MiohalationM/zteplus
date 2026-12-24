//go:build !unix

package rpkghost

import "os"

func fileDevID(os.FileInfo) (uint64, bool) {
	return 0, false
}
