// Package flashguard coordinates persistent writes independently of app locks.
package flashguard

import (
	"errors"
	"path/filepath"
	"strings"
)

const Floor = 2621440

var ErrSpace = errors.New("持久空间不足，需保留 2.5 MiB 和写入余量")

func fits(free, size, block int64) bool {
	if block < 4096 {
		block = 4096
	}
	if size < 0 || free < Floor || block > (free-Floor)/4 {
		return false
	}
	// Never credit the old file, compression, or a future unlink.
	return size <= ((free-Floor)/block-4)*block
}

func mount(path string) string {
	path = filepath.Clean(path)
	for _, root := range []string{"/Plugin", "/status", "/data"} {
		if strings.HasPrefix(path, root+"/") {
			return root
		}
	}
	return ""
}
func noop() {}
