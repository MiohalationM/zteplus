//go:build !go1.24

package workflow

import (
	"os"
	"path/filepath"
)

// Older toolchains lack os.Root. Only validated single-component names
// reach these operations, with file identity checked before any data is read.
type backupDirectory string

func openBackupRoot(dir string) (backupRoot, error) { return backupDirectory(dir), nil }
func (d backupDirectory) Close() error              { return nil }
func (d backupDirectory) Lstat(name string) (os.FileInfo, error) {
	return os.Lstat(filepath.Join(string(d), name))
}
func (d backupDirectory) OpenFile(name string, flag int, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(filepath.Join(string(d), name), flag, mode)
}
