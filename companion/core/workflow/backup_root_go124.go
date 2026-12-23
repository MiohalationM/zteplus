//go:build go1.24

package workflow

import "os"

func openBackupRoot(dir string) (backupRoot, error) {
	return os.OpenRoot(dir)
}
