package app

import (
	"path/filepath"
	"testing"
)

func TestMaintenanceExcludesSecondWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	release, err := claimMaintenance(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := claimMaintenance(path); err == nil {
		t.Fatal("second writer permitted")
	}
	release()
	release, err = claimMaintenance(path)
	if err != nil {
		t.Fatal(err)
	}
	release()
}
