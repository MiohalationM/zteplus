//go:build unix

package usbstore

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestVerifyVolumeAtRejectsFIFO(t *testing.T) {
	fifoMount := t.TempDir()
	if err := os.MkdirAll(filepath.Join(fifoMount, MetaDir), 0o755); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(fifoMount, MetaDir, VolumeIDFile)
	if err := syscall.Mkfifo(fifoPath, 0o644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := VerifyVolumeAt(fifoMount, "0123456789abcdef0123456789abcdef"); !errors.Is(err, ErrInvalidMountPoint) {
		t.Fatalf("VerifyVolumeAt fifo volume-id = %v, want ErrInvalidMountPoint", err)
	}
}

type fakeDevInfo struct {
	dev uint64
}

func (f fakeDevInfo) Name() string       { return "x" }
func (f fakeDevInfo) Size() int64        { return 0 }
func (f fakeDevInfo) Mode() os.FileMode  { return os.ModeDir }
func (f fakeDevInfo) ModTime() time.Time { return time.Time{} }
func (f fakeDevInfo) IsDir() bool        { return true }
func (f fakeDevInfo) Sys() any {
	var st syscall.Stat_t
	field := reflect.ValueOf(&st).Elem().FieldByName("Dev")
	if field.CanUint() {
		field.SetUint(f.dev)
	} else {
		field.SetInt(int64(f.dev))
	}
	return &st
}

func TestSameDeviceCheck(t *testing.T) {
	same, known := sameDevice(fakeDevInfo{dev: 7}, fakeDevInfo{dev: 7})
	if !known || !same {
		t.Fatalf("sameDevice(7, 7) = (%v, %v), want (true, true)", same, known)
	}
	same2, known2 := sameDevice(fakeDevInfo{dev: 7}, fakeDevInfo{dev: 9})
	if !known2 || same2 {
		t.Fatalf("sameDevice(7, 9) = (%v, %v), want (false, true)", same2, known2)
	}
}
