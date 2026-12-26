//go:build cgo

// Command zteplus-ios-core builds the static C archive (libztepluscore.a +
// libztepluscore.h) linked into the iOS ZTEPlus-Tool app.
//
// Build (device):
//
//	CGO_ENABLED=1 GOOS=ios GOARCH=arm64 go build -buildmode=c-archive ...
package main

/*
#include <stdlib.h>

typedef void (*zteplus_activity_cb)(int busy, const char *summary);

static void zteplus_invoke_activity_cb(zteplus_activity_cb cb, int busy, const char *summary) {
	if (cb != NULL) {
		cb(busy, summary);
	}
}
*/
import "C"

import (
	"strings"
	"sync"
	"unsafe"

	"zteplus-companion/core/mobile"
)

var (
	// lifecycleMu strictly serializes start/stop so a concurrent stop can never
	// race a start in progress and leak a live server.
	lifecycleMu sync.Mutex

	// stateMu guards active server/generation/busy/callback snapshots and is
	// NEVER held across C callbacks or blocking Stop() calls.
	stateMu    sync.Mutex
	srv        *mobile.LocalServer
	currentGen uint64
	activityCB C.zteplus_activity_cb
	lastBusy   bool
)

type iosActivityAdapter struct {
	gen uint64
}

func (a iosActivityAdapter) OnActivity(busy bool, summary string) {
	stateMu.Lock()
	if a.gen != currentGen {
		stateMu.Unlock()
		return
	}
	lastBusy = busy
	cb := activityCB
	stateMu.Unlock()

	if cb == nil {
		return
	}
	cSummary := C.CString(summary)
	defer C.free(unsafe.Pointer(cSummary))
	b := C.int(0)
	if busy {
		b = 1
	}
	C.zteplus_invoke_activity_cb(cb, b, cSummary)
}

//export zteplus_ios_set_activity_callback
func zteplus_ios_set_activity_callback(cb C.zteplus_activity_cb) {
	stateMu.Lock()
	activityCB = cb
	stateMu.Unlock()
}

//export zteplus_ios_start
func zteplus_ios_start(workDirC, profileDirC, versionC *C.char, errOut **C.char) C.int {
	workDir := ""
	if workDirC != nil {
		workDir = strings.TrimSpace(C.GoString(workDirC))
	}
	profileDir := ""
	if profileDirC != nil {
		profileDir = strings.TrimSpace(C.GoString(profileDirC))
	}
	version := ""
	if versionC != nil {
		version = strings.TrimSpace(C.GoString(versionC))
	}

	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	stateMu.Lock()
	existing := srv
	stateMu.Unlock()

	if existing != nil {
		if existing.Alive() && existing.URL() != "" {
			return 1
		}
		// Previous server exited unexpectedly; clean it up before starting fresh.
		stateMu.Lock()
		srv = nil
		lastBusy = false
		currentGen++
		stateMu.Unlock()
		_ = existing.Stop()
	}

	stateMu.Lock()
	currentGen++
	gen := currentGen
	lastBusy = false
	stateMu.Unlock()

	started, err := mobile.StartLocalUIForPlatform("ios", workDir, profileDir, version, iosActivityAdapter{gen: gen}, nil)
	if err != nil {
		if errOut != nil {
			*errOut = C.CString(err.Error())
		}
		return 0
	}

	stateMu.Lock()
	srv = started
	lastBusy = false
	stateMu.Unlock()
	return 1
}

//export zteplus_ios_url
func zteplus_ios_url() *C.char {
	stateMu.Lock()
	s := srv
	stateMu.Unlock()
	if s == nil || !s.Alive() {
		return C.CString("")
	}
	return C.CString(s.URL())
}

//export zteplus_ios_base_url
func zteplus_ios_base_url() *C.char {
	stateMu.Lock()
	s := srv
	stateMu.Unlock()
	if s == nil || !s.Alive() {
		return C.CString("")
	}
	return C.CString(s.BaseURL())
}

//export zteplus_ios_token
func zteplus_ios_token() *C.char {
	stateMu.Lock()
	s := srv
	stateMu.Unlock()
	if s == nil || !s.Alive() {
		return C.CString("")
	}
	return C.CString(s.Token())
}

//export zteplus_ios_work_dir
func zteplus_ios_work_dir() *C.char {
	stateMu.Lock()
	s := srv
	stateMu.Unlock()
	if s == nil {
		return C.CString("")
	}
	return C.CString(s.WorkDir())
}

//export zteplus_ios_is_alive
func zteplus_ios_is_alive() C.int {
	stateMu.Lock()
	s := srv
	stateMu.Unlock()
	if s != nil && s.Alive() {
		return 1
	}
	return 0
}

//export zteplus_ios_is_busy
func zteplus_ios_is_busy() C.int {
	stateMu.Lock()
	s := srv
	b := lastBusy
	stateMu.Unlock()
	if s != nil && s.Alive() && b {
		return 1
	}
	return 0
}

//export zteplus_ios_stop
func zteplus_ios_stop() {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	stateMu.Lock()
	s := srv
	srv = nil
	lastBusy = false
	currentGen++
	stateMu.Unlock()

	if s != nil {
		_ = s.Stop()
	}
}

//export zteplus_ios_free_string
func zteplus_ios_free_string(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

func main() {}
