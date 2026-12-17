//go:build windows

package localui

import (
	"encoding/base64"
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

var (
	modCrypt32             = syscall.NewLazyDLL("crypt32.dll")
	procCryptProtectData   = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = modCrypt32.NewProc("CryptUnprotectData")
	modKernel32            = syscall.NewLazyDLL("kernel32.dll")
	procLocalFree          = modKernel32.NewProc("LocalFree")
)

const cryptProtectUIForbidden = 0x1

type dataBlob struct {
	cbData uint32
	pbData *byte
}

var dpapiEntropy = []byte("zteplus-companion-dpapi-v1")

func makeBlob(b []byte) dataBlob {
	if len(b) == 0 {
		return dataBlob{}
	}
	return dataBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

func blobBytes(b dataBlob) []byte {
	if b.cbData == 0 || b.pbData == nil {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

// protectSecret encrypts plaintext with Windows DPAPI (scoped to the current
// Windows user account) so router passwords are never written in plaintext.
func protectSecret(_ string, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	in := []byte(plaintext)
	inBlob := makeBlob(in)
	entBlob := makeBlob(dpapiEntropy)
	var outBlob dataBlob
	r1, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		uintptr(unsafe.Pointer(&entBlob)),
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("DPAPI 加密失败: %w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
	return "dpapi:" + base64.StdEncoding.EncodeToString(blobBytes(outBlob)), nil
}

// unprotectSecret reverses protectSecret using Windows DPAPI.
func unprotectSecret(_ string, sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	const prefix = "dpapi:"
	if len(sealed) <= len(prefix) || sealed[:len(prefix)] != prefix {
		return "", errors.New("不支持的本机密文格式")
	}
	raw, err := base64.StdEncoding.DecodeString(sealed[len(prefix):])
	if err != nil || len(raw) == 0 {
		return "", errors.New("密文已损坏")
	}
	inBlob := makeBlob(raw)
	entBlob := makeBlob(dpapiEntropy)
	var outBlob dataBlob
	r1, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		uintptr(unsafe.Pointer(&entBlob)),
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("DPAPI 解密失败: %w", callErr)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
	return string(blobBytes(outBlob)), nil
}
