//go:build !windows

package localui

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const aesPrefix = "aesgcm:"

func ensureVaultKey(dir string) ([]byte, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, ".vault.key")
	if raw, err := os.ReadFile(path); err == nil && len(raw) == 32 {
		return raw, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// protectSecret seals plaintext with AES-256-GCM using a 0600 per-user key
// stored inside the companion profile directory.
func protectSecret(dir string, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	key, err := ensureVaultKey(dir)
	if err != nil {
		return "", fmt.Errorf("无法初始化本机密钥库: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), []byte("zteplus-companion-v1"))
	return aesPrefix + base64.StdEncoding.EncodeToString(ct), nil
}

// unprotectSecret reverses protectSecret.
func unprotectSecret(dir string, sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	if !strings.HasPrefix(sealed, aesPrefix) {
		return "", errors.New("不支持的本机密文格式")
	}
	key, err := os.ReadFile(filepath.Join(dir, ".vault.key"))
	if err != nil || len(key) != 32 {
		return "", errors.New("本机密钥库不可用")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, aesPrefix))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("密文已损坏")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, []byte("zteplus-companion-v1"))
	if err != nil {
		return "", errors.New("无法解密已保存的密码")
	}
	return string(pt), nil
}
