// Package shell defines the single remote-shell interface shared by every
// transport (SSH, Telnet) and every workflow.
//
// It lives in its own package so telnet, sshclient and workflow can all refer to
// the same type without an import cycle, and so gomobile can bind it cleanly.
package shell

import "context"

// Transport is the minimal remote shell the companion needs.
type Transport interface {
	// Run executes a command and returns stdout, stderr and the exit code.
	Run(ctx context.Context, command string) (stdout, stderr string, code int, err error)
	// UploadBytes writes data to remotePath with the given permission bits.
	UploadBytes(ctx context.Context, remotePath string, data []byte, perm uint32) error
	// DownloadBytes reads a remote file into memory.
	DownloadBytes(ctx context.Context, remotePath string) ([]byte, error)
	// Close releases the transport.
	Close() error
}
