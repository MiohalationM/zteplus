// Package webadapter connects the stock web client to the workflow interfaces.
//
// It exists so core/webclient does not have to import core/workflow (which would
// invert the layering) while the workflows still get a WebAPI they can test
// offline.
package webadapter

import (
	"context"

	"zteplus-companion/core/webclient"
	"zteplus-companion/core/workflow"
)

// Web wraps a *webclient.Client as a workflow.WebAPI.
type Web struct {
	client *webclient.Client
}

// New builds a workflow.WebAPI for one router.
func New(cfg webclient.Config) (*Web, error) {
	client, err := webclient.New(cfg)
	if err != nil {
		return nil, err
	}
	return &Web{client: client}, nil
}

// Wrap adapts an existing client.
func Wrap(client *webclient.Client) *Web { return &Web{client: client} }

// Login performs the stock salted SHA-256 login.
func (w *Web) Login(ctx context.Context, password string) error {
	return w.client.Login(ctx, password)
}

// DeviceInfo reads the identity tags.
func (w *Web) DeviceInfo(ctx context.Context) (workflow.WebDeviceInfo, error) {
	info, err := w.client.DeviceInfo(ctx)
	if err != nil {
		return workflow.WebDeviceInfo{}, err
	}
	return workflow.WebDeviceInfo{
		Model:    info.Model,
		Firmware: info.Firmware,
		Hardware: info.Hardware,
		Serial:   info.Serial,
		Fields:   info.Fields,
	}, nil
}

// DownloadConfig exports config.bin.
func (w *Web) DownloadConfig(ctx context.Context) ([]byte, error) {
	return w.client.DownloadConfig(ctx)
}

// UploadConfig restores config.bin.
func (w *Web) UploadConfig(ctx context.Context, blob []byte) error {
	return w.client.UploadConfig(ctx, blob)
}

// WaitForReboot waits for the device to come back.
func (w *Web) WaitForReboot(ctx context.Context, checkPort int, progress func(string)) error {
	return w.client.WaitForReboot(ctx, checkPort, progress)
}

// CloseIdleConnections releases pooled sockets.
func (w *Web) CloseIdleConnections() { w.client.CloseIdleConnections() }

// Host returns the router address.
func (w *Web) Host() string { return w.client.Host() }
