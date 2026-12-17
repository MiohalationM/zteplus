//go:build !linux

package stewards

import (
	"context"
	"errors"
)

const sideStoreSupported = false

func (s *SideStoreReflector) startLocked(context.Context) error {
	return errors.New("SideStore 局域网续签仅支持 Linux 路由器环境")
}

func (s *SideStoreReflector) stopLocked(context.Context) error {
	return nil
}

func (s *SideStoreReflector) reconcileLocked(context.Context) error {
	return nil
}
