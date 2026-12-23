//go:build !devmock

package main

import (
	"errors"
	"log"
)

func runDevMock(_ *log.Logger, _ string) error {
	return errors.New("--dev-mock is disabled in release builds (rebuild with -tags devmock)")
}
