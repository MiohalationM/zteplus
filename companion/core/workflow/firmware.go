package workflow

import "zteplus-companion/core/ztecfg"

// compareFirmwareString delegates to ztecfg so the version grammar lives in one
// place.
func compareFirmwareString(a, b string) int {
	return ztecfg.CompareFirmware(a, b)
}

// FirmwareMin is the reference baseline re-exported for callers.
const FirmwareMin = ztecfg.FirmwareMin
